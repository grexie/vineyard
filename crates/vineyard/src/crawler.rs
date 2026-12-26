//! **Vineyard Autonomous Distributed Crawler**
//!
//! Turns every participating `vineyardd` node into a small, polite, bandwidth-capped autonomous
//! web crawler that grows the shared Vineyard DHT without requiring centralised crawling
//! infrastructure:
//!
//! - **Configurable bandwidth & monthly caps**: 4 Mbps default ceiling, 50% duty cycle,
//!   configurable monthly GB cap (default 648 GB/mo), and automatic yielding whenever
//!   interactive foreground searches are running.
//! - **Deterministic domain assignment & advisory crawl leases**: short-lived advisory leases
//!   prevent thousands of peers from independently crawling the same origin simultaneously.
//! - **Network-wide politeness**: SSRF-safe `robots.txt` parsing & caching (`Disallow`, `Allow`,
//!   `Crawl-delay`), identifiable `vineyard/1.0` user agent, exponential backoff on
//!   HTTP `429`/`503`, HTTP `304 Not Modified` / content-hash deduplication, and adaptive
//!   revisit intervals.
//! - **Privacy by construction**: only crawls public URLs, respects `noindex` / `private`
//!   headers, and never ingests private user queries into the crawl frontier.

use crate::node::VineyardNode;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use url::Url;
use vineyard_core::record::now_unix_secs;
use vineyard_core::{normalize_domain, normalize_url, ScoringContext};

/// Default background crawl bandwidth ceiling (4 Mbps).
pub const DEFAULT_CRAWL_BANDWIDTH_BPS: u64 = 4_000_000;
/// Default monthly background crawl cap (648 GiB/month ≈ 4 Mbps at 50% duty cycle).
pub const DEFAULT_CRAWL_MONTHLY_BYTES: u64 = 648 * 1024 * 1024 * 1024;
/// Default advisory domain crawl lease duration (5 minutes).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 300;
/// Default `robots.txt` cache lifetime (12 hours).
const ROBOTS_CACHE_TTL_SECS: u64 = 12 * 3600;

/// Configuration for a node's autonomous background crawler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlerConfig {
    /// Whether autonomous background crawling is enabled on this node.
    pub enabled: bool,
    /// Configurable bandwidth ceiling in bits per second (default: 4 Mbps = 4,000,000 bps).
    pub bandwidth_ceiling_bps: u64,
    /// Target crawling duty cycle in `(0.0, 1.0]` (default: 0.50).
    pub duty_cycle: f64,
    /// Hard monthly transfer cap in bytes (default: 648 GiB).
    pub monthly_byte_cap: u64,
    /// Advisory domain lease TTL in seconds (default: 300s).
    pub lease_ttl_secs: u64,
    /// Minimum per-domain politeness delay between fetches in seconds (default: 2s).
    pub default_politeness_delay_secs: u64,
    /// Maximum URLs held in the local crawl frontier.
    pub max_frontier_urls: usize,
    /// Whether to fetch and strictly obey `robots.txt` directives (always `true` in prod).
    pub respect_robots_txt: bool,
    /// Automatically pause background crawling while foreground interactive searches execute.
    pub yield_to_foreground: bool,
}

impl Default for CrawlerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bandwidth_ceiling_bps: DEFAULT_CRAWL_BANDWIDTH_BPS,
            duty_cycle: 0.50,
            monthly_byte_cap: DEFAULT_CRAWL_MONTHLY_BYTES,
            lease_ttl_secs: DEFAULT_LEASE_TTL_SECS,
            default_politeness_delay_secs: 2,
            max_frontier_urls: 10_000,
            respect_robots_txt: true,
            yield_to_foreground: true,
        }
    }
}

impl CrawlerConfig {
    /// Effective average bytes/sec allowed under `bandwidth_ceiling_bps * duty_cycle`.
    pub fn effective_bytes_per_sec(&self) -> f64 {
        let bps = self.bandwidth_ceiling_bps.max(64_000) as f64;
        let duty = self.duty_cycle.clamp(0.05, 1.0);
        (bps / 8.0) * duty
    }
}

/// Adaptive revisit class controlling how soon a crawled page becomes eligible for refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevisitPolicy {
    /// 15 minutes
    BreakingNews,
    /// 3 hours
    ActivePublication,
    /// 24 hours
    FrequentlySearched,
    /// 7 days
    Documentation,
    /// 30 days
    General,
    /// 90 days
    Archive,
}

impl RevisitPolicy {
    pub fn interval_secs(self) -> u64 {
        match self {
            Self::BreakingNews => 15 * 60,
            Self::ActivePublication => 3 * 3600,
            Self::FrequentlySearched => 24 * 3600,
            Self::Documentation => 7 * 24 * 3600,
            Self::General => 30 * 24 * 3600,
            Self::Archive => 90 * 24 * 3600,
        }
    }

    /// Infer an appropriate revisit policy from URL structure and page metadata.
    pub fn infer_from_url(url: &str) -> Self {
        let lower = url.to_ascii_lowercase();
        if lower.contains("/docs") || lower.contains("docs.") || lower.contains("/reference") {
            Self::Documentation
        } else if lower.contains("/news") || lower.contains("/breaking") {
            Self::ActivePublication
        } else if lower.contains("/archive") || lower.contains("/wiki/") {
            Self::Archive
        } else {
            Self::General
        }
    }
}

/// Short-lived advisory domain crawl lease preventing duplicate peer crawling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlLease {
    pub domain: String,
    pub holder_node_id: String,
    pub acquired_at: u64,
    pub expires_at: u64,
}

impl CrawlLease {
    pub fn is_active(&self, now_unix: u64) -> bool {
        self.expires_at > now_unix
    }
}

/// Parsed `robots.txt` policy for a single domain.
#[derive(Debug, Clone, Default)]
pub struct RobotsRules {
    pub disallow: Vec<String>,
    pub allow: Vec<String>,
    pub crawl_delay_secs: Option<u64>,
}

impl RobotsRules {
    /// Parse a `robots.txt` body honoring `vineyard` / `vineyard/1.0` (if present) or `*` rules.
    pub fn parse(body: &str) -> Self {
        let mut specific = Self::default();
        let mut wildcard = Self::default();
        let mut has_specific = false;
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Section {
            None,
            Wildcard,
            Specific,
        }
        let mut section = Section::None;

        for raw_line in body.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((k, v)) = line.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "user-agent" => {
                    let ua = val.to_ascii_lowercase();
                    if ua == "*" {
                        section = Section::Wildcard;
                    } else if ua.contains("vineyard") {
                        section = Section::Specific;
                        has_specific = true;
                    } else {
                        section = Section::None;
                    }
                }
                "disallow" => {
                    if !val.is_empty() {
                        match section {
                            Section::Specific => specific.disallow.push(val.to_string()),
                            Section::Wildcard => wildcard.disallow.push(val.to_string()),
                            Section::None => {}
                        }
                    }
                }
                "allow" => {
                    if !val.is_empty() {
                        match section {
                            Section::Specific => specific.allow.push(val.to_string()),
                            Section::Wildcard => wildcard.allow.push(val.to_string()),
                            Section::None => {}
                        }
                    }
                }
                "crawl-delay" => {
                    if let Ok(secs) = val.parse::<f64>() {
                        let clamped = (secs.ceil() as u64).clamp(1, 300);
                        match section {
                            Section::Specific => specific.crawl_delay_secs = Some(clamped),
                            Section::Wildcard => wildcard.crawl_delay_secs = Some(clamped),
                            Section::None => {}
                        }
                    }
                }
                _ => {}
            }
        }

        if has_specific {
            specific
        } else {
            wildcard
        }
    }

    /// Evaluate longest-prefix `Allow` vs `Disallow` match for a URL path.
    pub fn is_allowed(&self, path: &str) -> bool {
        let mut best_disallow = 0usize;
        for rule in &self.disallow {
            if path.starts_with(rule.as_str()) {
                best_disallow = best_disallow.max(rule.len());
            }
        }
        if best_disallow == 0 {
            return true;
        }
        let mut best_allow = 0usize;
        for rule in &self.allow {
            if path.starts_with(rule.as_str()) {
                best_allow = best_allow.max(rule.len());
            }
        }
        best_allow >= best_disallow
    }
}

#[derive(Debug, Clone)]
struct CachedRobots {
    rules: RobotsRules,
    expires_at: u64,
}

#[derive(Debug, Clone)]
struct FrontierTask {
    url: String,
    domain: String,
    due_at: u64,
    policy: RevisitPolicy,
    last_content_hash: Option<String>,
    unchanged_streak: u32,
}

#[derive(Debug, Clone, Default)]
struct DomainState {
    next_allowed_at: u64,
    backoff_secs: u64,
    lease: Option<CrawlLease>,
}

struct BandwidthBudget {
    tokens_bytes: f64,
    max_burst_bytes: f64,
    last_refill: Instant,
    month_bucket: u64,
    monthly_bytes_used: u64,
}

impl BandwidthBudget {
    fn new(cfg: &CrawlerConfig) -> Self {
        let burst = (cfg.effective_bytes_per_sec() * 2.0).max(256_000.0);
        Self {
            tokens_bytes: burst,
            max_burst_bytes: burst,
            last_refill: Instant::now(),
            month_bucket: now_unix_secs() / (30 * 24 * 3600),
            monthly_bytes_used: 0,
        }
    }

    fn refill(&mut self, cfg: &CrawlerConfig) {
        let cur_month = now_unix_secs() / (30 * 24 * 3600);
        if cur_month != self.month_bucket {
            self.month_bucket = cur_month;
            self.monthly_bytes_used = 0;
        }
        let elapsed = self.last_refill.elapsed().as_secs_f64();
        self.last_refill = Instant::now();
        self.tokens_bytes =
            (self.tokens_bytes + elapsed * cfg.effective_bytes_per_sec()).min(self.max_burst_bytes);
    }

    fn can_spend(&mut self, cfg: &CrawlerConfig) -> bool {
        self.refill(cfg);
        self.monthly_bytes_used < cfg.monthly_byte_cap && self.tokens_bytes >= 1.0
    }

    fn record_bytes(&mut self, cfg: &CrawlerConfig, bytes: u64) {
        self.refill(cfg);
        self.monthly_bytes_used = self.monthly_bytes_used.saturating_add(bytes);
        self.tokens_bytes = (self.tokens_bytes - bytes as f64).max(-self.max_burst_bytes);
    }
}

/// Live telemetry snapshot exposed by `GET /v1/crawler/stats`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlerStats {
    pub enabled: bool,
    pub bandwidth_ceiling_mbps: f64,
    pub duty_cycle: f64,
    pub monthly_bytes_used: u64,
    pub monthly_byte_cap: u64,
    pub frontier_size: usize,
    pub active_leases: usize,
    pub pages_crawled: u64,
    pub pages_published: u64,
    pub pages_unchanged: u64,
    pub robots_blocked: u64,
    pub backoff_events: u64,
}

/// Outcome of a single autonomous background crawl step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrawlTickOutcome {
    Disabled,
    YieldedToForeground,
    BudgetExhausted,
    FrontierEmpty,
    WaitingForPoliteness,
    RobotsDisallowed(String),
    BackoffTriggered { domain: String, retry_after_secs: u64 },
    Unchanged(String),
    Published(String),
    Skipped(String),
}

/// Curated diverse public open-web starting hubs so a fresh `vineyardd` begins crawling
/// immediately across many independent domains without stalling on external seed APIs.
const DEFAULT_BOOTSTRAP_SEEDS: &[&str] = &[
    "https://en.wikipedia.org/wiki/Portal:Technology",
    "https://en.wikipedia.org/wiki/Portal:Science",
    "https://en.wikipedia.org/wiki/Portal:Mathematics",
    "https://en.wikipedia.org/wiki/Portal:History",
    "https://www.rust-lang.org/",
    "https://webassembly.org/",
    "https://developer.mozilla.org/en-US/docs/Web",
    "https://www.w3.org/TR/",
    "https://datatracker.ietf.org/",
    "https://www.rfc-editor.org/",
    "https://arxiv.org/list/cs.DC/recent",
    "https://docs.python.org/3/",
    "https://go.dev/doc/",
    "https://ziglang.org/documentation/master/",
    "https://sqlite.org/docs.html",
    "https://www.postgresql.org/docs/current/",
    "https://www.kernel.org/doc/html/latest/",
    "https://news.ycombinator.com/",
    "https://lobste.rs/",
    "https://grexie.com/",
];

const MAX_FRONTIER_URLS_PER_DOMAIN: usize = 32;
const MAX_VISITED_URLS: usize = 50_000;

fn is_crawlable_html_url(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw) else {
        return false;
    };
    if !matches!(u.scheme(), "http" | "https") {
        return false;
    }
    let path_lower = u.path().to_ascii_lowercase();
    const SKIP_EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif", ".css", ".js",
        ".mjs", ".cjs", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip", ".tar",
        ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".mp3", ".mp4", ".webm", ".ogg", ".wav",
        ".mov", ".avi", ".wasm", ".solid", ".json", ".xml", ".rss", ".atom", ".dmg", ".exe",
    ];
    !SKIP_EXTS.iter().any(|ext| path_lower.ends_with(ext))
}

/// Unified internal state protected by a single Mutex (prevents any lock-order deadlock
/// across concurrent crawler workers, foreground search link feeding, and stats queries).
#[derive(Default)]
struct CrawlerState {
    frontier: VecDeque<FrontierTask>,
    in_frontier: HashSet<String>,
    visited_urls: HashSet<String>,
    domain_queued_counts: HashMap<String, usize>,
    domain_state: HashMap<String, DomainState>,
}

/// Autonomous background crawler owned by a `VineyardNode`.
pub struct AutonomousCrawler {
    cfg: CrawlerConfig,
    node_id_hex: String,
    state: Mutex<CrawlerState>,
    robots_cache: Mutex<HashMap<String, CachedRobots>>,
    budget: Mutex<BandwidthBudget>,
    pages_crawled: AtomicU64,
    pages_published: AtomicU64,
    pages_unchanged: AtomicU64,
    robots_blocked: AtomicU64,
    backoff_events: AtomicU64,
}

impl AutonomousCrawler {
    pub fn new(cfg: CrawlerConfig, node_id_hex: String) -> Arc<Self> {
        let budget = BandwidthBudget::new(&cfg);
        Arc::new(Self {
            cfg,
            node_id_hex,
            state: Mutex::new(CrawlerState::default()),
            robots_cache: Mutex::new(HashMap::new()),
            budget: Mutex::new(budget),
            pages_crawled: AtomicU64::new(0),
            pages_published: AtomicU64::new(0),
            pages_unchanged: AtomicU64::new(0),
            robots_blocked: AtomicU64::new(0),
            backoff_events: AtomicU64::new(0),
        })
    }

    pub fn config(&self) -> &CrawlerConfig {
        &self.cfg
    }

    /// Enqueue a public URL into the autonomous crawl frontier (deduplicated, filtered for HTML,
    /// and capped per domain so the frontier fans out across diverse public websites).
    pub fn enqueue_url(&self, raw_url: &str, policy: RevisitPolicy) -> bool {
        if !is_crawlable_html_url(raw_url) {
            return false;
        }
        let Ok(canonical) = normalize_url(raw_url) else {
            return false;
        };
        let Ok(domain) = normalize_domain(&canonical) else {
            return false;
        };
        let mut st = self.state.lock().expect("crawler state lock");
        if st.visited_urls.contains(&canonical) {
            return false;
        }
        let dom_count = st.domain_queued_counts.get(&domain).copied().unwrap_or(0);
        if st.frontier.len() >= self.cfg.max_frontier_urls
            || dom_count >= MAX_FRONTIER_URLS_PER_DOMAIN
            || !st.in_frontier.insert(canonical.clone())
        {
            return false;
        }
        *st.domain_queued_counts.entry(domain.clone()).or_insert(0) += 1;
        st.frontier.push_back(FrontierTask {
            url: canonical,
            domain,
            due_at: now_unix_secs(),
            policy,
            last_content_hash: None,
            unchanged_streak: 0,
        });
        true
    }

    /// Record an external peer's advisory domain lease so this node avoids duplicate crawling.
    pub fn observe_peer_lease(&self, lease: CrawlLease) {
        let mut st = self.state.lock().expect("crawler state lock");
        let entry = st.domain_state.entry(lease.domain.clone()).or_default();
        entry.lease = Some(lease);
    }

    /// Snapshot live crawler statistics.
    pub fn stats(&self) -> CrawlerStats {
        let now = now_unix_secs();
        let (frontier_size, active_leases) = {
            let st = self.state.lock().expect("crawler state lock");
            let fs = st.frontier.len();
            let al = st
                .domain_state
                .values()
                .filter(|d| d.lease.as_ref().map(|l| l.is_active(now)).unwrap_or(false))
                .count();
            (fs, al)
        };
        let monthly_bytes_used = {
            let mut b = self.budget.lock().expect("budget lock");
            b.refill(&self.cfg);
            b.monthly_bytes_used
        };
        CrawlerStats {
            enabled: self.cfg.enabled,
            bandwidth_ceiling_mbps: self.cfg.bandwidth_ceiling_bps as f64 / 1_000_000.0,
            duty_cycle: self.cfg.duty_cycle,
            monthly_bytes_used,
            monthly_byte_cap: self.cfg.monthly_byte_cap,
            frontier_size,
            active_leases,
            pages_crawled: self.pages_crawled.load(Ordering::Relaxed),
            pages_published: self.pages_published.load(Ordering::Relaxed),
            pages_unchanged: self.pages_unchanged.load(Ordering::Relaxed),
            robots_blocked: self.robots_blocked.load(Ordering::Relaxed),
            backoff_events: self.backoff_events.load(Ordering::Relaxed),
        }
    }

    /// Execute one polite, bandwidth-metered autonomous crawl tick.
    pub async fn crawl_next_one(&self, node: &VineyardNode) -> CrawlTickOutcome {
        if !self.cfg.enabled {
            return CrawlTickOutcome::Disabled;
        }
        if self.cfg.yield_to_foreground && node.active_foreground_searches() > 0 {
            return CrawlTickOutcome::YieldedToForeground;
        }
        {
            let mut b = self.budget.lock().expect("budget lock");
            if !b.can_spend(&self.cfg) {
                return CrawlTickOutcome::BudgetExhausted;
            }
        }

        let now = now_unix_secs();
        let task = match self.pop_next_ready_task(now) {
            PopResult::Ready(t) => t,
            PopResult::WaitingForPoliteness => return CrawlTickOutcome::WaitingForPoliteness,
            PopResult::Empty => return CrawlTickOutcome::FrontierEmpty,
        };

        // Mark URL as visited (bounded) so dead/non-HTML links aren't re-fetched in a loop
        {
            let mut st = self.state.lock().expect("crawler state lock");
            if st.visited_urls.len() >= MAX_VISITED_URLS {
                st.visited_urls.clear();
            }
            st.visited_urls.insert(task.url.clone());
        }

        // Check local domain blocklist before touching the network
        if node.is_domain_blocked(&task.domain) || node.dht().is_tombstoned(&task.url) {
            return CrawlTickOutcome::Skipped(task.url);
        }

        // Fetch / evaluate `robots.txt` for politeness (bounded 4s timeout)
        let mut domain_delay = self.cfg.default_politeness_delay_secs;
        if self.cfg.respect_robots_txt {
            let rules = self.get_or_fetch_robots(node, &task.domain).await;
            if let Some(cd) = rules.crawl_delay_secs {
                domain_delay = domain_delay.max(cd);
            }
            let path = Url::parse(&task.url)
                .map(|u| u.path().to_string())
                .unwrap_or_else(|_| "/".into());
            if !rules.is_allowed(&path) {
                self.robots_blocked.fetch_add(1, Ordering::Relaxed);
                return CrawlTickOutcome::RobotsDisallowed(task.url);
            }
        }

        // Refresh short-lived advisory lease + politeness window (incorporating robots Crawl-delay)
        {
            let mut cs = self.state.lock().expect("crawler state lock");
            let st = cs.domain_state.entry(task.domain.clone()).or_default();
            st.next_allowed_at = now_unix_secs().saturating_add(domain_delay);
            st.lease = Some(CrawlLease {
                domain: task.domain.clone(),
                holder_node_id: self.node_id_hex.clone(),
                acquired_at: now_unix_secs(),
                expires_at: now_unix_secs().saturating_add(self.cfg.lease_ttl_secs),
            });
        }

        // Fetch raw page via SSRF-safe fetcher with a clean 6s background timeout
        let raw = match tokio::time::timeout(
            Duration::from_secs(6),
            node.verifier().fetch_raw(&task.url),
        )
        .await
        {
            Ok(Ok(r)) => r,
            _ => return CrawlTickOutcome::Skipped(task.url),
        };
        {
            let mut b = self.budget.lock().expect("budget lock");
            b.record_bytes(&self.cfg, raw.body.len() as u64);
        }

        // Exponential backoff on HTTP 429 / 503
        if raw.http_status == 429 || raw.http_status == 503 {
            let retry_after = {
                let mut cs = self.state.lock().expect("crawler state lock");
                let st = cs.domain_state.entry(task.domain.clone()).or_default();
                let next_bo = if st.backoff_secs == 0 {
                    30
                } else {
                    (st.backoff_secs * 2).min(3600)
                };
                st.backoff_secs = next_bo;
                st.next_allowed_at = now_unix_secs().saturating_add(next_bo);
                next_bo
            };
            self.backoff_events.fetch_add(1, Ordering::Relaxed);
            let domain_name = task.domain.clone();
            self.requeue_task(FrontierTask {
                due_at: now_unix_secs().saturating_add(retry_after),
                ..task
            });
            return CrawlTickOutcome::BackoffTriggered {
                domain: domain_name,
                retry_after_secs: retry_after,
            };
        }

        // Reset backoff after a healthy non-throttled response
        {
            let mut cs = self.state.lock().expect("crawler state lock");
            if let Some(st) = cs.domain_state.get_mut(&task.domain) {
                st.backoff_secs = 0;
            }
        }

        if raw.http_status == 304 {
            self.pages_unchanged.fetch_add(1, Ordering::Relaxed);
            let next_streak = task.unchanged_streak.saturating_add(1);
            let adaptive_secs = (task.policy.interval_secs() << next_streak.min(3))
                .min(180 * 24 * 3600);
            let unchanged_url = task.url.clone();
            self.requeue_task(FrontierTask {
                due_at: now_unix_secs().saturating_add(adaptive_secs),
                unchanged_streak: next_streak,
                ..task
            });
            return CrawlTickOutcome::Unchanged(unchanged_url);
        }

        if !(200..400).contains(&raw.http_status) {
            return CrawlTickOutcome::Skipped(task.url);
        }

        // Extract & verify inside the real Solid WASI Preview 2 sandbox
        let sandbox_report = match node.verifier().extract_in_solid_sandbox(&raw).await {
            Ok(rep) => rep,
            Err(_) => return CrawlTickOutcome::Skipped(task.url),
        };
        let doc = sandbox_report.document;
        self.pages_crawled.fetch_add(1, Ordering::Relaxed);

        if doc.noindex || node.dht().is_tombstoned(&doc.url) {
            return CrawlTickOutcome::Skipped(doc.url);
        }

        // Content-hash deduplication: adaptive backoff when page hasn't changed
        if task.last_content_hash.as_deref() == Some(doc.content_hash.as_str()) {
            self.pages_unchanged.fetch_add(1, Ordering::Relaxed);
            let next_streak = task.unchanged_streak.saturating_add(1);
            let adaptive_secs = (task.policy.interval_secs() << next_streak.min(3))
                .min(180 * 24 * 3600);
            self.requeue_task(FrontierTask {
                due_at: now_unix_secs().saturating_add(adaptive_secs),
                unchanged_streak: next_streak,
                ..task
            });
            return CrawlTickOutcome::Unchanged(doc.url);
        }

        // Local Firewater/Vineyard scoring (reject spam & prompt-injection pages)
        let scores = node
            .score_document(&ScoringContext {
                query: &doc.title,
                document: &doc,
                expected_content_hash: None,
                verified_live: true,
                attestation_count: 0,
                corroborating_domains: 1,
                indexed_at: now_unix_secs(),
                now_unix: now_unix_secs(),
                domain_trust_prior: 0.5,
            })
            .await;

        if scores.spam >= 0.70 || scores.injection > 0.70 {
            return CrawlTickOutcome::Skipped(doc.url);
        }

        // Cache domain favicon & publish signed DocumentRecord to Vineyard DHT
        let _ = node
            .resolve_favicon(&task.domain, &doc.final_url, doc.favicon_url.as_deref(), true)
            .await;

        let rec = node.build_signed_document_record(&doc);
        let published = node.dht().publish_document(rec).await.is_ok();
        if published {
            let total_pub = self.pages_published.fetch_add(1, Ordering::Relaxed) + 1;
            if total_pub % 25 == 0 {
                let st = self.stats();
                eprintln!(
                    "[vineyardd] crawler progress: crawled={} published={} frontier={} active_domains={} traffic={:.2} MiB",
                    st.pages_crawled,
                    st.pages_published,
                    st.frontier_size,
                    st.active_leases,
                    st.monthly_bytes_used as f64 / (1024.0 * 1024.0),
                );
            }
        }

        // Enqueue newly discovered public links, prioritizing cross-domain links so the
        // autonomous crawler fans out organically across many independent websites!
        if let Ok(base) = Url::parse(&doc.final_url) {
            let mut cross_domain: Vec<String> = Vec::new();
            let mut same_domain: Vec<String> = Vec::new();
            for href in doc.links.iter().take(64) {
                if let Ok(mut joined) = base.join(href) {
                    joined.set_fragment(None);
                    if !is_crawlable_html_url(joined.as_str()) {
                        continue;
                    }
                    let link_dom = normalize_domain(joined.as_str()).unwrap_or_default();
                    if link_dom.is_empty() {
                        continue;
                    }
                    if link_dom != task.domain {
                        if cross_domain.len() < 16 {
                            cross_domain.push(joined.to_string());
                        }
                    } else if same_domain.len() < 8 {
                        same_domain.push(joined.to_string());
                    }
                }
            }
            for u in cross_domain.into_iter().chain(same_domain.into_iter()) {
                let policy = RevisitPolicy::infer_from_url(&u);
                self.enqueue_url(&u, policy);
            }
        }

        // Schedule adaptive revisit of this URL
        let revisit_secs = task.policy.interval_secs();
        self.requeue_task(FrontierTask {
            due_at: now_unix_secs().saturating_add(revisit_secs),
            last_content_hash: Some(doc.content_hash),
            unchanged_streak: 0,
            ..task
        });

        if published {
            CrawlTickOutcome::Published(doc.url)
        } else {
            CrawlTickOutcome::Skipped(doc.url)
        }
    }

    /// Spawn the cooperative multi-worker background crawling loop on Tokio.
    ///
    /// - Immediately seeds the frontier with diverse open public web hubs at startup so crawling
    ///   begins within seconds (zero 5-minute stall waiting on external CDX endpoints).
    /// - Runs 4 concurrent domain-polite workers across independent domains, strictly obeying
    ///   `robots.txt`, per-domain politeness delays, the 4 Mbps bandwidth ceiling, and automatic
    ///   yielding whenever interactive foreground searches run.
    /// - Periodically tops up the frontier from Common Crawl's CDX index when frontier depth is low.
    pub fn spawn_background_loop(self: Arc<Self>, node: Arc<VineyardNode>) {
        if !self.cfg.enabled {
            return;
        }
        // Immediately seed diverse public hubs so the crawler gets moving right away
        let mut seeded = 0usize;
        for url in DEFAULT_BOOTSTRAP_SEEDS {
            if self.enqueue_url(url, RevisitPolicy::infer_from_url(url)) {
                seeded += 1;
            }
        }
        eprintln!(
            "[vineyardd] autonomous background crawler active (workers=4, ceiling={:.1} Mbps, duty={:.0}%, monthly_cap={} GiB, bootstrap_seeds={seeded})",
            self.cfg.bandwidth_ceiling_bps as f64 / 1_000_000.0,
            self.cfg.duty_cycle * 100.0,
            self.cfg.monthly_byte_cap / (1024 * 1024 * 1024),
        );

        // Background Common Crawl frontier top-up task (runs independently so slow CDX never blocks crawling)
        {
            let crawler = self.clone();
            let node_ref = node.clone();
            tokio::spawn(async move {
                const CC_SEED_PATTERNS: &[&str] = &[
                    "developer.mozilla.org/en-US/docs/WebAssembly/*",
                    "rust-lang.org/*",
                    "webassembly.org/*",
                    "w3.org/TR/*",
                    "ietf.org/*",
                    "sqlite.org/*",
                ];
                let cc = vineyard_providers::CommonCrawlProvider::new();
                let mut cursor = 0usize;
                loop {
                    tokio::time::sleep(Duration::from_secs(45)).await;
                    if node_ref.active_foreground_searches() > 0 {
                        continue;
                    }
                    if crawler.stats().frontier_size >= 120 {
                        continue;
                    }
                    let pattern = CC_SEED_PATTERNS[cursor % CC_SEED_PATTERNS.len()];
                    cursor = cursor.wrapping_add(1);
                    if let Ok(urls) = cc.fetch_seed_urls(pattern, 20).await {
                        let mut added = 0usize;
                        for u in urls {
                            if crawler.enqueue_url(&u, RevisitPolicy::infer_from_url(&u)) {
                                added += 1;
                            }
                        }
                        if added > 0 {
                            eprintln!(
                                "[vineyardd] seeded autonomous crawler frontier with {added} Common Crawl URLs ({pattern})"
                            );
                        }
                    }
                }
            });
        }

        // Spawn 4 cooperative concurrent workers (each atomically claims a distinct ready domain)
        for worker_idx in 0..4usize {
            let crawler = self.clone();
            let node_ref = node.clone();
            tokio::spawn(async move {
                // Slight stagger on startup so workers spread out cleanly
                tokio::time::sleep(Duration::from_millis((worker_idx as u64) * 350)).await;
                loop {
                    match crawler.crawl_next_one(&node_ref).await {
                        CrawlTickOutcome::Published(_) | CrawlTickOutcome::Unchanged(_) => {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        CrawlTickOutcome::YieldedToForeground => {
                            tokio::time::sleep(Duration::from_millis(400)).await;
                        }
                        CrawlTickOutcome::WaitingForPoliteness => {
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                        CrawlTickOutcome::FrontierEmpty | CrawlTickOutcome::BudgetExhausted => {
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        _ => {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
            });
        }
    }

    fn pop_next_ready_task(&self, now_unix: u64) -> PopResult {
        let mut cs = self.state.lock().expect("crawler state lock");
        if cs.frontier.is_empty() {
            return PopResult::Empty;
        }
        let len = cs.frontier.len();
        for _ in 0..len {
            let Some(task) = cs.frontier.pop_front() else {
                break;
            };
            let domain_ready = cs
                .domain_state
                .get(&task.domain)
                .map(|st| {
                    let lease_free = st
                        .lease
                        .as_ref()
                        .map(|l| !l.is_active(now_unix) || l.holder_node_id == self.node_id_hex)
                        .unwrap_or(true);
                    lease_free && st.next_allowed_at <= now_unix
                })
                .unwrap_or(true);
            if task.due_at <= now_unix && domain_ready {
                // Reserve this domain immediately under the single state lock so concurrent
                // workers pick different domains without any lock-order inversion!
                let st = cs.domain_state.entry(task.domain.clone()).or_default();
                st.next_allowed_at =
                    now_unix.saturating_add(self.cfg.default_politeness_delay_secs);
                cs.in_frontier.remove(&task.url);
                if let Some(c) = cs.domain_queued_counts.get_mut(&task.domain) {
                    *c = c.saturating_sub(1);
                }
                return PopResult::Ready(task);
            }
            cs.frontier.push_back(task);
        }
        PopResult::WaitingForPoliteness
    }

    fn requeue_task(&self, task: FrontierTask) {
        let mut cs = self.state.lock().expect("crawler state lock");
        if cs.frontier.len() < self.cfg.max_frontier_urls && cs.in_frontier.insert(task.url.clone())
        {
            *cs.domain_queued_counts
                .entry(task.domain.clone())
                .or_insert(0) += 1;
            cs.frontier.push_back(task);
        }
    }

    async fn get_or_fetch_robots(&self, node: &VineyardNode, domain: &str) -> RobotsRules {
        let now = now_unix_secs();
        {
            let cache = self.robots_cache.lock().expect("robots cache lock");
            if let Some(entry) = cache.get(domain) {
                if entry.expires_at > now {
                    return entry.rules.clone();
                }
            }
        }
        let robots_url = format!("https://{domain}/robots.txt");
        let rules = match tokio::time::timeout(
            Duration::from_secs(4),
            node.verifier().fetch_raw(&robots_url),
        )
        .await
        {
            Ok(Ok(raw)) if (200..300).contains(&raw.http_status) => {
                let text = String::from_utf8_lossy(&raw.body);
                RobotsRules::parse(&text)
            }
            _ => RobotsRules::default(),
        };
        self.robots_cache.lock().expect("robots cache lock").insert(
            domain.to_string(),
            CachedRobots {
                rules: rules.clone(),
                expires_at: now + ROBOTS_CACHE_TTL_SECS,
            },
        );
        rules
    }
}

enum PopResult {
    Ready(FrontierTask),
    WaitingForPoliteness,
    Empty,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_enqueue_and_pop_never_deadlocks() {
        let mut cfg = CrawlerConfig::default();
        cfg.enabled = true;
        cfg.default_politeness_delay_secs = 0;
        let crawler = AutonomousCrawler::new(cfg, "node_test".into());

        let mut handles = Vec::new();
        for t in 0..4usize {
            let c = crawler.clone();
            handles.push(std::thread::spawn(move || {
                for i in 0..500usize {
                    let url = format!("https://d{}.example/page-{i}", (t * 500 + i) % 40);
                    c.enqueue_url(&url, RevisitPolicy::General);
                    let _ = c.pop_next_ready_task(now_unix_secs());
                    let _ = c.stats();
                }
            }));
        }
        for h in handles {
            h.join().expect("thread must not panic or deadlock");
        }
    }
}
