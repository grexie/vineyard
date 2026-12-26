use crate::crawler::{AutonomousCrawler, CrawlerConfig, CrawlerStats, RevisitPolicy};
use crate::policy::LocalPolicy;
use crate::verifier::{PageFetcher, SolidVerifier, VerifierConfig};
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Semaphore;
use url::Url;
use vineyard_core::crypto::prefixed_sha256;
use vineyard_core::record::{now_unix_secs, DEFAULT_RECORD_TTL_SECS};
use vineyard_core::{
    classify_query_privacy, extract_terms, normalize_domain, normalize_url, AttestationRecord,
    AttestationStatus, DeletionTombstone, DiscoverySource, DocumentRecord, ExtractedDocument,
    FaviconRecord, HashEmbedder, HeuristicScorer, ManifestRecord, NodeIdentity, QueryPrivacyClass,
    Result, Scorer, ScoringContext, SemanticCodebook, SemanticEmbedder, VerifiedResult,
    VineyardError, VINEYARD_EXTRACTOR_VERSION, VINEYARD_RECORD_VERSION,
};
use vineyard_dht::{DhtNode, DhtNodeConfig, DhtStats, DhtTransport, HttpDhtTransport};
use vineyard_providers::{ProviderInfo, ProviderRegistry, SearchProvider};

const DEFAULT_FAVICON_TTL_SECS: u64 = 30 * 24 * 3600;

/// Options for crawling a domain or seed URL directly into the Vineyard DHT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlOptions {
    #[serde(default = "default_crawl_max_pages")]
    pub max_pages: usize,
    #[serde(default = "default_crawl_max_depth")]
    pub max_depth: usize,
}

fn default_crawl_max_pages() -> usize {
    12
}

fn default_crawl_max_depth() -> usize {
    2
}

impl Default for CrawlOptions {
    fn default() -> Self {
        Self {
            max_pages: default_crawl_max_pages(),
            max_depth: default_crawl_max_depth(),
        }
    }
}

/// Summary returned after crawling a domain/URL into the Vineyard DHT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlResponse {
    pub seed_url: String,
    pub domain: String,
    pub crawled_count: usize,
    pub published_count: usize,
    pub skipped_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_data_uri: Option<String>,
    pub pages: Vec<VerifiedResult>,
}

/// Detect when a search input is directly a public URL or bare domain (e.g. `fortitude.grexie.com`
/// or `https://fortitude.grexie.com/docs`) so Vineyard can crawl it and add its pages to the DHT.
pub fn detect_direct_domain_or_url(input: &str) -> Option<String> {
    let q = input.trim();
    if q.is_empty() || q.chars().any(char::is_whitespace) {
        return None;
    }
    if q.starts_with("http://") || q.starts_with("https://") {
        let canonical = normalize_url(q).ok()?;
        let parsed = Url::parse(&canonical).ok()?;
        let host = parsed.host_str()?;
        if host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok() {
            return None;
        }
        return Some(canonical);
    }
    // Reject emails, file paths, or arbitrary tokens
    if q.contains('@') || q.contains('\\') || q.starts_with('/') || q.starts_with('.') {
        return None;
    }
    let host_part = q
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if !host_part.contains('.') || host_part.contains(':') {
        return None;
    }
    if host_part.eq_ignore_ascii_case("localhost") || host_part.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host_part.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return None;
        }
    }
    let tld = labels.last()?.to_ascii_lowercase();
    if tld.len() < 2 || tld.len() > 24 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    // Avoid treating common non-TLD code/document filenames (e.g. `Cargo.toml`, `styles.css`) as domains
    const NON_DOMAIN_EXTS: &[&str] = &[
        "txt", "json", "toml", "yaml", "yml", "lock", "css", "js", "ts", "tsx", "jsx", "html",
        "htm", "png", "jpg", "jpeg", "svg", "gif", "webp", "ico", "pdf", "wasm", "solid", "cpp",
        "hpp", "java", "xml", "csv", "sql", "env", "log", "zip", "tar", "gz", "mp3", "mp4",
    ];
    if NON_DOMAIN_EXTS.contains(&tld.as_str()) {
        return None;
    }
    normalize_url(&format!("https://{q}")).ok()
}

fn is_crawlable_page_url(url: &Url) -> bool {
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let path_lower = url.path().to_ascii_lowercase();
    const SKIP_EXTS: &[&str] = &[
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif", ".css", ".js",
        ".mjs", ".cjs", ".map", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".pdf", ".zip", ".tar",
        ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".mp3", ".mp4", ".webm", ".ogg", ".wav",
        ".mov", ".avi", ".wasm", ".solid", ".json", ".xml", ".rss", ".atom", ".dmg", ".exe",
    ];
    !SKIP_EXTS.iter().any(|ext| path_lower.ends_with(ext))
}

/// Query execution privacy & routing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    /// Default mode: searches BOTH the Vineyard DHT and locally configured search provider(s)
    /// for public queries, merging and ranking all Solid-verified results (sensitive/local queries
    /// bypass the DHT and never publish).
    #[default]
    Auto,
    /// Query Vineyard DHT only (zero commercial provider API calls).
    DhtOnly,
    /// Query locally configured search provider(s) only without emitting DHT lookups.
    ProviderOnly,
}

/// Per-query execution options passed by `pinotd`, `vineyardd`, or `vineyard.grexie.com`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchOptions {
    #[serde(default)]
    pub mode: SearchMode,
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Optional explicit local provider name (e.g. `"tavily"`, `"brave"`, `"searxng"`, `"exa"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Override whether verified public provider discoveries are contributed to the DHT.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_discoveries: Option<bool>,
    /// Override minimum verified composite quality before falling back to a local provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_quality_threshold: Option<f64>,
    /// Optional tight wall-clock budget (ms) for low-latency gateways like MCP (returns verified
    /// results ready within the deadline without stalling on slow origins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_budget_ms: Option<u64>,
    /// Skip favicon resolution (used by text-only MCP callers for lower latency).
    #[serde(default)]
    pub skip_favicons: bool,
}

fn default_limit() -> usize {
    8
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            mode: SearchMode::Auto,
            limit: default_limit(),
            provider: None,
            publish_discoveries: None,
            min_quality_threshold: None,
            fast_budget_ms: None,
            skip_favicons: false,
        }
    }
}

/// Streaming event emitted incrementally as Vineyard assesses privacy, queries the DHT,
/// verifies candidates inside Solid, and optionally falls back to a local provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SearchEvent {
    PrivacyAssessed {
        privacy_class: QueryPrivacyClass,
        used_dht: bool,
    },
    Result {
        result: VerifiedResult,
    },
    Complete {
        response: SearchResponse,
    },
}

/// Complete verified search response returned to `pinotd` / `vineyard.grexie.com`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub privacy_class: QueryPrivacyClass,
    pub privacy_reasons: Vec<String>,
    pub used_dht: bool,
    pub used_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_providers: Vec<String>,
    pub dht_candidate_count: usize,
    pub published_count: usize,
    pub results: Vec<VerifiedResult>,
}

/// Top-level configuration for a `VineyardNode`.
#[derive(Debug, Clone)]
pub struct VineyardConfig {
    pub dht: DhtNodeConfig,
    pub verifier: VerifierConfig,
    pub policy: LocalPolicy,
    /// Maximum number of concurrent live origin fetches + Solid sandbox verifications per node.
    pub max_concurrent_verifications: usize,
    /// Maximum number of DHT/provider candidates verified live per search request.
    pub max_candidates_verified_per_search: usize,
    /// Minimum verified DHT results required before skipping local provider fallback.
    pub min_verified_dht_results: usize,
    /// Minimum top composite score required from verified DHT results before skipping fallback.
    pub min_dht_quality_threshold: f64,
    /// Anti-Sybil PoW leading-zero bits mined when publishing records to the DHT.
    pub publish_pow_bits: u32,
    /// TTL (seconds) for newly published DHT records.
    pub publish_ttl_secs: u64,
    /// Autonomous distributed background crawler configuration (4 Mbps default ceiling).
    pub crawler: CrawlerConfig,
}

impl Default for VineyardConfig {
    fn default() -> Self {
        Self {
            dht: DhtNodeConfig::default(),
            verifier: VerifierConfig::default(),
            policy: LocalPolicy::default(),
            max_concurrent_verifications: 8,
            max_candidates_verified_per_search: 18,
            min_verified_dht_results: 3,
            min_dht_quality_threshold: 0.45,
            publish_pow_bits: 8,
            publish_ttl_secs: DEFAULT_RECORD_TTL_SECS,
            crawler: CrawlerConfig::default(),
        }
    }
}

impl VineyardConfig {
    /// Strict low-resource preset designed for hosted `vineyard.grexie.com` gateways so
    /// Grexie-owned infrastructure stays cheap and predictable under public traffic.
    pub fn low_resource_hosted() -> Self {
        Self {
            dht: DhtNodeConfig {
                store: vineyard_dht::DhtStoreConfig::low_resource_hosted(),
                decoy_lookups_per_query: 1,
                ..DhtNodeConfig::default()
            },
            verifier: VerifierConfig::low_resource_hosted(),
            policy: LocalPolicy {
                ephemeral_publish_identity: true,
                allow_dht_publish: true,
                allow_dht_attestations: true,
                ..LocalPolicy::default()
            },
            max_concurrent_verifications: 3,
            max_candidates_verified_per_search: 6,
            min_verified_dht_results: 2,
            min_dht_quality_threshold: 0.35,
            publish_pow_bits: 10,
            publish_ttl_secs: DEFAULT_RECORD_TTL_SECS,
            crawler: CrawlerConfig::default(),
        }
    }
}

/// Core Solid-backed Vineyard node orchestrating DHT discovery, live Solid-sandboxed
/// verification, local Firewater-compatible scoring, pluggable local provider fallback,
/// and privacy-preserving DHT publication.
///
/// **Zero local search-result caching**: individual search results are never cached locally.
/// Discovery is strictly a function of the Vineyard DHT and live local verification.
pub struct VineyardNode {
    cfg: VineyardConfig,
    identity: NodeIdentity,
    dht: Arc<DhtNode>,
    verifier: Arc<SolidVerifier>,
    providers: Arc<RwLock<ProviderRegistry>>,
    scorer: Arc<dyn Scorer>,
    embedder: Arc<dyn SemanticEmbedder>,
    codebook: SemanticCodebook,
    policy: Arc<RwLock<LocalPolicy>>,
    verify_semaphore: Arc<Semaphore>,
    crawler: Arc<AutonomousCrawler>,
    foreground_searches: Arc<AtomicUsize>,
}

impl VineyardNode {
    /// Create a production `VineyardNode` using HTTP DHT transport, SSRF-safe Solid verifier,
    /// environment-configured local providers (`TAVILY_API_KEY`, `BRAVE_API_KEY`, `EXA_API_KEY`,
    /// `SEARXNG_URL`), and the default `HeuristicScorer`.
    pub fn new(cfg: VineyardConfig) -> Result<Arc<Self>> {
        let identity = NodeIdentity::generate();
        let transport: Arc<dyn DhtTransport> = Arc::new(HttpDhtTransport::default());
        let verifier = Arc::new(SolidVerifier::new(cfg.verifier.clone())?);
        let providers = ProviderRegistry::from_env();
        Ok(Self::with_components(
            identity,
            cfg,
            transport,
            verifier,
            providers,
            Arc::new(HeuristicScorer::default()),
            Arc::new(HashEmbedder::default()),
        ))
    }

    /// Construct a `VineyardNode` with custom transport, Solid fetcher, providers, scorer
    /// (e.g. a `solid-firewater` adapter from `pinotd`), and semantic embedder.
    pub fn with_components(
        identity: NodeIdentity,
        cfg: VineyardConfig,
        transport: Arc<dyn DhtTransport>,
        verifier: Arc<SolidVerifier>,
        providers: ProviderRegistry,
        scorer: Arc<dyn Scorer>,
        embedder: Arc<dyn SemanticEmbedder>,
    ) -> Arc<Self> {
        let dht = DhtNode::new(&identity, cfg.dht.clone(), transport);
        let sem = Arc::new(Semaphore::new(cfg.max_concurrent_verifications.max(1)));
        let policy = Arc::new(RwLock::new(cfg.policy.clone()));
        let codebook = SemanticCodebook::deterministic(
            &cfg.dht.store.semantic_codebook_version,
            256,
            embedder.dimension(),
        );
        let crawler = AutonomousCrawler::new(cfg.crawler.clone(), dht.node_id().to_hex());
        Arc::new(Self {
            cfg,
            identity,
            dht,
            verifier,
            providers: Arc::new(RwLock::new(providers)),
            scorer,
            embedder,
            codebook,
            policy,
            verify_semaphore: sem,
            crawler,
            foreground_searches: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Convenience constructor allowing custom `PageFetcher` (e.g. `TunneledPageFetcher` or
    /// `InMemoryPageFetcher`) while keeping the real Solid `wasip2` sandbox.
    pub fn with_fetcher_and_transport(
        identity: NodeIdentity,
        cfg: VineyardConfig,
        transport: Arc<dyn DhtTransport>,
        fetcher: Arc<dyn PageFetcher>,
        providers: ProviderRegistry,
    ) -> Result<Arc<Self>> {
        let verifier = Arc::new(SolidVerifier::with_fetcher(cfg.verifier.clone(), fetcher)?);
        Ok(Self::with_components(
            identity,
            cfg,
            transport,
            verifier,
            providers,
            Arc::new(HeuristicScorer::default()),
            Arc::new(HashEmbedder::default()),
        ))
    }

    pub fn dht(&self) -> &Arc<DhtNode> {
        &self.dht
    }

    pub fn verifier(&self) -> &Arc<SolidVerifier> {
        &self.verifier
    }

    pub fn crawler(&self) -> &Arc<AutonomousCrawler> {
        &self.crawler
    }

    pub fn crawler_stats(&self) -> CrawlerStats {
        self.crawler.stats()
    }

    pub fn start_autonomous_crawler(self: &Arc<Self>) {
        self.crawler.clone().spawn_background_loop(self.clone());
    }

    pub(crate) fn active_foreground_searches(&self) -> usize {
        self.foreground_searches.load(Ordering::Relaxed)
    }

    pub(crate) fn is_domain_blocked(&self, domain: &str) -> bool {
        self.policy
            .read()
            .expect("policy lock")
            .is_domain_blocked(domain)
    }

    pub(crate) async fn score_document(
        &self,
        ctx: &ScoringContext<'_>,
    ) -> vineyard_core::CandidateScores {
        self.scorer.score(ctx).await
    }

    pub fn register_provider(&self, provider: Arc<dyn SearchProvider>) {
        self.providers
            .write()
            .expect("providers lock")
            .register(provider);
    }

    pub fn list_providers(&self) -> Vec<ProviderInfo> {
        self.providers.read().expect("providers lock").list_info()
    }

    pub fn dht_stats(&self) -> DhtStats {
        self.dht.stats()
    }

    /// Generate a signed, versioned `ManifestRecord` for this node's current DHT shards.
    pub fn dht_manifest(&self) -> ManifestRecord {
        let epoch = now_unix_secs() / 3600;
        self.dht.build_manifest(epoch, &self.identity)
    }

    /// Execute a streaming search, emitting incremental `SearchEvent`s over an mpsc channel
    /// so `vineyardd` and `pinotd` can stream verified results to the UI immediately.
    pub async fn search_stream(
        self: &Arc<Self>,
        query: &str,
        options: SearchOptions,
        tx: tokio::sync::mpsc::Sender<SearchEvent>,
    ) -> Result<SearchResponse> {
        let trimmed = query.trim();
        let privacy = classify_query_privacy(trimmed);
        let used_dht = match options.mode {
            SearchMode::DhtOnly => true,
            SearchMode::ProviderOnly => false,
            SearchMode::Auto => privacy.class.allows_dht_lookup(),
        };
        let _ = tx
            .send(SearchEvent::PrivacyAssessed {
                privacy_class: privacy.class,
                used_dht,
            })
            .await;

        // Direct domain/URL input (e.g. `fortitude.grexie.com`): crawl & index pages live into DHT
        if options.mode != SearchMode::DhtOnly {
            if let Some(seed_url) = detect_direct_domain_or_url(trimmed) {
                let (page_tx, mut page_rx) = tokio::sync::mpsc::channel::<VerifiedResult>(32);
                let forward_tx = tx.clone();
                let fwd_handle = tokio::spawn(async move {
                    while let Some(page) = page_rx.recv().await {
                        let _ = forward_tx.send(SearchEvent::Result { result: page }).await;
                    }
                });
                let crawl_opts = CrawlOptions {
                    max_pages: options.limit.clamp(1, 16),
                    max_depth: 2,
                };
                let crawl = self
                    .crawl_domain_internal(&seed_url, crawl_opts, Some(page_tx))
                    .await?;
                let _ = fwd_handle.await;
                let resp = SearchResponse {
                    query: trimmed.to_string(),
                    privacy_class: privacy.class,
                    privacy_reasons: privacy.reasons,
                    used_dht: true,
                    used_provider: Some("direct-crawl".into()),
                    used_providers: vec!["direct-crawl".into()],
                    dht_candidate_count: crawl.crawled_count,
                    published_count: crawl.published_count,
                    results: crawl.pages,
                };
                let _ = tx
                    .send(SearchEvent::Complete {
                        response: resp.clone(),
                    })
                    .await;
                return Ok(resp);
            }
        }

        let resp = self.search_internal(trimmed, options, Some(tx.clone())).await?;
        let _ = tx
            .send(SearchEvent::Complete {
                response: resp.clone(),
            })
            .await;
        Ok(resp)
    }

    /// Resolve a domain's favicon from the Vineyard DHT (`fav:v1:<domain>`), falling back to an
    /// SSRF-safe live fetch and caching the signed `FaviconRecord` in the DHT when `allow_publish`
    /// is true.
    pub async fn resolve_favicon(
        &self,
        domain: &str,
        page_url: &str,
        favicon_href: Option<&str>,
        allow_publish: bool,
    ) -> Option<String> {
        let domain_norm = domain.trim().to_ascii_lowercase();
        if domain_norm.is_empty() {
            return None;
        }
        if let Some(cached) = self.dht.get_favicon(&domain_norm).await {
            return Some(cached.data_uri);
        }
        let (mime, data_uri) = self.verifier.fetch_favicon(page_url, favicon_href).await?;
        if allow_publish {
            let now = now_unix_secs();
            let mut rec = FaviconRecord {
                version: VINEYARD_RECORD_VERSION,
                domain: domain_norm,
                content_type: mime,
                content_hash: prefixed_sha256(data_uri.as_bytes()),
                data_uri: data_uri.clone(),
                fetched_at: now,
                expires_at: now + DEFAULT_FAVICON_TTL_SECS,
                publisher: String::new(),
                signature: String::new(),
            };
            let use_ephemeral = self
                .policy
                .read()
                .expect("policy lock")
                .ephemeral_publish_identity;
            if use_ephemeral {
                let ephemeral = NodeIdentity::generate();
                rec.sign(&ephemeral);
            } else {
                rec.sign(&self.identity);
            }
            let _ = self.dht.publish_favicon(rec).await;
        }
        Some(data_uri)
    }

    /// Crawl a public domain or seed URL (e.g. `fortitude.grexie.com`), verify each discovered
    /// same-domain page inside the Solid `wasip2` sandbox, cache its favicon in the DHT, and
    /// publish all verified public pages to the Vineyard DHT.
    pub async fn crawl_domain(
        &self,
        domain_or_url: &str,
        opts: CrawlOptions,
    ) -> Result<CrawlResponse> {
        self.crawl_domain_internal(domain_or_url, opts, None).await
    }

    /// Streaming variant of [`VineyardNode::crawl_domain`] emitting each verified page as soon as
    /// it finishes Solid verification and DHT publication.
    pub async fn crawl_domain_stream(
        &self,
        domain_or_url: &str,
        opts: CrawlOptions,
        page_tx: tokio::sync::mpsc::Sender<VerifiedResult>,
    ) -> Result<CrawlResponse> {
        self.crawl_domain_internal(domain_or_url, opts, Some(page_tx))
            .await
    }

    async fn crawl_domain_internal(
        &self,
        domain_or_url: &str,
        opts: CrawlOptions,
        page_tx: Option<tokio::sync::mpsc::Sender<VerifiedResult>>,
    ) -> Result<CrawlResponse> {
        let trimmed = domain_or_url.trim();
        let seed_url = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            normalize_url(trimmed)?
        } else {
            detect_direct_domain_or_url(trimmed)
                .ok_or_else(|| VineyardError::InvalidUrl(format!("not a valid public domain or URL: {trimmed}")))?
        };
        let seed_domain = normalize_domain(&seed_url)?;
        let policy_snapshot = self.policy.read().expect("policy lock").clone();
        if policy_snapshot.is_domain_blocked(&seed_domain) {
            return Err(VineyardError::PolicyBlocked(format!(
                "domain '{seed_domain}' is on local blocklist"
            )));
        }

        let max_pages = opts.max_pages.clamp(1, 25);
        let max_depth = opts.max_depth.clamp(0, 3);
        let allow_publish = policy_snapshot.allow_dht_publish;
        let concurrency = self.cfg.max_concurrent_verifications.clamp(1, 6);

        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut queued: HashSet<String> = HashSet::new();
        let mut seen_final: HashSet<String> = HashSet::new();
        queue.push_back((seed_url.clone(), 0));
        queued.insert(seed_url.clone());

        let mut pages: Vec<VerifiedResult> = Vec::new();
        let mut crawled_count = 0usize;
        let mut published_count = 0usize;
        let mut skipped_count = 0usize;
        let mut cached_favicon: Option<String> = None;
        let mut favicon_resolved = false;

        while !queue.is_empty() && crawled_count < max_pages {
            let remaining = max_pages - crawled_count;
            let batch_size = remaining.min(concurrency);
            let mut batch = Vec::with_capacity(batch_size);
            while batch.len() < batch_size {
                if let Some(item) = queue.pop_front() {
                    batch.push(item);
                } else {
                    break;
                }
            }
            if batch.is_empty() {
                break;
            }

            let fetched: Vec<_> = stream::iter(batch)
                .map(|(url, depth)| {
                    let verifier = self.verifier.clone();
                    let sem = self.verify_semaphore.clone();
                    async move {
                        let _permit = sem.acquire().await.ok()?;
                        let res = verifier.fetch_and_verify(&url).await;
                        Some((url, depth, res))
                    }
                })
                .buffer_unordered(concurrency)
                .filter_map(|x| async move { x })
                .collect()
                .await;

            let now = now_unix_secs();
            for (_req_url, depth, fetch_res) in fetched {
                let Ok(sandbox_report) = fetch_res else {
                    skipped_count += 1;
                    continue;
                };
                let doc = sandbox_report.document;
                let final_domain = normalize_domain(&doc.final_url).unwrap_or_default();
                if final_domain != seed_domain {
                    skipped_count += 1;
                    continue;
                }
                if !seen_final.insert(doc.final_url.clone()) {
                    continue;
                }

                // Resolve & cache the site's favicon in the DHT once per crawled domain
                if !favicon_resolved {
                    cached_favicon = self
                        .resolve_favicon(
                            &seed_domain,
                            &doc.final_url,
                            doc.favicon_url.as_deref(),
                            allow_publish,
                        )
                        .await;
                    favicon_resolved = true;
                }

                if doc.noindex || self.dht.is_tombstoned(&doc.url) {
                    skipped_count += 1;
                    continue;
                }

                let domain_prior = policy_snapshot.domain_prior(&seed_domain);
                let scores = self
                    .scorer
                    .score(&ScoringContext {
                        query: &seed_domain,
                        document: &doc,
                        expected_content_hash: None,
                        verified_live: true,
                        attestation_count: 0,
                        corroborating_domains: 1,
                        indexed_at: now,
                        now_unix: now,
                        domain_trust_prior: domain_prior,
                    })
                    .await;

                if scores.injection > policy_snapshot.max_injection_risk {
                    skipped_count += 1;
                    continue;
                }

                // Enqueue newly discovered same-domain links extracted safely inside Solid
                if depth < max_depth {
                    if let Ok(base) = Url::parse(&doc.final_url) {
                        for raw_href in &doc.links {
                            if let Ok(mut joined) = base.join(raw_href) {
                                joined.set_fragment(None);
                                if !is_crawlable_page_url(&joined) {
                                    continue;
                                }
                                let Ok(norm) = normalize_url(joined.as_str()) else {
                                    continue;
                                };
                                let Ok(link_dom) = normalize_domain(&norm) else {
                                    continue;
                                };
                                if link_dom == seed_domain && queued.insert(norm.clone()) {
                                    queue.push_back((norm, depth + 1));
                                }
                            }
                        }
                    }
                }

                let mut published = false;
                if allow_publish && scores.spam < 0.70 {
                    let rec = self.build_signed_document_record(&doc);
                    if self.dht.publish_document(rec).await.is_ok() {
                        published = true;
                        published_count += 1;
                    }
                    // Seed autonomous background frontier for future adaptive refresh
                    self.crawler
                        .enqueue_url(&doc.final_url, RevisitPolicy::infer_from_url(&doc.final_url));
                }

                crawled_count += 1;
                let verified = VerifiedResult {
                    url: doc.url,
                    final_url: doc.final_url,
                    title: doc.title,
                    excerpt: doc.excerpt,
                    body_text: doc.body_text,
                    content_hash: doc.content_hash,
                    language: doc.language,
                    favicon_data_uri: cached_favicon.clone(),
                    discovered_via: DiscoverySource::LocalProvider,
                    provider_name: Some("direct-crawl".into()),
                    verified_live: true,
                    hash_matched: true,
                    attestation_count: 0,
                    published_to_dht: published,
                    indexed_at: now,
                    scores,
                };
                if let Some(ref tx) = page_tx {
                    let _ = tx.send(verified.clone()).await;
                }
                pages.push(verified);
            }
        }

        if pages.is_empty() && crawled_count == 0 {
            return Err(VineyardError::FetchError(format!(
                "could not crawl any public pages from {seed_url}"
            )));
        }

        Ok(CrawlResponse {
            seed_url,
            domain: seed_domain,
            crawled_count,
            published_count,
            skipped_count,
            favicon_data_uri: cached_favicon,
            pages,
        })
    }

    pub fn add_blocklist_domain(&self, domain: impl Into<String>) {
        self.policy.write().expect("policy lock").block_domain(domain);
    }

    pub fn remove_blocklist_domain(&self, domain: &str) {
        self.policy
            .write()
            .expect("policy lock")
            .unblock_domain(domain);
    }

    /// Publish a signed deletion tombstone for `url` into the Vineyard DHT.
    pub async fn submit_deletion(&self, url: &str, reason: impl Into<String>) -> Result<usize> {
        let canonical = normalize_url(url)?;
        let mut tomb = DeletionTombstone {
            version: VINEYARD_RECORD_VERSION,
            url: canonical,
            requested_at: now_unix_secs(),
            reason: reason.into(),
            requester: String::new(),
            signature: String::new(),
        };
        tomb.sign(&self.identity);
        self.dht.publish_tombstone(tomb).await
    }

    /// Fetch and verify a single public URL inside the Solid `wasip2` sandbox without
    /// caching search results.
    pub async fn verify_url(
        &self,
        url: &str,
        expected_content_hash: Option<&str>,
    ) -> Result<VerifiedResult> {
        let canonical = normalize_url(url)?;
        let domain = normalize_domain(&canonical)?;
        let (blocked, prior, max_inj) = {
            let p = self.policy.read().expect("policy lock");
            (
                p.is_domain_blocked(&domain),
                p.domain_prior(&domain),
                p.max_injection_risk,
            )
        };
        if blocked {
            return Err(VineyardError::PolicyBlocked(format!(
                "domain '{domain}' is on local blocklist"
            )));
        }

        let _permit = self
            .verify_semaphore
            .acquire()
            .await
            .map_err(|_| VineyardError::Internal("verifier semaphore closed".into()))?;
        let report = self.verifier.fetch_and_verify(&canonical).await?;
        let doc = report.document;
        let now = now_unix_secs();
        let hash_matched = expected_content_hash
            .map(|h| h == doc.content_hash)
            .unwrap_or(true);
        let scores = self
            .scorer
            .score(&ScoringContext {
                query: &doc.title,
                document: &doc,
                expected_content_hash,
                verified_live: true,
                attestation_count: 0,
                corroborating_domains: 1,
                indexed_at: now,
                now_unix: now,
                domain_trust_prior: prior,
            })
            .await;

        if scores.injection > max_inj {
            return Err(VineyardError::PolicyBlocked(format!(
                "document rejected due to high prompt-injection risk ({:.2})",
                scores.injection
            )));
        }

        let allow_publish = self.policy.read().expect("policy lock").allow_dht_publish;
        let favicon_data_uri = self
            .resolve_favicon(
                &domain,
                &doc.final_url,
                doc.favicon_url.as_deref(),
                allow_publish && !doc.noindex,
            )
            .await;

        Ok(VerifiedResult {
            url: doc.url,
            final_url: doc.final_url,
            title: doc.title,
            excerpt: doc.excerpt,
            body_text: doc.body_text,
            content_hash: doc.content_hash,
            language: doc.language,
            favicon_data_uri,
            discovered_via: DiscoverySource::LocalProvider,
            provider_name: None,
            verified_live: true,
            hash_matched,
            attestation_count: 0,
            published_to_dht: false,
            indexed_at: now,
            scores,
        })
    }

    /// Independently fetch, verify inside Solid, sign (optionally using an ephemeral key for
    /// publisher unlinkability), and publish a public URL to the Vineyard DHT.
    pub async fn publish_url(&self, url: &str) -> Result<DocumentRecord> {
        let canonical = normalize_url(url)?;
        if self.dht.is_tombstoned(&canonical) {
            return Err(VineyardError::PolicyBlocked(
                "cannot publish tombstoned URL".into(),
            ));
        }
        let _permit = self
            .verify_semaphore
            .acquire()
            .await
            .map_err(|_| VineyardError::Internal("verifier semaphore closed".into()))?;
        let report = self.verifier.fetch_and_verify(&canonical).await?;
        let doc = report.document;
        if doc.noindex {
            return Err(VineyardError::PolicyBlocked(
                "page declares noindex/noai/private cache-control and will not be published".into(),
            ));
        }
        let rec = self.build_signed_document_record(&doc);
        if let Ok(domain) = normalize_domain(&doc.final_url) {
            let _ = self
                .resolve_favicon(&domain, &doc.final_url, doc.favicon_url.as_deref(), true)
                .await;
        }
        self.dht.publish_document(rec.clone()).await?;
        Ok(rec)
    }

    /// Execute an end-to-end locally verified Vineyard search:
    /// 1. Pre-flight local privacy classification (sensitive queries never touch the DHT).
    /// 2. DHT keyword + semantic centroid discovery (with no local search-result cache).
    /// 3. Live Solid-sandboxed verification & Firewater-compatible local scoring.
    /// 4. Quality/coverage-based fallback to user's pluggable local `SearchProvider`(s).
    /// 5. Independent verification & signed publication of public provider hits to the DHT.
    pub async fn search(&self, query: &str, options: SearchOptions) -> Result<SearchResponse> {
        self.search_internal(query, options, None).await
    }

    async fn search_internal(
        &self,
        query: &str,
        options: SearchOptions,
        stream_tx: Option<tokio::sync::mpsc::Sender<SearchEvent>>,
    ) -> Result<SearchResponse> {
        let query = query.trim();
        if query.is_empty() {
            return Err(VineyardError::InvalidRecord("query cannot be empty".into()));
        }

        // Signal background crawler to yield while an interactive foreground search runs
        struct ForegroundGuard(Arc<AtomicUsize>);
        impl Drop for ForegroundGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.foreground_searches.fetch_add(1, Ordering::Relaxed);
        let _fg_guard = ForegroundGuard(self.foreground_searches.clone());

        let limit = options.limit.clamp(1, 32);
        let privacy_report = classify_query_privacy(query);
        let now = now_unix_secs();

        // Direct domain/URL input (e.g. `fortitude.grexie.com`): crawl & index pages directly into DHT!
        if options.mode != SearchMode::DhtOnly {
            if let Some(seed_url) = detect_direct_domain_or_url(query) {
                let crawl = self
                    .crawl_domain(
                        &seed_url,
                        CrawlOptions {
                            max_pages: limit.clamp(1, 16),
                            max_depth: 2,
                        },
                    )
                    .await?;
                return Ok(SearchResponse {
                    query: query.to_string(),
                    privacy_class: privacy_report.class,
                    privacy_reasons: privacy_report.reasons,
                    used_dht: true,
                    used_provider: Some("direct-crawl".into()),
                    used_providers: vec!["direct-crawl".into()],
                    dht_candidate_count: crawl.crawled_count,
                    published_count: crawl.published_count,
                    results: crawl.pages,
                });
            }
        }

        // Determine whether DHT lookup and DHT publication are permitted for this query
        let use_dht = match options.mode {
            SearchMode::DhtOnly => true,
            SearchMode::ProviderOnly => false,
            SearchMode::Auto => privacy_report.class.allows_dht_lookup(),
        };

        let policy_snapshot = self.policy.read().expect("policy lock").clone();
        let allow_publish = options
            .publish_discoveries
            .unwrap_or(policy_snapshot.allow_dht_publish)
            && privacy_report.class.allows_dht_publish();
        let _min_quality = options
            .min_quality_threshold
            .unwrap_or(self.cfg.min_dht_quality_threshold);

        let mut verified_results: Vec<VerifiedResult> = Vec::new();
        let mut seen_urls: HashSet<String> = HashSet::new();
        let mut favicon_hints: HashMap<String, (String, Option<String>, bool)> = HashMap::new();
        let mut dht_candidate_count = 0usize;
        let mut published_count = 0usize;

        // --- Parallel Discovery: launch ALL enabled local providers concurrently while DHT verifies! ---
        let use_providers = match options.mode {
            SearchMode::DhtOnly => false,
            SearchMode::ProviderOnly => true,
            SearchMode::Auto => true,
        };

        let mut provider_join_set = tokio::task::JoinSet::new();
        if use_providers {
            let allow_free_community = privacy_report.class.allows_dht_lookup();
            let selected_providers: Vec<Arc<dyn SearchProvider>> = {
                let reg = self.providers.read().expect("providers lock");
                if reg.is_empty() {
                    Vec::new()
                } else if let Some(ref pref) = options.provider {
                    reg.get(pref).into_iter().collect()
                } else {
                    reg.all_providers()
                        .into_iter()
                        .filter(|p| allow_free_community || !p.is_free_community())
                        .collect()
                }
            };
            let provider_timeout = options
                .fast_budget_ms
                .map(|ms| std::time::Duration::from_millis((ms / 2).clamp(350, 1_000)))
                .unwrap_or_else(|| std::time::Duration::from_millis(2_400));
            for (order_idx, p) in selected_providers.into_iter().enumerate() {
                let q = query.to_string();
                provider_join_set.spawn(async move {
                    let name = p.name().to_string();
                    let seeding = p.supports_seeding();
                    let res = tokio::time::timeout(provider_timeout, p.search(&q, limit))
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or_default();
                    (order_idx, name, seeding, res)
                });
            }
        }

        // --- Phase 1: Vineyard DHT discovery + live Solid verification (streams hits immediately!) ---
        if use_dht {
            let query_terms: Vec<String> = extract_terms(query, 8)
                .into_iter()
                .map(|(t, _)| t)
                .collect();
            let q_emb = self.embedder.embed(query);
            let q_centroids = self.codebook.nearest_centroids(&q_emb, 3);
            let q_bin = q_emb.to_binary_code();

            let cand_cap = if options.fast_budget_ms.is_some() {
                limit.min(self.cfg.max_concurrent_verifications.max(4))
            } else {
                limit.max(8).min(10)
            };
            let raw_candidates = self
                .dht
                .discover_candidates(
                    &query_terms,
                    &q_centroids,
                    q_bin,
                    cand_cap,
                )
                .await;

            // Filter out locally blocklisted domains before fetching anything
            let candidates: Vec<_> = raw_candidates
                .into_iter()
                .filter(|c| !policy_snapshot.is_domain_blocked(&c.domain))
                .collect();
            dht_candidate_count = candidates.len();

            // Verify DHT candidates concurrently inside Solid with tight 3.5s per-origin cap,
            // streaming each verified hit immediately to the WebSocket!
            let per_fetch_cap = options
                .fast_budget_ms
                .map(|ms| std::time::Duration::from_millis(ms.min(1_200)))
                .unwrap_or_else(|| std::time::Duration::from_millis(3_500));
            let mut dht_stream = stream::iter(candidates)
                .map(|cand| {
                    let verifier = self.verifier.clone();
                    let sem = self.verify_semaphore.clone();
                    async move {
                        let _permit = sem.acquire().await.ok()?;
                        let res = tokio::time::timeout(per_fetch_cap, verifier.fetch_and_verify(&cand.url))
                            .await
                            .ok()?;
                        Some((cand, res))
                    }
                })
                .buffer_unordered(self.cfg.max_concurrent_verifications.max(8));

            let mut dht_seen_domains: HashSet<String> = HashSet::new();
            while let Some(item) = dht_stream.next().await {
                let Some((cand, fetch_res)) = item else {
                    continue;
                };
                let Ok(sandbox_report) = fetch_res else {
                    continue;
                };
                let doc = sandbox_report.document;
                if doc.noindex {
                    if allow_publish && policy_snapshot.allow_dht_attestations {
                        let _ = self
                            .publish_attestation(&cand.url, &doc.content_hash, AttestationStatus::NoIndex)
                            .await;
                    }
                    continue;
                }

                dht_seen_domains.insert(cand.domain.clone());
                let corroborating_domains = dht_seen_domains.len() as u32;
                let hash_matched = cand.expected_content_hash == doc.content_hash;
                let domain_prior = policy_snapshot.domain_prior(&cand.domain);
                let scores = self
                    .scorer
                    .score(&ScoringContext {
                        query,
                        document: &doc,
                        expected_content_hash: Some(&cand.expected_content_hash),
                        verified_live: true,
                        attestation_count: cand.valid_attestations,
                        corroborating_domains,
                        indexed_at: cand.indexed_at,
                        now_unix: now,
                        domain_trust_prior: domain_prior,
                    })
                    .await;

                if scores.injection > policy_snapshot.max_injection_risk {
                    if allow_publish && policy_snapshot.allow_dht_attestations {
                        let _ = self
                            .publish_attestation(
                                &cand.url,
                                &doc.content_hash,
                                AttestationStatus::SpamSuspected,
                            )
                            .await;
                    }
                    continue;
                }

                if allow_publish && policy_snapshot.allow_dht_attestations {
                    let status = if hash_matched {
                        AttestationStatus::Valid
                    } else {
                        AttestationStatus::ContentChanged
                    };
                    let _ = self
                        .publish_attestation(&cand.url, &doc.content_hash, status)
                        .await;
                }

                if seen_urls.insert(doc.url.clone()) {
                    let cached_fav = if options.skip_favicons {
                        None
                    } else {
                        self.dht
                            .get_favicon(&cand.domain)
                            .await
                            .map(|f| f.data_uri)
                    };
                    if cached_fav.is_none() {
                        favicon_hints
                            .entry(cand.domain.clone())
                            .or_insert_with(|| (doc.final_url.clone(), doc.favicon_url.clone(), allow_publish));
                    }
                    let vr = VerifiedResult {
                        url: doc.url,
                        final_url: doc.final_url,
                        title: doc.title,
                        excerpt: doc.excerpt,
                        body_text: doc.body_text,
                        content_hash: doc.content_hash,
                        language: doc.language,
                        favicon_data_uri: cached_fav,
                        discovered_via: cand.discovered_via,
                        provider_name: Some("Vineyard".into()),
                        verified_live: true,
                        hash_matched,
                        attestation_count: cand.valid_attestations,
                        published_to_dht: false,
                        indexed_at: cand.indexed_at,
                        scores,
                    };
                    if let Some(ref tx) = stream_tx {
                        let _ = tx.send(SearchEvent::Result { result: vr.clone() }).await;
                    }
                    verified_results.push(vr);
                }
            }
        }

        // --- Phase 2: Collect parallel provider results & stream verified leads immediately ---
        let mut used_providers: Vec<String> = Vec::new();

        if use_providers {
            let mut collected: Vec<(usize, String, bool, Vec<vineyard_providers::ProviderCandidate>)> =
                Vec::new();
            while let Some(joined) = provider_join_set.join_next().await {
                if let Ok((order_idx, name, seeding, cands)) = joined {
                    if !cands.is_empty() {
                        collected.push((order_idx, name, seeding, cands));
                    }
                }
            }
            if !collected.is_empty() {
                collected.sort_by_key(|(idx, _, _, _)| *idx);
                let per_provider_batches: Vec<(String, bool, Vec<vineyard_providers::ProviderCandidate>)> =
                    collected
                        .into_iter()
                        .map(|(_, name, seeding, cands)| (name, seeding, cands))
                        .collect();

                for (pname, _, _) in &per_provider_batches {
                    if !used_providers.contains(pname) {
                        used_providers.push(pname.clone());
                    }
                }

                // Fair round-robin interleaving across all contributing providers so every
                // enabled provider gets verified slots and competes purely on composite score!
                let prov_cap = if options.fast_budget_ms.is_some() {
                    limit.max(6).min(self.cfg.max_concurrent_verifications.max(6))
                } else {
                    limit.max(8).min(12)
                };
                let mut to_verify: Vec<(String, String, String, bool, vineyard_providers::ProviderCandidate)> =
                    Vec::new();
                let mut queued_urls: HashSet<String> = seen_urls.clone();
                let max_depth_idx = per_provider_batches
                    .iter()
                    .map(|(_, _, c)| c.len())
                    .max()
                    .unwrap_or(0);

                'interleave: for idx in 0..max_depth_idx {
                    for (pname, supports_seeding, cands) in &per_provider_batches {
                        if let Some(cand) = cands.get(idx) {
                            let Ok(canonical) = normalize_url(&cand.url) else {
                                continue;
                            };
                            if !queued_urls.insert(canonical.clone()) {
                                continue;
                            }
                            let Ok(domain) = normalize_domain(&canonical) else {
                                continue;
                            };
                            if policy_snapshot.is_domain_blocked(&domain) {
                                continue;
                            }
                            to_verify.push((
                                canonical,
                                domain,
                                pname.clone(),
                                *supports_seeding,
                                cand.clone(),
                            ));
                            if to_verify.len() >= prov_cap {
                                break 'interleave;
                            }
                        }
                    }
                }

                // Independently verify every provider lead inside Solid concurrently (3.5s cap)
                // and stream each verified result immediately as it completes!
                let per_fetch_cap = options
                    .fast_budget_ms
                    .map(|ms| std::time::Duration::from_millis(ms.min(1_100)))
                    .unwrap_or_else(|| std::time::Duration::from_millis(3_500));
                let mut prov_stream = stream::iter(to_verify)
                    .map(|(canonical, domain, pname, supports_seeding, cand)| {
                        let verifier = self.verifier.clone();
                        let sem = self.verify_semaphore.clone();
                        async move {
                            let _permit = sem.acquire().await.ok()?;
                            let res = tokio::time::timeout(
                                per_fetch_cap,
                                verifier.fetch_and_verify(&canonical),
                            )
                            .await
                            .ok()?;
                            Some((canonical, domain, pname, supports_seeding, cand, res))
                        }
                    })
                    .buffer_unordered(self.cfg.max_concurrent_verifications.max(8));

                let mut prov_seen_domains: HashSet<String> = HashSet::new();
                while let Some(item) = prov_stream.next().await {
                    let Some((_canonical, domain, provider_name, provider_supports_seeding, _lead, fetch_res)) = item else {
                        continue;
                    };
                    let Ok(sandbox_report) = fetch_res else {
                        continue;
                    };
                    let doc = sandbox_report.document;
                    prov_seen_domains.insert(domain.clone());
                    let corroborating_domains = prov_seen_domains.len() as u32;
                    let domain_prior = policy_snapshot.domain_prior(&domain);
                    let scores = self
                        .scorer
                        .score(&ScoringContext {
                            query,
                            document: &doc,
                            expected_content_hash: None,
                            verified_live: true,
                            attestation_count: 0,
                            corroborating_domains,
                            indexed_at: now,
                            now_unix: now,
                            domain_trust_prior: domain_prior,
                        })
                        .await;

                    if scores.injection > policy_snapshot.max_injection_risk {
                        continue;
                    }

                    // Contribute independently verified public page to Vineyard DHT
                    // (NEVER publish private/sensitive queries, noindex pages, or tombstoned URLs!)
                    let mut published = false;
                    if allow_publish
                        && provider_supports_seeding
                        && !doc.noindex
                        && !self.dht.is_tombstoned(&doc.url)
                        && scores.spam < 0.70
                    {
                        let rec = self.build_signed_document_record(&doc);
                        if self.dht.publish_document(rec).await.is_ok() {
                            published = true;
                            published_count += 1;
                        }
                        if let Ok(base) = Url::parse(&doc.final_url) {
                            for href in doc.links.iter().take(8) {
                                if let Ok(mut joined) = base.join(href) {
                                    joined.set_fragment(None);
                                    if matches!(joined.scheme(), "http" | "https") {
                                        self.crawler.enqueue_url(
                                            joined.as_str(),
                                            RevisitPolicy::infer_from_url(joined.as_str()),
                                        );
                                    }
                                }
                            }
                        }
                    }

                    if seen_urls.insert(doc.url.clone()) {
                        let cached_fav = if options.skip_favicons {
                            None
                        } else {
                            self.dht.get_favicon(&domain).await.map(|f| f.data_uri)
                        };
                        if cached_fav.is_none() {
                            favicon_hints.entry(domain.clone()).or_insert_with(|| {
                                (
                                    doc.final_url.clone(),
                                    doc.favicon_url.clone(),
                                    allow_publish && !doc.noindex,
                                )
                            });
                        }
                        let vr = VerifiedResult {
                            url: doc.url,
                            final_url: doc.final_url,
                            title: doc.title,
                            excerpt: doc.excerpt,
                            body_text: doc.body_text,
                            content_hash: doc.content_hash,
                            language: doc.language,
                            favicon_data_uri: cached_fav,
                            discovered_via: DiscoverySource::LocalProvider,
                            provider_name: Some(provider_name),
                            verified_live: true,
                            hash_matched: true,
                            attestation_count: 0,
                            published_to_dht: published,
                            indexed_at: now,
                            scores,
                        };
                        if let Some(ref tx) = stream_tx {
                            let _ = tx.send(SearchEvent::Result { result: vr.clone() }).await;
                        }
                        verified_results.push(vr);
                    }
                }
            }
        }

        let used_provider = if used_providers.is_empty() {
            None
        } else {
            Some(used_providers.join(", "))
        };

        // Final local ranking by Firewater/Vineyard composite score
        verified_results.sort_by(|a, b| {
            b.scores
                .composite
                .total_cmp(&a.scores.composite)
                .then_with(|| b.indexed_at.cmp(&a.indexed_at))
        });

        // Deduplicate by final_url after redirects
        let mut dedup_final: HashMap<String, VerifiedResult> = HashMap::new();
        let mut ordered = Vec::with_capacity(verified_results.len());
        for res in verified_results {
            if !dedup_final.contains_key(&res.final_url) {
                dedup_final.insert(res.final_url.clone(), res.clone());
                ordered.push(res);
            }
        }
        ordered.truncate(limit);

        // Resolve DHT-cached favicons CONCURRENTLY for the final results (skipped on text-only MCP)
        if !options.skip_favicons {
            let unique_domains: Vec<(String, String, Option<String>, bool)> = ordered
                .iter()
                .filter_map(|r| {
                    let dom = normalize_domain(&r.final_url).ok()?;
                    let (page_url, href, can_pub) = favicon_hints.remove(&dom)?;
                    Some((dom, page_url, href, can_pub))
                })
                .collect();

            if !unique_domains.is_empty() {
                let resolved_map: HashMap<String, Option<String>> = tokio::time::timeout(
                    std::time::Duration::from_millis(2_200),
                    stream::iter(unique_domains)
                        .map(|(dom, page_url, href, can_pub)| async move {
                            let uri = self
                                .resolve_favicon(&dom, &page_url, href.as_deref(), can_pub)
                                .await;
                            (dom, uri)
                        })
                        .buffer_unordered(8)
                        .collect::<HashMap<String, Option<String>>>(),
                )
                .await
                .unwrap_or_default();

                for r in &mut ordered {
                    if r.favicon_data_uri.is_none() {
                        if let Ok(dom) = normalize_domain(&r.final_url) {
                            if let Some(Some(uri)) = resolved_map.get(&dom) {
                                r.favicon_data_uri = Some(uri.clone());
                            }
                        }
                    }
                }
            }
        }

        Ok(SearchResponse {
            query: query.to_string(),
            privacy_class: privacy_report.class,
            privacy_reasons: privacy_report.reasons,
            used_dht: use_dht,
            used_provider,
            used_providers,
            dht_candidate_count,
            published_count,
            results: ordered,
        })
    }

    pub(crate) fn build_signed_document_record(&self, doc: &ExtractedDocument) -> DocumentRecord {
        let now = now_unix_secs();
        let emb_text = format!("{} {}", doc.title, doc.excerpt);
        let emb = self.embedder.embed(&emb_text);
        let centroids = self.codebook.nearest_centroids(&emb, 3);

        let mut rec = DocumentRecord {
            version: VINEYARD_RECORD_VERSION,
            url: doc.url.clone(),
            content_hash: doc.content_hash.clone(),
            extractor_version: VINEYARD_EXTRACTOR_VERSION.to_string(),
            title: doc.title.clone(),
            language: doc.language.clone(),
            indexed_at: now,
            expires_at: now + self.cfg.publish_ttl_secs,
            terms: doc.terms.clone(),
            embedding_ref: Some(format!("emb:{}:{}", emb.model_version, doc.content_hash)),
            semantic_centroids: centroids,
            binary_code: emb.to_binary_code(),
            publisher: String::new(),
            pow_nonce: 0,
            signature: String::new(),
        };

        // Privacy defense: use an ephemeral per-document signing identity when enabled so
        // DHT peers cannot link unrelated public URLs to one user's browsing history.
        let use_ephemeral = self
            .policy
            .read()
            .expect("policy lock")
            .ephemeral_publish_identity;
        if use_ephemeral {
            let ephemeral = NodeIdentity::generate();
            rec.sign(&ephemeral, self.cfg.publish_pow_bits);
        } else {
            rec.sign(&self.identity, self.cfg.publish_pow_bits);
        }
        rec
    }

    async fn publish_attestation(
        &self,
        url: &str,
        content_hash: &str,
        status: AttestationStatus,
    ) -> Result<usize> {
        let now = now_unix_secs();
        let mut att = AttestationRecord {
            version: VINEYARD_RECORD_VERSION,
            url: url.to_string(),
            content_hash: content_hash.to_string(),
            status,
            verified_at: now,
            expires_at: now + self.cfg.publish_ttl_secs,
            verifier: String::new(),
            signature: String::new(),
        };
        att.sign(&self.identity);
        self.dht.publish_attestation(att).await
    }
}
