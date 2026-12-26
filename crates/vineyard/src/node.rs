use crate::policy::LocalPolicy;
use crate::verifier::{PageFetcher, SolidVerifier, VerifierConfig};
use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};
use tokio::sync::Semaphore;
use vineyard_core::record::{now_unix_secs, DEFAULT_RECORD_TTL_SECS};
use vineyard_core::{
    classify_query_privacy, extract_terms, normalize_domain, normalize_url, AttestationRecord,
    AttestationStatus, DeletionTombstone, DiscoverySource, DocumentRecord, ExtractedDocument,
    HashEmbedder, HeuristicScorer, ManifestRecord, NodeIdentity, QueryPrivacyClass, Result, Scorer,
    ScoringContext, SemanticCodebook, SemanticEmbedder, VerifiedResult, VineyardError,
    VINEYARD_EXTRACTOR_VERSION, VINEYARD_RECORD_VERSION,
};
use vineyard_dht::{DhtNode, DhtNodeConfig, DhtStats, DhtTransport, HttpDhtTransport};
use vineyard_providers::{ProviderInfo, ProviderRegistry, SearchProvider};

/// Query execution privacy & routing mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    /// Automatically classify query privacy: public queries search the Vineyard DHT with
    /// local provider fallback; sensitive/local queries never touch the DHT or publish.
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
}

impl Default for VineyardConfig {
    fn default() -> Self {
        Self {
            dht: DhtNodeConfig::default(),
            verifier: VerifierConfig::default(),
            policy: LocalPolicy::default(),
            max_concurrent_verifications: 6,
            max_candidates_verified_per_search: 12,
            min_verified_dht_results: 3,
            min_dht_quality_threshold: 0.45,
            publish_pow_bits: 8,
            publish_ttl_secs: DEFAULT_RECORD_TTL_SECS,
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
        let privacy = classify_query_privacy(query);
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
        let resp = self.search(query, options).await?;
        for r in &resp.results {
            let _ = tx.send(SearchEvent::Result { result: r.clone() }).await;
        }
        let _ = tx
            .send(SearchEvent::Complete {
                response: resp.clone(),
            })
            .await;
        Ok(resp)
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

        Ok(VerifiedResult {
            url: doc.url,
            final_url: doc.final_url,
            title: doc.title,
            excerpt: doc.excerpt,
            body_text: doc.body_text,
            content_hash: doc.content_hash,
            language: doc.language,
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
        let query = query.trim();
        if query.is_empty() {
            return Err(VineyardError::InvalidRecord("query cannot be empty".into()));
        }

        let limit = options.limit.clamp(1, 32);
        let privacy_report = classify_query_privacy(query);
        let now = now_unix_secs();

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
        let min_quality = options
            .min_quality_threshold
            .unwrap_or(self.cfg.min_dht_quality_threshold);

        let mut verified_results: Vec<VerifiedResult> = Vec::new();
        let mut seen_urls: HashSet<String> = HashSet::new();
        let mut dht_candidate_count = 0usize;
        let mut published_count = 0usize;

        // --- Phase 1: Vineyard DHT discovery + live Solid verification ---
        if use_dht {
            let query_terms: Vec<String> = extract_terms(query, 8)
                .into_iter()
                .map(|(t, _)| t)
                .collect();
            let q_emb = self.embedder.embed(query);
            let q_centroids = self.codebook.nearest_centroids(&q_emb, 3);
            let q_bin = q_emb.to_binary_code();

            let raw_candidates = self
                .dht
                .discover_candidates(
                    &query_terms,
                    &q_centroids,
                    q_bin,
                    self.cfg.max_candidates_verified_per_search,
                )
                .await;

            // Filter out locally blocklisted domains before fetching anything
            let candidates: Vec<_> = raw_candidates
                .into_iter()
                .filter(|c| !policy_snapshot.is_domain_blocked(&c.domain))
                .collect();
            dht_candidate_count = candidates.len();

            // Verify candidates concurrently inside Solid (bounded by semaphore)
            let verified_dht: Vec<_> = stream::iter(candidates)
                .map(|cand| {
                    let verifier = self.verifier.clone();
                    let sem = self.verify_semaphore.clone();
                    async move {
                        let _permit = sem.acquire().await.ok()?;
                        let res = verifier.fetch_and_verify(&cand.url).await;
                        Some((cand, res))
                    }
                })
                .buffer_unordered(self.cfg.max_concurrent_verifications.max(1))
                .filter_map(|x| async move { x })
                .collect()
                .await;

            // Count distinct corroborating domains among successfully verified candidates
            let corroborating_domains = verified_dht
                .iter()
                .filter(|(_, r)| r.is_ok())
                .filter_map(|(c, _)| Some(c.domain.clone()))
                .collect::<HashSet<_>>()
                .len() as u32;

            for (cand, fetch_res) in verified_dht {
                let Ok(sandbox_report) = fetch_res else {
                    continue;
                };
                let doc = sandbox_report.document;
                if doc.noindex {
                    // Respect author opt-out: emit NoIndex attestation if permitted and skip serving
                    if allow_publish && policy_snapshot.allow_dht_attestations {
                        let _ = self
                            .publish_attestation(&cand.url, &doc.content_hash, AttestationStatus::NoIndex)
                            .await;
                    }
                    continue;
                }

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

                // Self-healing DHT: publish independent signed attestation after live verification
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
                    verified_results.push(VerifiedResult {
                        url: doc.url,
                        final_url: doc.final_url,
                        title: doc.title,
                        excerpt: doc.excerpt,
                        body_text: doc.body_text,
                        content_hash: doc.content_hash,
                        language: doc.language,
                        discovered_via: cand.discovered_via,
                        provider_name: None,
                        verified_live: true,
                        hash_matched,
                        attestation_count: cand.valid_attestations,
                        published_to_dht: false,
                        indexed_at: cand.indexed_at,
                        scores,
                    });
                }
            }
        }

        // --- Phase 2: Quality/coverage-based fallback to user's pluggable local SearchProvider ---
        let best_dht_score = verified_results
            .iter()
            .map(|r| r.scores.composite)
            .fold(0.0f64, f64::max);

        let needs_fallback = match options.mode {
            SearchMode::DhtOnly => false,
            SearchMode::ProviderOnly => true,
            SearchMode::Auto => {
                !use_dht
                    || verified_results.len() < self.cfg.min_verified_dht_results
                    || best_dht_score < min_quality
            }
        };

        let mut used_provider: Option<String> = None;

        if needs_fallback {
            let provider_res = {
                let provider_fut = {
                    let reg = self.providers.read().expect("providers lock");
                    if reg.is_empty() {
                        None
                    } else {
                        // Select provider Arc(s) without holding RwLock across `.await`
                        let chosen: Vec<Arc<dyn SearchProvider>> =
                            if let Some(ref pref) = options.provider {
                                reg.get(pref).into_iter().collect()
                            } else {
                                reg.list_info()
                                    .into_iter()
                                    .filter_map(|info| reg.get(&info.name))
                                    .collect()
                            };
                        Some(chosen)
                    }
                };
                match provider_fut {
                    Some(list) => {
                        let mut found = None;
                        for p in list {
                            match p.search(query, limit).await {
                                Ok(cands) if !cands.is_empty() => {
                                    found = Some((
                                        p.name().to_string(),
                                        p.supports_seeding(),
                                        cands,
                                    ));
                                    break;
                                }
                                _ => continue,
                            }
                        }
                        found
                    }
                    None => None,
                }
            };

            if let Some((provider_name, provider_supports_seeding, provider_cands)) = provider_res {
                used_provider = Some(provider_name.clone());

                // Deduplicate, normalize, and filter blocked domains before live verification
                let mut to_verify = Vec::new();
                for cand in provider_cands
                    .into_iter()
                    .take(self.cfg.max_candidates_verified_per_search)
                {
                    let Ok(canonical) = normalize_url(&cand.url) else {
                        continue;
                    };
                    if seen_urls.contains(&canonical) {
                        continue;
                    }
                    let Ok(domain) = normalize_domain(&canonical) else {
                        continue;
                    };
                    if policy_snapshot.is_domain_blocked(&domain) {
                        continue;
                    }
                    to_verify.push((canonical, domain, cand));
                }

                // Independently verify every provider lead inside Solid
                let verified_provider: Vec<_> = stream::iter(to_verify)
                    .map(|(canonical, domain, cand)| {
                        let verifier = self.verifier.clone();
                        let sem = self.verify_semaphore.clone();
                        async move {
                            let _permit = sem.acquire().await.ok()?;
                            let res = verifier.fetch_and_verify(&canonical).await;
                            Some((canonical, domain, cand, res))
                        }
                    })
                    .buffer_unordered(self.cfg.max_concurrent_verifications.max(1))
                    .filter_map(|x| async move { x })
                    .collect()
                    .await;

                let corroborating_domains = verified_provider
                    .iter()
                    .filter(|(_, _, _, r)| r.is_ok())
                    .map(|(_, d, _, _)| d.clone())
                    .collect::<HashSet<_>>()
                    .len() as u32;

                for (_canonical, domain, _lead, fetch_res) in verified_provider {
                    let Ok(sandbox_report) = fetch_res else {
                        continue;
                    };
                    let doc = sandbox_report.document;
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
                    }

                    if seen_urls.insert(doc.url.clone()) {
                        verified_results.push(VerifiedResult {
                            url: doc.url,
                            final_url: doc.final_url,
                            title: doc.title,
                            excerpt: doc.excerpt,
                            body_text: doc.body_text,
                            content_hash: doc.content_hash,
                            language: doc.language,
                            discovered_via: DiscoverySource::LocalProvider,
                            provider_name: Some(provider_name.clone()),
                            verified_live: true,
                            hash_matched: true,
                            attestation_count: 0,
                            published_to_dht: published,
                            indexed_at: now,
                            scores,
                        });
                    }
                }
            }
        }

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

        Ok(SearchResponse {
            query: query.to_string(),
            privacy_class: privacy_report.class,
            privacy_reasons: privacy_report.reasons,
            used_dht: use_dht,
            used_provider,
            dht_candidate_count,
            published_count,
            results: ordered,
        })
    }

    fn build_signed_document_record(&self, doc: &ExtractedDocument) -> DocumentRecord {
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
