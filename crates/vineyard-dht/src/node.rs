use crate::key::DhtKey;
use crate::routing::{PeerInfo, RoutingTable, DEFAULT_K};
use crate::store::{DhtStore, DhtStoreConfig};
use crate::transport::{
    dispatch_rpc_on_store, DhtRpcHandler, DhtRpcRequest, DhtRpcResponse, DhtTransport,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use vineyard_core::record::now_unix_secs;
use vineyard_core::{
    AttestationRecord, AttestationStatus, DeletionTombstone, DiscoverySource, DocumentRecord,
    EmbeddingVector, FaviconRecord, IndexNamespace, NodeIdentity, PostingEntry, Result,
};

/// Configuration for a participating Vineyard Kademlia DHT node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtNodeConfig {
    /// Advertised endpoint for peer RPCs (e.g. `http://127.0.0.1:7432` or `mem://node-1`).
    pub advertise_endpoint: String,
    /// Kademlia replication factor (`k`).
    pub replication_factor: usize,
    /// Kademlia lookup concurrency (`alpha`).
    pub lookup_alpha: usize,
    /// Number of random decoy key lookups mixed into DHT queries to reduce single-peer
    /// correlation of user search terms (privacy defense).
    pub decoy_lookups_per_query: usize,
    /// Local shard store limits and anti-Sybil settings.
    pub store: DhtStoreConfig,
}

impl Default for DhtNodeConfig {
    fn default() -> Self {
        Self {
            advertise_endpoint: "http://127.0.0.1:7432".to_string(),
            replication_factor: 6,
            lookup_alpha: 3,
            decoy_lookups_per_query: 2,
            store: DhtStoreConfig::default(),
        }
    }
}

/// Summary statistics for a Vineyard DHT node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtStats {
    pub node_id: String,
    pub known_peers: u32,
    pub stored_documents: u32,
    pub stored_keyword_keys: u32,
    pub stored_semantic_keys: u32,
    pub stored_attestations: u32,
    pub stored_tombstones: u32,
    #[serde(default)]
    pub stored_favicons: u32,
    #[serde(default)]
    pub index_bytes_used: u64,
    #[serde(default)]
    pub index_byte_cap: u64,
    #[serde(default)]
    pub disk_total_bytes: u64,
    #[serde(default)]
    pub max_disk_percent: f64,
    #[serde(default)]
    pub lru_evictions: u64,
}

/// Unverified candidate discovered from the Vineyard DHT before local Solid verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryCandidate {
    pub url: String,
    pub domain: String,
    pub expected_content_hash: String,
    pub claimed_title: String,
    pub language: String,
    pub indexed_at: u64,
    pub discovered_via: DiscoverySource,
    pub matched_terms: u32,
    pub semantic_similarity: f64,
    pub valid_attestations: u32,
    pub publisher: String,
}

/// Participating Kademlia DHT node for Vineyard search discovery & publication.
///
/// Crucially, `DhtNode` does **NOT** cache individual user search results: it stores only
/// the DHT shard keys belonging to its participating storage role and serves live lookups
/// across the Kademlia peer network.
pub struct DhtNode {
    local_id: DhtKey,
    cfg: DhtNodeConfig,
    routing: Arc<RwLock<RoutingTable>>,
    store: Arc<RwLock<DhtStore>>,
    transport: Arc<dyn DhtTransport>,
    last_persisted_unix: Arc<AtomicU64>,
    persist_in_flight: Arc<AtomicBool>,
}

impl DhtNode {
    pub fn new(
        identity: &NodeIdentity,
        cfg: DhtNodeConfig,
        transport: Arc<dyn DhtTransport>,
    ) -> Arc<Self> {
        let local_id = DhtKey::from_bytes(identity.node_id());
        let routing = Arc::new(RwLock::new(RoutingTable::new(local_id, DEFAULT_K)));
        let store = Arc::new(RwLock::new(DhtStore::new(cfg.store.clone())));
        Arc::new(Self {
            local_id,
            cfg,
            routing,
            store,
            transport,
            last_persisted_unix: Arc::new(AtomicU64::new(now_unix_secs())),
            persist_in_flight: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Schedule a batched incremental `redb` transaction (every 2s or 64 pending mutations)
    /// inside `spawn_blocking` without holding the `DhtStore` write lock during disk I/O!
    fn maybe_schedule_persist(&self) {
        let now = now_unix_secs();
        let last = self.last_persisted_unix.load(Ordering::Relaxed);
        let (db_opt, pending_len) = {
            let s = self.store.read().expect("store lock");
            (s.db_handle(), s.pending_disk_op_count())
        };
        let Some(db) = db_opt else {
            return;
        };
        if pending_len == 0 || (pending_len < 64 && now.saturating_sub(last) < 2) {
            return;
        }
        if self
            .persist_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let ops = {
            let mut s = self.store.write().expect("store lock");
            s.take_pending_disk_ops()
        };
        if ops.is_empty() {
            self.persist_in_flight.store(false, Ordering::Release);
            return;
        }
        let last_persisted = self.last_persisted_unix.clone();
        let in_flight = self.persist_in_flight.clone();
        tokio::task::spawn_blocking(move || {
            DhtStore::apply_disk_ops(&db, &ops);
            last_persisted.store(now_unix_secs(), Ordering::Relaxed);
            in_flight.store(false, Ordering::Release);
        });
    }

    pub fn node_id(&self) -> DhtKey {
        self.local_id
    }

    pub fn self_peer_info(&self) -> PeerInfo {
        PeerInfo {
            node_id: self.local_id,
            endpoint: self.cfg.advertise_endpoint.clone(),
            last_seen: now_unix_secs(),
        }
    }

    pub fn add_peer(&self, peer: PeerInfo) {
        self.routing.write().expect("rt lock").upsert(peer);
    }

    /// Bootstrap against a list of seed peer endpoints by pinging and discovering peers near `self`.
    pub async fn bootstrap(&self, seed_endpoints: &[String]) -> usize {
        let mut discovered = 0usize;
        let me = self.self_peer_info();
        for ep in seed_endpoints {
            if ep == &self.cfg.advertise_endpoint {
                continue;
            }
            if let Ok(DhtRpcResponse::Ack { node_id }) = self
                .transport
                .send_rpc(ep, DhtRpcRequest::Ping { sender: me.clone() })
                .await
            {
                self.add_peer(PeerInfo {
                    node_id,
                    endpoint: ep.clone(),
                    last_seen: now_unix_secs(),
                });
                discovered += 1;
            }
            if let Ok(DhtRpcResponse::Peers { peers }) = self
                .transport
                .send_rpc(
                    ep,
                    DhtRpcRequest::FindClosestPeers {
                        sender: me.clone(),
                        target: self.local_id,
                        limit: DEFAULT_K,
                    },
                )
                .await
            {
                for p in peers {
                    if p.node_id != self.local_id {
                        self.add_peer(p);
                        discovered += 1;
                    }
                }
            }
        }
        discovered
    }

    /// Publish a signed `DocumentRecord` locally and replicate it to the closest Kademlia peers
    /// for its document key, keyword keys, and semantic centroid keys.
    pub async fn publish_document(&self, record: DocumentRecord) -> Result<usize> {
        // Store locally first (validates signature, PoW, expiry, tombstone, rate limit, LRU cap)
        {
            let mut store = self.store.write().expect("store lock");
            store.put_document(record.clone())?;
        }
        self.maybe_schedule_persist();

        // Collect unique target peers closest to the document, keyword, and semantic keys
        let mut target_keys = vec![DhtKey::document(&record.url)];
        for t in &record.terms {
            target_keys.push(DhtKey::keyword(t));
        }
        for &cid in &record.semantic_centroids {
            target_keys.push(DhtKey::semantic(
                &self.cfg.store.semantic_codebook_version,
                cid,
            ));
        }

        let mut peer_map: HashMap<DhtKey, PeerInfo> = HashMap::new();
        {
            let rt = self.routing.read().expect("rt lock");
            for key in &target_keys {
                for peer in rt.closest_peers(key, self.cfg.replication_factor) {
                    peer_map.insert(peer.node_id, peer);
                }
            }
        }

        let me = self.self_peer_info();
        let mut replicated = 0usize;
        for peer in peer_map.into_values() {
            let req = DhtRpcRequest::PutDocument {
                sender: me.clone(),
                record: record.clone(),
            };
            if let Ok(DhtRpcResponse::Ack { .. }) =
                self.transport.send_rpc(&peer.endpoint, req).await
            {
                replicated += 1;
            }
        }
        Ok(replicated)
    }

    /// Publish an independent signed verification attestation to the DHT.
    pub async fn publish_attestation(&self, attestation: AttestationRecord) -> Result<usize> {
        self.store
            .write()
            .expect("store lock")
            .put_attestation(attestation.clone())?;
        let key = DhtKey::attestation(&attestation.url);
        let peers = self
            .routing
            .read()
            .expect("rt lock")
            .closest_peers(&key, self.cfg.replication_factor);
        let me = self.self_peer_info();
        let mut replicated = 0usize;
        for peer in peers {
            if let Ok(DhtRpcResponse::Ack { .. }) = self
                .transport
                .send_rpc(
                    &peer.endpoint,
                    DhtRpcRequest::PutAttestation {
                        sender: me.clone(),
                        attestation: attestation.clone(),
                    },
                )
                .await
            {
                replicated += 1;
            }
        }
        Ok(replicated)
    }

    /// Publish a signed domain favicon record locally and replicate it across the DHT.
    pub async fn publish_favicon(&self, favicon: FaviconRecord) -> Result<usize> {
        {
            let mut store = self.store.write().expect("store lock");
            store.put_favicon(favicon.clone())?;
        }
        self.maybe_schedule_persist();
        let key = DhtKey::favicon(&favicon.domain);
        let peers = self
            .routing
            .read()
            .expect("rt lock")
            .closest_peers(&key, self.cfg.replication_factor);
        let me = self.self_peer_info();
        let mut replicated = 0usize;
        for peer in peers {
            if let Ok(DhtRpcResponse::Ack { .. }) = self
                .transport
                .send_rpc(
                    &peer.endpoint,
                    DhtRpcRequest::PutFavicon {
                        sender: me.clone(),
                        favicon: favicon.clone(),
                    },
                )
                .await
            {
                replicated += 1;
            }
        }
        Ok(replicated)
    }

    /// Look up a domain's cached favicon from the local DHT shard or closest Kademlia peers.
    pub async fn get_favicon(&self, domain: &str) -> Option<FaviconRecord> {
        let now = now_unix_secs();
        let key = DhtKey::favicon(domain);
        if let Some(f) = self.store.read().expect("store lock").get_favicon(&key) {
            return Some(f);
        }
        let peers = self
            .routing
            .read()
            .expect("rt lock")
            .closest_peers(&key, self.cfg.lookup_alpha);
        for peer in peers {
            if let Ok(DhtRpcResponse::Favicon { record: Some(fav) }) = self
                .transport
                .send_rpc(&peer.endpoint, DhtRpcRequest::GetFavicon { key })
                .await
            {
                if fav.verify(now).is_ok() {
                    return Some(fav);
                }
            }
        }
        None
    }

    /// Publish a signed deletion tombstone locally and propagate to peers.
    pub async fn publish_tombstone(&self, tombstone: DeletionTombstone) -> Result<usize> {
        self.store
            .write()
            .expect("store lock")
            .put_tombstone(tombstone.clone())?;
        let peers = self.routing.read().expect("rt lock").all_peers();
        let me = self.self_peer_info();
        let mut replicated = 0usize;
        for peer in peers {
            if let Ok(DhtRpcResponse::Ack { .. }) = self
                .transport
                .send_rpc(
                    &peer.endpoint,
                    DhtRpcRequest::PutTombstone {
                        sender: me.clone(),
                        tombstone: tombstone.clone(),
                    },
                )
                .await
            {
                replicated += 1;
            }
        }
        Ok(replicated)
    }

    /// Discover unverified candidate documents from the Vineyard DHT using both Keyword
    /// and coarse Semantic centroid posting lists.
    ///
    /// Privacy note: raw query strings are NEVER sent to peers. Individual hashed keys are
    /// dispatched to their respective closest peers (naturally splitting multi-term queries),
    /// and optional decoy key lookups are issued to further obscure traffic analysis.
    pub async fn discover_candidates(
        &self,
        terms: &[String],
        centroids: &[u32],
        query_binary_code: u64,
        limit: usize,
    ) -> Vec<DiscoveryCandidate> {
        let mut merged: HashMap<String, DiscoveryCandidate> = HashMap::new();

        // 1. Keyword namespace lookups (each term hashed individually and sent to its closest peers)
        for term in terms {
            let key = DhtKey::keyword(term);
            let entries = self
                .fetch_postings_from_network(IndexNamespace::Keyword, key)
                .await;
            for p in entries {
                self.merge_posting(&mut merged, p, DiscoverySource::DhtKeyword, query_binary_code);
            }
        }

        // 2. Semantic coarse centroid namespace lookups
        for &cid in centroids {
            let key = DhtKey::semantic(&self.cfg.store.semantic_codebook_version, cid);
            let entries = self
                .fetch_postings_from_network(IndexNamespace::Semantic, key)
                .await;
            for p in entries {
                self.merge_posting(
                    &mut merged,
                    p,
                    DiscoverySource::DhtSemantic,
                    query_binary_code,
                );
            }
        }

        // 3. Issue privacy decoy/chaff key lookups so passive peers cannot easily tell which
        // keys belong to the real query.
        self.emit_decoy_lookups(self.cfg.decoy_lookups_per_query)
            .await;

        // 4. Enrich with independent attestation counts from DHT
        let mut candidates: Vec<DiscoveryCandidate> = merged.into_values().collect();
        for cand in &mut candidates {
            cand.valid_attestations = self
                .count_valid_attestations(&cand.url, &cand.expected_content_hash)
                .await;
        }

        // Rank candidates prior to local Solid verification
        candidates.sort_by(|a, b| {
            let sa = a.matched_terms as f64 * 1.5
                + a.semantic_similarity * 2.0
                + (a.valid_attestations as f64 + 1.0).ln();
            let sb = b.matched_terms as f64 * 1.5
                + b.semantic_similarity * 2.0
                + (b.valid_attestations as f64 + 1.0).ln();
            sb.total_cmp(&sa).then_with(|| b.indexed_at.cmp(&a.indexed_at))
        });
        candidates.truncate(limit);
        candidates
    }

    pub fn stats(&self) -> DhtStats {
        let counts = self.store.read().expect("store lock").counts();
        let known_peers = self.routing.read().expect("rt lock").peer_count() as u32;
        DhtStats {
            node_id: self.local_id.to_hex(),
            known_peers,
            stored_documents: counts.documents as u32,
            stored_keyword_keys: counts.keyword_keys as u32,
            stored_semantic_keys: counts.semantic_keys as u32,
            stored_attestations: counts.attestation_keys as u32,
            stored_tombstones: counts.tombstones as u32,
            stored_favicons: counts.favicons as u32,
            index_bytes_used: counts.index_bytes_used,
            index_byte_cap: counts.index_byte_cap,
            disk_total_bytes: counts.disk_total_bytes,
            max_disk_percent: counts.max_disk_percent,
            lru_evictions: counts.lru_evictions,
        }
    }

    /// Generate a signed, versioned `ManifestRecord` summarizing this node's current shard state.
    pub fn build_manifest(
        &self,
        epoch: u64,
        identity: &NodeIdentity,
    ) -> vineyard_core::ManifestRecord {
        self.store
            .read()
            .expect("store lock")
            .build_manifest(epoch, identity)
    }

    pub fn is_tombstoned(&self, canonical_url: &str) -> bool {
        self.store
            .read()
            .expect("store lock")
            .is_tombstoned(canonical_url)
    }

    async fn fetch_postings_from_network(
        &self,
        ns: IndexNamespace,
        key: DhtKey,
    ) -> Vec<PostingEntry> {
        let mut results = self.store.read().expect("store lock").get_postings(ns, &key);
        let mut seen_urls: HashSet<String> = results.iter().map(|p| p.url.clone()).collect();

        let peers = self
            .routing
            .read()
            .expect("rt lock")
            .closest_peers(&key, self.cfg.lookup_alpha);

        for peer in peers {
            if let Ok(DhtRpcResponse::Postings { entries }) = self
                .transport
                .send_rpc(
                    &peer.endpoint,
                    DhtRpcRequest::GetPostings { namespace: ns, key },
                )
                .await
            {
                for entry in entries {
                    if !self.is_tombstoned(&entry.url) && seen_urls.insert(entry.url.clone()) {
                        results.push(entry);
                    }
                }
            }
        }
        results
    }

    async fn count_valid_attestations(&self, canonical_url: &str, content_hash: &str) -> u32 {
        let now = now_unix_secs();
        let key = DhtKey::attestation(canonical_url);
        let mut verifiers: HashSet<String> = HashSet::new();

        for att in self.store.read().expect("store lock").get_attestations(&key) {
            if att.expires_at > now
                && att.status == AttestationStatus::Valid
                && att.content_hash == content_hash
            {
                verifiers.insert(att.verifier);
            }
        }

        let peers = self
            .routing
            .read()
            .expect("rt lock")
            .closest_peers(&key, self.cfg.lookup_alpha);
        for peer in peers {
            if let Ok(DhtRpcResponse::Attestations { records }) = self
                .transport
                .send_rpc(&peer.endpoint, DhtRpcRequest::GetAttestations { key })
                .await
            {
                for att in records {
                    if att.verify(now).is_ok()
                        && att.status == AttestationStatus::Valid
                        && att.content_hash == content_hash
                    {
                        verifiers.insert(att.verifier);
                    }
                }
            }
        }

        verifiers.len() as u32
    }

    async fn emit_decoy_lookups(&self, count: usize) {
        if count == 0 {
            return;
        }
        let all_peers = self.routing.read().expect("rt lock").all_peers();
        if all_peers.is_empty() {
            return;
        }
        let now = now_unix_secs();
        for i in 0..count {
            let decoy_key = DhtKey::keyword(&format!("decoy:{now}:{i}"));
            let peer = &all_peers[(now as usize + i) % all_peers.len()];
            let _ = self
                .transport
                .send_rpc(
                    &peer.endpoint,
                    DhtRpcRequest::GetPostings {
                        namespace: IndexNamespace::Keyword,
                        key: decoy_key,
                    },
                )
                .await;
        }
    }

    fn merge_posting(
        &self,
        merged: &mut HashMap<String, DiscoveryCandidate>,
        p: PostingEntry,
        source: DiscoverySource,
        query_binary_code: u64,
    ) {
        let sim = EmbeddingVector::binary_similarity(query_binary_code, p.binary_code);
        merged
            .entry(p.url.clone())
            .and_modify(|cand| {
                if source == DiscoverySource::DhtKeyword {
                    cand.matched_terms += 1;
                }
                if p.indexed_at > cand.indexed_at {
                    cand.indexed_at = p.indexed_at;
                    cand.expected_content_hash = p.content_hash.clone();
                    cand.claimed_title = p.title.clone();
                }
                cand.semantic_similarity = cand.semantic_similarity.max(sim);
            })
            .or_insert_with(|| DiscoveryCandidate {
                url: p.url,
                domain: p.domain,
                expected_content_hash: p.content_hash,
                claimed_title: p.title,
                language: p.language,
                indexed_at: p.indexed_at,
                discovered_via: source,
                matched_terms: u32::from(source == DiscoverySource::DhtKeyword),
                semantic_similarity: sim,
                valid_attestations: 0,
                publisher: p.publisher,
            });
    }
}

impl DhtRpcHandler for DhtNode {
    fn handle_rpc(&self, req: DhtRpcRequest) -> DhtRpcResponse {
        dispatch_rpc_on_store(self.local_id, &self.routing, &self.store, req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::InMemoryCluster;
    use vineyard_core::{HashEmbedder, SemanticCodebook, SemanticEmbedder, VINEYARD_RECORD_VERSION};

    #[tokio::test]
    async fn multi_node_dht_publishes_replicates_and_discovers() {
        let cluster = Arc::new(InMemoryCluster::new());
        let id1 = NodeIdentity::generate();
        let id2 = NodeIdentity::generate();

        let cfg1 = DhtNodeConfig {
            advertise_endpoint: "mem://node-1".into(),
            store: DhtStoreConfig {
                min_pow_bits: 4,
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg2 = DhtNodeConfig {
            advertise_endpoint: "mem://node-2".into(),
            store: DhtStoreConfig {
                min_pow_bits: 4,
                ..Default::default()
            },
            ..Default::default()
        };

        let n1 = DhtNode::new(&id1, cfg1, cluster.clone());
        let n2 = DhtNode::new(&id2, cfg2, cluster.clone());
        cluster.register("mem://node-1", n1.clone());
        cluster.register("mem://node-2", n2.clone());

        assert!(n2.bootstrap(&["mem://node-1".into()]).await >= 1);
        assert!(n1.bootstrap(&["mem://node-2".into()]).await >= 1);

        let embedder = HashEmbedder::default();
        let codebook = SemanticCodebook::default_v1();
        let emb = embedder.embed("Solid WASI Preview 2 portable WebAssembly sandboxing");
        let centroids = codebook.nearest_centroids(&emb, 3);

        let now = now_unix_secs();
        let mut rec = DocumentRecord {
            version: VINEYARD_RECORD_VERSION,
            url: "https://solid.grexie.com/docs/wasip2".into(),
            content_hash: "sha256:abcdef0123456789".into(),
            extractor_version: vineyard_core::VINEYARD_EXTRACTOR_VERSION.into(),
            title: "Solid WASI Preview 2 Sandboxing".into(),
            language: "en".into(),
            indexed_at: now,
            expires_at: now + 3600,
            terms: vec!["solid".into(), "wasip2".into(), "sandboxing".into()],
            embedding_ref: None,
            semantic_centroids: centroids.clone(),
            binary_code: emb.to_binary_code(),
            publisher: String::new(),
            pow_nonce: 0,
            signature: String::new(),
        };
        rec.sign(&id1, 4);

        let replicated = n1.publish_document(rec).await.unwrap();
        assert_eq!(replicated, 1);

        // Node 2 discovers the record via keyword + semantic centroids without any local cache
        let hits = n2
            .discover_candidates(&["wasip2".into()], &centroids, emb.to_binary_code(), 10)
            .await;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://solid.grexie.com/docs/wasip2");
    }
}
