use crate::key::DhtKey;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use vineyard_core::record::now_unix_secs;
use vineyard_core::{
    normalize_domain, normalize_url, AttestationRecord, AttestationStatus, DeletionTombstone,
    DocumentRecord, DomainRecord, IndexNamespace, PostingEntry, Result, VineyardError,
};

/// Storage participation role allowing lightweight clients to contribute discovery and
/// verification without hosting substantial DHT index shards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StorageRole {
    /// Participates in DHT shard storage up to configured `max_documents` / bucket caps.
    #[default]
    Storage,
    /// Lightweight node: queries the DHT and contributes verification/publishing to storage
    /// peers while hosting zero remote shard documents locally.
    Light,
}

/// Resource and anti-Sybil limits for a local Vineyard DHT shard store.
///
/// Strict caps keep memory/CPU bounded so both self-hosted `vineyardd` nodes
/// and low-cost hosted gateways (`vineyard.grexie.com`) remain predictable under load.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhtStoreConfig {
    /// Whether this node hosts DHT shards (`Storage`) or runs lightweight (`Light`).
    #[serde(default)]
    pub storage_role: StorageRole,
    /// Minimum leading-zero PoW bits required on incoming `DocumentRecord`s.
    pub min_pow_bits: u32,
    /// Maximum postings kept under a single keyword/semantic/temporal key.
    pub max_postings_per_key: usize,
    /// Anti-Sybil cap: maximum postings from the same domain inside one key bucket.
    pub max_postings_per_domain_per_key: usize,
    /// Anti-Sybil cap: maximum postings from the same publisher key inside one key bucket.
    pub max_postings_per_publisher_per_key: usize,
    /// Maximum total document records retained by this shard.
    pub max_documents: usize,
    /// Maximum documents a single publisher may submit per rolling 60-second window.
    pub max_publishes_per_minute_per_publisher: usize,
    /// Semantic codebook version string used to derive `IndexNamespace::Semantic` keys.
    pub semantic_codebook_version: String,
}

impl Default for DhtStoreConfig {
    fn default() -> Self {
        Self {
            storage_role: StorageRole::Storage,
            min_pow_bits: 8,
            max_postings_per_key: 128,
            max_postings_per_domain_per_key: 3,
            max_postings_per_publisher_per_key: 8,
            max_documents: 50_000,
            max_publishes_per_minute_per_publisher: 60,
            semantic_codebook_version: "sem-codebook-v1".to_string(),
        }
    }
}

/// Low-resource and lightweight presets.
impl DhtStoreConfig {
    pub fn low_resource_hosted() -> Self {
        Self {
            storage_role: StorageRole::Storage,
            min_pow_bits: 10,
            max_postings_per_key: 64,
            max_postings_per_domain_per_key: 2,
            max_postings_per_publisher_per_key: 4,
            max_documents: 10_000,
            max_publishes_per_minute_per_publisher: 20,
            semantic_codebook_version: "sem-codebook-v1".to_string(),
        }
    }

    pub fn lightweight() -> Self {
        Self {
            storage_role: StorageRole::Light,
            max_documents: 0,
            max_postings_per_key: 0,
            ..Self::default()
        }
    }
}

/// Snapshot of stored records across all 6 Vineyard DHT namespaces.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StoreCounts {
    pub documents: usize,
    pub keyword_keys: usize,
    pub semantic_keys: usize,
    pub domain_keys: usize,
    pub attestation_keys: usize,
    pub temporal_keys: usize,
    pub tombstones: usize,
}

/// In-memory shard store for the 6 Vineyard DHT namespaces:
/// Keyword, Semantic, Document, Domain, Attestation, Temporal (+ Deletion Tombstones).
#[derive(Debug)]
pub struct DhtStore {
    cfg: DhtStoreConfig,
    documents: HashMap<DhtKey, DocumentRecord>,
    keyword_postings: HashMap<DhtKey, Vec<PostingEntry>>,
    semantic_postings: HashMap<DhtKey, Vec<PostingEntry>>,
    temporal_postings: HashMap<DhtKey, Vec<PostingEntry>>,
    domains: HashMap<DhtKey, DomainEntry>,
    attestations: HashMap<DhtKey, Vec<AttestationRecord>>,
    tombstones: HashMap<String, DeletionTombstone>,
    /// Anti-Sybil per-publisher sliding rate limiter: publisher -> recent unix timestamps
    publish_windows: HashMap<String, Vec<u64>>,
}

#[derive(Debug, Clone)]
struct DomainEntry {
    domain: String,
    urls: HashSet<String>,
    publishers: HashSet<String>,
    last_indexed_at: u64,
}

impl DhtStore {
    pub fn new(cfg: DhtStoreConfig) -> Self {
        Self {
            cfg,
            documents: HashMap::new(),
            keyword_postings: HashMap::new(),
            semantic_postings: HashMap::new(),
            temporal_postings: HashMap::new(),
            domains: HashMap::new(),
            attestations: HashMap::new(),
            tombstones: HashMap::new(),
            publish_windows: HashMap::new(),
        }
    }

    pub fn config(&self) -> &DhtStoreConfig {
        &self.cfg
    }

    /// Validate signature, PoW, expiry, tombstone status, and rate limit, then index
    /// the `DocumentRecord` across Document, Keyword, Semantic, Domain, and Temporal namespaces.
    pub fn put_document(&mut self, record: DocumentRecord) -> Result<()> {
        let now = now_unix_secs();
        record.verify(now, self.cfg.min_pow_bits)?;
        if self.cfg.storage_role == StorageRole::Light || self.cfg.max_documents == 0 {
            return Ok(());
        }

        let canonical_url = normalize_url(&record.url)?;
        if self.tombstones.contains_key(&canonical_url) {
            return Err(VineyardError::PolicyBlocked(format!(
                "URL has an active deletion tombstone: {canonical_url}"
            )));
        }

        // Enforce per-publisher rolling 60s rate limit
        let window = self
            .publish_windows
            .entry(record.publisher.clone())
            .or_default();
        window.retain(|&ts| now.saturating_sub(ts) < 60);
        if window.len() >= self.cfg.max_publishes_per_minute_per_publisher {
            return Err(VineyardError::AntiSybilRejected(
                "publisher exceeded per-minute DHT publish rate limit".into(),
            ));
        }
        window.push(now);

        let domain = normalize_domain(&canonical_url)?;
        let doc_key = DhtKey::document(&canonical_url);

        // Enforce global shard memory cap by evicting oldest expired or oldest record if full
        if !self.documents.contains_key(&doc_key) && self.documents.len() >= self.cfg.max_documents
        {
            self.prune_expired(now);
            if self.documents.len() >= self.cfg.max_documents {
                if let Some(oldest_key) = self
                    .documents
                    .iter()
                    .min_by_key(|(_, d)| d.indexed_at)
                    .map(|(k, _)| *k)
                {
                    self.documents.remove(&oldest_key);
                }
            }
        }

        let base_posting = PostingEntry {
            doc_ref: record.doc_ref(),
            url: canonical_url.clone(),
            domain: domain.clone(),
            content_hash: record.content_hash.clone(),
            title: record.title.clone(),
            language: record.language.clone(),
            indexed_at: record.indexed_at,
            expires_at: record.expires_at,
            publisher: record.publisher.clone(),
            binary_code: record.binary_code,
            weight: 128,
        };

        // 1. Keyword inverted index
        let terms_len = record.terms.len().max(1);
        for (rank, term) in record.terms.iter().enumerate() {
            let key = DhtKey::keyword(term);
            let mut entry = base_posting.clone();
            // Higher weight for earlier (more frequent) terms
            let frac = 1.0 - (rank as f64 / (terms_len as f64 + 1.0));
            entry.weight = (frac * 255.0).round().clamp(16.0, 255.0) as u8;
            self.insert_posting(IndexNamespace::Keyword, key, entry, now);
        }

        // 2. Semantic coarse centroid index
        for &centroid_id in &record.semantic_centroids {
            let key = DhtKey::semantic(&self.cfg.semantic_codebook_version, centroid_id);
            self.insert_posting(IndexNamespace::Semantic, key, base_posting.clone(), now);
        }

        // 3. Temporal feed index (bucketed by UTC epoch hour)
        let epoch_hour = record.indexed_at / 3600;
        let temporal_key = DhtKey::temporal(epoch_hour);
        self.insert_posting(
            IndexNamespace::Temporal,
            temporal_key,
            base_posting.clone(),
            now,
        );

        // 4. Domain history index
        let dom_key = DhtKey::domain(&domain);
        let dom_entry = self.domains.entry(dom_key).or_insert_with(|| DomainEntry {
            domain: domain.clone(),
            urls: HashSet::new(),
            publishers: HashSet::new(),
            last_indexed_at: record.indexed_at,
        });
        dom_entry.urls.insert(canonical_url);
        dom_entry.publishers.insert(record.publisher.clone());
        dom_entry.last_indexed_at = dom_entry.last_indexed_at.max(record.indexed_at);

        // 5. Document metadata record
        self.documents.insert(doc_key, record);
        Ok(())
    }

    /// Store an independent signed verification attestation for a URL.
    pub fn put_attestation(&mut self, att: AttestationRecord) -> Result<()> {
        let now = now_unix_secs();
        att.verify(now)?;
        let canonical_url = normalize_url(&att.url)?;
        let key = DhtKey::attestation(&canonical_url);
        let list = self.attestations.entry(key).or_default();
        list.retain(|a| a.expires_at > now && a.verifier != att.verifier);
        list.push(att);
        if list.len() > 64 {
            list.sort_by_key(|a| std::cmp::Reverse(a.verified_at));
            list.truncate(64);
        }
        Ok(())
    }

    /// Apply a signed deletion tombstone and purge matching URL records from this shard.
    pub fn put_tombstone(&mut self, tombstone: DeletionTombstone) -> Result<()> {
        tombstone.verify()?;
        let canonical_url = normalize_url(&tombstone.url)?;
        let doc_key = DhtKey::document(&canonical_url);
        self.documents.remove(&doc_key);
        self.attestations
            .remove(&DhtKey::attestation(&canonical_url));
        for list in self.keyword_postings.values_mut() {
            list.retain(|p| p.url != canonical_url);
        }
        for list in self.semantic_postings.values_mut() {
            list.retain(|p| p.url != canonical_url);
        }
        for list in self.temporal_postings.values_mut() {
            list.retain(|p| p.url != canonical_url);
        }
        self.tombstones.insert(canonical_url, tombstone);
        Ok(())
    }

    pub fn get_document(&self, key: &DhtKey) -> Option<DocumentRecord> {
        let now = now_unix_secs();
        self.documents
            .get(key)
            .filter(|d| !d.is_expired(now))
            .cloned()
    }

    pub fn get_postings(&self, ns: IndexNamespace, key: &DhtKey) -> Vec<PostingEntry> {
        let now = now_unix_secs();
        let map = match ns {
            IndexNamespace::Keyword => &self.keyword_postings,
            IndexNamespace::Semantic => &self.semantic_postings,
            IndexNamespace::Temporal => &self.temporal_postings,
            _ => return Vec::new(),
        };
        map.get(key)
            .map(|list| {
                list.iter()
                    .filter(|p| p.expires_at > now && !self.tombstones.contains_key(&p.url))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn get_domain(&self, key: &DhtKey) -> Option<DomainRecord> {
        self.domains.get(key).map(|d| DomainRecord {
            domain: d.domain.clone(),
            document_count: d.urls.len() as u32,
            last_indexed_at: d.last_indexed_at,
            distinct_publishers: d.publishers.len() as u32,
        })
    }

    pub fn get_attestations(&self, key: &DhtKey) -> Vec<AttestationRecord> {
        let now = now_unix_secs();
        self.attestations
            .get(key)
            .map(|list| list.iter().filter(|a| a.expires_at > now).cloned().collect())
            .unwrap_or_default()
    }

    pub fn valid_attestation_count(&self, canonical_url: &str, content_hash: &str) -> u32 {
        let now = now_unix_secs();
        let key = DhtKey::attestation(canonical_url);
        self.attestations
            .get(&key)
            .map(|list| {
                list.iter()
                    .filter(|a| {
                        a.expires_at > now
                            && a.status == AttestationStatus::Valid
                            && a.content_hash == content_hash
                    })
                    .count() as u32
            })
            .unwrap_or(0)
    }

    pub fn is_tombstoned(&self, canonical_url: &str) -> bool {
        self.tombstones.contains_key(canonical_url)
    }

    pub fn prune_expired(&mut self, now: u64) {
        self.documents.retain(|_, d| d.expires_at > now);
        for map in [
            &mut self.keyword_postings,
            &mut self.semantic_postings,
            &mut self.temporal_postings,
        ] {
            map.retain(|_, list| {
                list.retain(|p| p.expires_at > now);
                !list.is_empty()
            });
        }
        self.attestations.retain(|_, list| {
            list.retain(|a| a.expires_at > now);
            !list.is_empty()
        });
    }

    /// Build a signed `ManifestRecord` summarizing this node's current shard integrity hashes
    /// and record counts for the given epoch.
    pub fn build_manifest(
        &self,
        epoch: u64,
        identity: &vineyard_core::NodeIdentity,
    ) -> vineyard_core::ManifestRecord {
        let hash_map_keys = |keys: Vec<String>| -> String {
            let mut sorted = keys;
            sorted.sort();
            vineyard_core::crypto::prefixed_sha256(sorted.join("\n").as_bytes())
        };

        let doc_keys: Vec<String> = self
            .documents
            .values()
            .map(|d| d.doc_ref())
            .collect();
        let kw_postings: u64 = self.keyword_postings.values().map(|v| v.len() as u64).sum();
        let sem_postings: u64 = self.semantic_postings.values().map(|v| v.len() as u64).sum();
        let shards = vec![
            vineyard_core::ShardRef {
                namespace: IndexNamespace::Document,
                shard_id: "doc-shard-0".into(),
                record_count: self.documents.len() as u64,
                byte_size: (self.documents.len() * 1024) as u64,
                integrity_hash: hash_map_keys(doc_keys),
            },
            vineyard_core::ShardRef {
                namespace: IndexNamespace::Keyword,
                shard_id: "kw-shard-0".into(),
                record_count: kw_postings,
                byte_size: kw_postings * 256,
                integrity_hash: hash_map_keys(
                    self.keyword_postings.keys().map(|k| k.to_hex()).collect(),
                ),
            },
            vineyard_core::ShardRef {
                namespace: IndexNamespace::Semantic,
                shard_id: "sem-shard-0".into(),
                record_count: sem_postings,
                byte_size: sem_postings * 256,
                integrity_hash: hash_map_keys(
                    self.semantic_postings.keys().map(|k| k.to_hex()).collect(),
                ),
            },
        ];

        let mut manifest = vineyard_core::ManifestRecord {
            version: vineyard_core::VINEYARD_RECORD_VERSION,
            epoch,
            created_at: now_unix_secs(),
            total_documents: self.documents.len() as u64,
            total_postings: kw_postings + sem_postings,
            shards,
            integrity_hash: String::new(),
            publisher: String::new(),
            signature: String::new(),
        };
        manifest.sign(identity);
        manifest
    }

    pub fn counts(&self) -> StoreCounts {
        StoreCounts {
            documents: self.documents.len(),
            keyword_keys: self.keyword_postings.len(),
            semantic_keys: self.semantic_postings.len(),
            domain_keys: self.domains.len(),
            attestation_keys: self.attestations.len(),
            temporal_keys: self.temporal_postings.len(),
            tombstones: self.tombstones.len(),
        }
    }

    fn insert_posting(&mut self, ns: IndexNamespace, key: DhtKey, entry: PostingEntry, now: u64) {
        let att_count_for = |url: &str, hash: &str, atts: &HashMap<DhtKey, Vec<AttestationRecord>>| -> u32 {
            let akey = DhtKey::attestation(url);
            atts.get(&akey)
                .map(|l| {
                    l.iter()
                        .filter(|a| {
                            a.expires_at > now
                                && a.status == AttestationStatus::Valid
                                && a.content_hash == hash
                        })
                        .count() as u32
                })
                .unwrap_or(0)
        };

        let atts = &self.attestations;
        let max_per_domain = self.cfg.max_postings_per_domain_per_key;
        let max_per_pub = self.cfg.max_postings_per_publisher_per_key;
        let max_total = self.cfg.max_postings_per_key;

        let map = match ns {
            IndexNamespace::Keyword => &mut self.keyword_postings,
            IndexNamespace::Semantic => &mut self.semantic_postings,
            IndexNamespace::Temporal => &mut self.temporal_postings,
            _ => return,
        };

        let list = map.entry(key).or_default();
        // Drop expired and replace existing entry for the exact same URL
        list.retain(|p| p.expires_at > now && p.url != entry.url);

        // Enforce per-domain cap inside this bucket (evict oldest from same domain if exceeded)
        let same_domain_count = list.iter().filter(|p| p.domain == entry.domain).count();
        if same_domain_count >= max_per_domain {
            if let Some(pos) = list
                .iter()
                .enumerate()
                .filter(|(_, p)| p.domain == entry.domain)
                .min_by_key(|(_, p)| p.indexed_at)
                .map(|(i, _)| i)
            {
                list.remove(pos);
            }
        }

        // Enforce per-publisher cap inside this bucket (anti-Sybil slot protection)
        let same_pub_count = list.iter().filter(|p| p.publisher == entry.publisher).count();
        if same_pub_count >= max_per_pub {
            if let Some(pos) = list
                .iter()
                .enumerate()
                .filter(|(_, p)| p.publisher == entry.publisher)
                .min_by_key(|(_, p)| p.indexed_at)
                .map(|(i, _)| i)
            {
                list.remove(pos);
            }
        }

        list.push(entry);

        // Keep top entries preferring independent attestations, then weight, then recency
        if list.len() > max_total {
            list.sort_by(|a, b| {
                let aa = att_count_for(&a.url, &a.content_hash, atts);
                let ba = att_count_for(&b.url, &b.content_hash, atts);
                ba.cmp(&aa)
                    .then_with(|| b.weight.cmp(&a.weight))
                    .then_with(|| b.indexed_at.cmp(&a.indexed_at))
            });
            list.truncate(max_total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vineyard_core::{NodeIdentity, VINEYARD_RECORD_VERSION};

    fn make_record(id: &NodeIdentity, url: &str, terms: &[&str], pow: u32) -> DocumentRecord {
        let now = now_unix_secs();
        let mut rec = DocumentRecord {
            version: VINEYARD_RECORD_VERSION,
            url: url.into(),
            content_hash: format!("sha256:{:064x}", 42),
            extractor_version: vineyard_core::VINEYARD_EXTRACTOR_VERSION.into(),
            title: format!("Title for {url}"),
            language: "en".into(),
            indexed_at: now,
            expires_at: now + 3600,
            terms: terms.iter().map(|s| s.to_string()).collect(),
            embedding_ref: None,
            semantic_centroids: vec![7, 42],
            binary_code: 0xdeadbeef,
            publisher: String::new(),
            pow_nonce: 0,
            signature: String::new(),
        };
        rec.sign(id, pow);
        rec
    }

    #[test]
    fn enforces_per_domain_cap_and_tombstone_deletion() {
        let mut store = DhtStore::new(DhtStoreConfig {
            min_pow_bits: 4,
            max_postings_per_domain_per_key: 2,
            ..Default::default()
        });
        let id = NodeIdentity::generate();

        for i in 1..=4 {
            let rec = make_record(&id, &format!("https://spam.example/p{i}"), &["rust"], 4);
            store.put_document(rec).unwrap();
        }
        let postings = store.get_postings(IndexNamespace::Keyword, &DhtKey::keyword("rust"));
        assert_eq!(postings.len(), 2, "per-domain bucket cap must bound spam");

        // Submit signed tombstone for one of the remaining URLs
        let target_url = postings[0].url.clone();
        let mut tomb = DeletionTombstone {
            version: VINEYARD_RECORD_VERSION,
            url: target_url.clone(),
            requested_at: now_unix_secs(),
            reason: "author opt-out".into(),
            requester: String::new(),
            signature: String::new(),
        };
        tomb.sign(&id);
        store.put_tombstone(tomb).unwrap();

        let after = store.get_postings(IndexNamespace::Keyword, &DhtKey::keyword("rust"));
        assert!(after.iter().all(|p| p.url != target_url));
    }
}
