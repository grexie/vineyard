use crate::key::DhtKey;
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use vineyard_core::record::now_unix_secs;
use vineyard_core::{
    normalize_domain, normalize_url, AttestationRecord, AttestationStatus, DeletionTombstone,
    DocumentRecord, DomainRecord, FaviconRecord, IndexNamespace, PostingEntry, Result,
    VineyardError,
};

const DOCS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("documents");
const FAVICONS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("favicons");
const TOMBSTONES_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("tombstones");

/// Incremental B-tree mutation applied asynchronously to `<data_dir>/vineyard.redb`.
#[derive(Debug, Clone)]
pub enum DiskOp {
    PutDoc([u8; 32], Vec<u8>),
    DelDoc([u8; 32]),
    PutFavicon([u8; 32], Vec<u8>),
    DelFavicon([u8; 32]),
    PutTombstone(String, Vec<u8>),
}

fn default_max_disk_percent() -> f64 {
    10.0
}

/// Default fallback in-memory index cap when no `data_dir` is configured (512 MiB).
const DEFAULT_IN_MEMORY_CAP_BYTES: u64 = 512 * 1024 * 1024;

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
    /// Optional on-disk directory where the local DHT shard index persists (e.g. external SSD).
    #[serde(default)]
    pub data_dir: Option<PathBuf>,
    /// Maximum percentage of the hosting disk's total capacity this local index may consume (default: 10%).
    #[serde(default = "default_max_disk_percent")]
    pub max_disk_percent: f64,
    /// Optional explicit byte ceiling overriding the `max_disk_percent` volume calculation.
    #[serde(default)]
    pub max_index_bytes: Option<u64>,
}

impl Default for DhtStoreConfig {
    fn default() -> Self {
        Self {
            storage_role: StorageRole::Storage,
            min_pow_bits: 8,
            max_postings_per_key: 128,
            max_postings_per_domain_per_key: 3,
            max_postings_per_publisher_per_key: 8,
            max_documents: 500_000,
            max_publishes_per_minute_per_publisher: 60,
            semantic_codebook_version: "sem-codebook-v1".to_string(),
            data_dir: None,
            max_disk_percent: default_max_disk_percent(),
            max_index_bytes: None,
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
            data_dir: None,
            max_disk_percent: 5.0,
            max_index_bytes: Some(32 * 1024 * 1024),
        }
    }

    pub fn lightweight() -> Self {
        Self {
            storage_role: StorageRole::Light,
            max_documents: 0,
            max_postings_per_key: 0,
            max_index_bytes: Some(0),
            ..Self::default()
        }
    }
}

/// Snapshot of stored records across all Vineyard DHT namespaces + LRU disk budget telemetry.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct StoreCounts {
    pub documents: usize,
    pub keyword_keys: usize,
    pub semantic_keys: usize,
    pub domain_keys: usize,
    pub attestation_keys: usize,
    pub temporal_keys: usize,
    pub tombstones: usize,
    pub favicons: usize,
    pub index_bytes_used: u64,
    pub index_byte_cap: u64,
    pub disk_total_bytes: u64,
    pub max_disk_percent: f64,
    pub lru_evictions: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PersistedIndexSnapshot {
    pub version: u32,
    pub documents: Vec<DocumentRecord>,
    pub favicons: Vec<FaviconRecord>,
    pub tombstones: Vec<DeletionTombstone>,
}

/// LRU-bounded, disk-budget-aware shard store for the Vineyard DHT namespaces:
/// Keyword, Semantic, Document, Domain, Attestation, Temporal, Favicon (+ Deletion Tombstones).
#[derive(Debug)]
pub struct DhtStore {
    cfg: DhtStoreConfig,
    documents: HashMap<DhtKey, DocumentRecord>,
    keyword_postings: HashMap<DhtKey, Vec<PostingEntry>>,
    semantic_postings: HashMap<DhtKey, Vec<PostingEntry>>,
    temporal_postings: HashMap<DhtKey, Vec<PostingEntry>>,
    domains: HashMap<DhtKey, DomainEntry>,
    favicons: HashMap<DhtKey, FaviconRecord>,
    attestations: HashMap<DhtKey, Vec<AttestationRecord>>,
    tombstones: HashMap<String, DeletionTombstone>,
    /// Anti-Sybil per-publisher sliding rate limiter: publisher -> recent unix timestamps
    publish_windows: HashMap<String, Vec<u64>>,
    /// Lock-free monotonic LRU clock & per-record access stamps / byte accounting
    lru_clock: AtomicU64,
    doc_lru: HashMap<DhtKey, AtomicU64>,
    doc_bytes: HashMap<DhtKey, u64>,
    favicon_lru: HashMap<DhtKey, AtomicU64>,
    favicon_bytes: HashMap<DhtKey, u64>,
    estimated_index_bytes: u64,
    index_byte_cap: u64,
    disk_total_bytes: u64,
    lru_evictions: u64,
    /// Embedded ACID B-tree store (`<data_dir>/vineyard.redb`) for incremental O(log N) persistence.
    db: Option<Arc<Database>>,
    pending_disk_ops: Vec<DiskOp>,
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
        let mut disk_total_bytes = 0u64;
        let mut computed_cap = DEFAULT_IN_MEMORY_CAP_BYTES;
        let mut db = None;

        if let Some(ref dir) = cfg.data_dir {
            let _ = std::fs::create_dir_all(dir);
            if let Some((total, cap)) = detect_volume_disk_budget(dir, cfg.max_disk_percent) {
                disk_total_bytes = total;
                computed_cap = cap;
            }
            if cfg.storage_role != StorageRole::Light {
                let db_path = dir.join("vineyard.redb");
                if let Ok(opened) = Database::create(&db_path) {
                    // Ensure tables exist
                    if let Ok(wtx) = opened.begin_write() {
                        let _ = wtx.open_table(DOCS_TABLE);
                        let _ = wtx.open_table(FAVICONS_TABLE);
                        let _ = wtx.open_table(TOMBSTONES_TABLE);
                        let _ = wtx.commit();
                    }
                    db = Some(Arc::new(opened));
                }
            }
        }
        let index_byte_cap = cfg.max_index_bytes.unwrap_or(computed_cap);

        let mut store = Self {
            cfg,
            documents: HashMap::new(),
            keyword_postings: HashMap::new(),
            semantic_postings: HashMap::new(),
            temporal_postings: HashMap::new(),
            domains: HashMap::new(),
            favicons: HashMap::new(),
            attestations: HashMap::new(),
            tombstones: HashMap::new(),
            publish_windows: HashMap::new(),
            lru_clock: AtomicU64::new(1),
            doc_lru: HashMap::new(),
            doc_bytes: HashMap::new(),
            favicon_lru: HashMap::new(),
            favicon_bytes: HashMap::new(),
            estimated_index_bytes: 0,
            index_byte_cap,
            disk_total_bytes,
            lru_evictions: 0,
            db,
            pending_disk_ops: Vec::new(),
        };
        store.load_from_disk();
        store
    }

    fn next_lru_tick(&self) -> u64 {
        self.lru_clock.fetch_add(1, Ordering::Relaxed)
    }

    pub fn db_handle(&self) -> Option<Arc<Database>> {
        self.db.clone()
    }

    pub fn pending_disk_op_count(&self) -> usize {
        self.pending_disk_ops.len()
    }

    pub fn take_pending_disk_ops(&mut self) -> Vec<DiskOp> {
        std::mem::take(&mut self.pending_disk_ops)
    }

    /// Apply a batch of incremental `DiskOp`s in a single ACID `redb` write transaction.
    pub fn apply_disk_ops(db: &Database, ops: &[DiskOp]) {
        if ops.is_empty() {
            return;
        }
        let Ok(wtx) = db.begin_write() else {
            return;
        };
        {
            if let (Ok(mut docs), Ok(mut favs), Ok(mut tombs)) = (
                wtx.open_table(DOCS_TABLE),
                wtx.open_table(FAVICONS_TABLE),
                wtx.open_table(TOMBSTONES_TABLE),
            ) {
                for op in ops {
                    match op {
                        DiskOp::PutDoc(k, v) => {
                            let _ = docs.insert(k.as_slice(), v.as_slice());
                        }
                        DiskOp::DelDoc(k) => {
                            let _ = docs.remove(k.as_slice());
                        }
                        DiskOp::PutFavicon(k, v) => {
                            let _ = favs.insert(k.as_slice(), v.as_slice());
                        }
                        DiskOp::DelFavicon(k) => {
                            let _ = favs.remove(k.as_slice());
                        }
                        DiskOp::PutTombstone(url, v) => {
                            let _ = tombs.insert(url.as_str(), v.as_slice());
                        }
                    }
                }
            }
        }
        let _ = wtx.commit();
    }

    /// Flush all queued incremental mutations synchronously to `vineyard.redb`.
    pub fn persist_to_disk(&mut self) {
        let Some(db) = self.db.clone() else {
            return;
        };
        let ops = std::mem::take(&mut self.pending_disk_ops);
        Self::apply_disk_ops(&db, &ops);
    }

    fn load_from_disk(&mut self) {
        let mut loaded_from_redb = 0usize;
        if let Some(db) = self.db.clone() {
            if let Ok(rtx) = db.begin_read() {
                if let Ok(tombs) = rtx.open_table(TOMBSTONES_TABLE) {
                    if let Ok(iter) = tombs.iter() {
                        for entry in iter.flatten() {
                            if let Ok(t) =
                                serde_json::from_slice::<DeletionTombstone>(entry.1.value())
                            {
                                let _ = self.put_tombstone_inner(t, false);
                            }
                        }
                    }
                }
                if let Ok(favs) = rtx.open_table(FAVICONS_TABLE) {
                    if let Ok(iter) = favs.iter() {
                        for entry in iter.flatten() {
                            if let Ok(f) = serde_json::from_slice::<FaviconRecord>(entry.1.value())
                            {
                                let _ = self.put_favicon_inner(f, false);
                            }
                        }
                    }
                }
                if let Ok(docs) = rtx.open_table(DOCS_TABLE) {
                    if let Ok(iter) = docs.iter() {
                        for entry in iter.flatten() {
                            if let Ok(d) = serde_json::from_slice::<DocumentRecord>(entry.1.value())
                            {
                                self.publish_windows.clear();
                                if self.put_document_inner(d, false).is_ok() {
                                    loaded_from_redb += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        self.publish_windows.clear();

        // One-time automatic migration from legacy `dht-index.json` into `vineyard.redb`!
        if let Some(dir) = self.cfg.data_dir.clone() {
            let legacy = dir.join("dht-index.json");
            if legacy.exists() {
                if loaded_from_redb == 0 {
                    if let Ok(bytes) = std::fs::read(&legacy) {
                        if let Ok(snap) = serde_json::from_slice::<PersistedIndexSnapshot>(&bytes) {
                            for tomb in snap.tombstones {
                                let _ = self.put_tombstone_inner(tomb, true);
                            }
                            for fav in snap.favicons {
                                let _ = self.put_favicon_inner(fav, true);
                            }
                            for doc in snap.documents {
                                self.publish_windows.clear();
                                let _ = self.put_document_inner(doc, true);
                            }
                            self.publish_windows.clear();
                            self.persist_to_disk();
                        }
                    }
                }
                let migrated = dir.join("dht-index.json.migrated");
                let _ = std::fs::rename(&legacy, &migrated);
            }
        }
    }

    pub fn config(&self) -> &DhtStoreConfig {
        &self.cfg
    }

    /// Validate signature, PoW, expiry, tombstone status, and rate limit, then index
    /// the `DocumentRecord` across Document, Keyword, Semantic, Domain, and Temporal namespaces.
    pub fn put_document(&mut self, record: DocumentRecord) -> Result<()> {
        self.put_document_inner(record, true)
    }

    fn put_document_inner(&mut self, record: DocumentRecord, record_disk_op: bool) -> Result<()> {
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
        let incoming_bytes = estimate_doc_bytes(&record);
        let existing_bytes = self.doc_bytes.get(&doc_key).copied().unwrap_or(0);

        // Enforce both `max_documents` and the 10%-of-disk LRU byte ceiling
        if !self.documents.contains_key(&doc_key) {
            self.enforce_lru_budget(now, incoming_bytes, 1);
        } else if incoming_bytes > existing_bytes {
            self.enforce_lru_budget(now, incoming_bytes - existing_bytes, 0);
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

        // 5. Document metadata record + LRU accounting
        let tick = self.next_lru_tick();
        if let Some(prev) = self.doc_bytes.insert(doc_key, incoming_bytes) {
            self.estimated_index_bytes = self.estimated_index_bytes.saturating_sub(prev);
        }
        self.estimated_index_bytes = self.estimated_index_bytes.saturating_add(incoming_bytes);
        self.doc_lru.insert(doc_key, AtomicU64::new(tick));
        if record_disk_op && self.db.is_some() {
            if let Ok(bytes) = serde_json::to_vec(&record) {
                self.pending_disk_ops
                    .push(DiskOp::PutDoc(doc_key.0, bytes));
            }
        }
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
        self.put_tombstone_inner(tombstone, true)
    }

    fn put_tombstone_inner(
        &mut self,
        tombstone: DeletionTombstone,
        record_disk_op: bool,
    ) -> Result<()> {
        tombstone.verify()?;
        let canonical_url = normalize_url(&tombstone.url)?;
        let doc_key = DhtKey::document(&canonical_url);
        self.remove_document_key(&doc_key);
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
        if record_disk_op && self.db.is_some() {
            if let Ok(bytes) = serde_json::to_vec(&tombstone) {
                self.pending_disk_ops
                    .push(DiskOp::PutTombstone(canonical_url.clone(), bytes));
            }
        }
        self.tombstones.insert(canonical_url, tombstone);
        Ok(())
    }

    pub fn get_document(&self, key: &DhtKey) -> Option<DocumentRecord> {
        let now = now_unix_secs();
        let doc = self.documents.get(key).filter(|d| !d.is_expired(now))?;
        if let Some(stamp) = self.doc_lru.get(key) {
            stamp.store(self.next_lru_tick(), Ordering::Relaxed);
        }
        Some(doc.clone())
    }

    pub fn get_postings(&self, ns: IndexNamespace, key: &DhtKey) -> Vec<PostingEntry> {
        let now = now_unix_secs();
        let map = match ns {
            IndexNamespace::Keyword => &self.keyword_postings,
            IndexNamespace::Semantic => &self.semantic_postings,
            IndexNamespace::Temporal => &self.temporal_postings,
            _ => return Vec::new(),
        };
        let entries: Vec<PostingEntry> = map
            .get(key)
            .map(|list| {
                list.iter()
                    .filter(|p| p.expires_at > now && !self.tombstones.contains_key(&p.url))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        // Bump LRU recency for every matched document hit
        if !entries.is_empty() {
            let tick = self.next_lru_tick();
            for p in &entries {
                let dk = DhtKey::document(&p.url);
                if let Some(stamp) = self.doc_lru.get(&dk) {
                    stamp.store(tick, Ordering::Relaxed);
                }
            }
        }
        entries
    }

    /// Store a signed domain favicon record in the DHT (`fav:v1:<domain>`).
    pub fn put_favicon(&mut self, favicon: FaviconRecord) -> Result<()> {
        self.put_favicon_inner(favicon, true)
    }

    fn put_favicon_inner(&mut self, favicon: FaviconRecord, record_disk_op: bool) -> Result<()> {
        let now = now_unix_secs();
        favicon.verify(now)?;
        if self.cfg.storage_role == StorageRole::Light {
            return Ok(());
        }
        let key = DhtKey::favicon(&favicon.domain);
        let incoming = estimate_favicon_bytes(&favicon);
        let existing = self.favicon_bytes.get(&key).copied().unwrap_or(0);
        if incoming > existing {
            self.enforce_lru_budget(now, incoming - existing, 0);
        }
        if let Some(prev) = self.favicon_bytes.insert(key, incoming) {
            self.estimated_index_bytes = self.estimated_index_bytes.saturating_sub(prev);
        }
        self.estimated_index_bytes = self.estimated_index_bytes.saturating_add(incoming);
        self.favicon_lru
            .insert(key, AtomicU64::new(self.next_lru_tick()));
        if record_disk_op && self.db.is_some() {
            if let Ok(bytes) = serde_json::to_vec(&favicon) {
                self.pending_disk_ops
                    .push(DiskOp::PutFavicon(key.0, bytes));
            }
        }
        self.favicons.insert(key, favicon);
        Ok(())
    }

    pub fn get_favicon(&self, key: &DhtKey) -> Option<FaviconRecord> {
        let now = now_unix_secs();
        let fav = self.favicons.get(key).filter(|f| f.expires_at > now)?;
        if let Some(stamp) = self.favicon_lru.get(key) {
            stamp.store(self.next_lru_tick(), Ordering::Relaxed);
        }
        Some(fav.clone())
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
        let expired_docs: Vec<DhtKey> = self
            .documents
            .iter()
            .filter(|(_, d)| d.expires_at <= now)
            .map(|(k, _)| *k)
            .collect();
        for k in expired_docs {
            self.remove_document_key(&k);
        }
        let expired_favs: Vec<DhtKey> = self
            .favicons
            .iter()
            .filter(|(_, f)| f.expires_at <= now)
            .map(|(k, _)| *k)
            .collect();
        for k in expired_favs {
            self.remove_favicon_key(&k);
        }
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

    /// Enforce both `max_documents` and the disk-percentage LRU byte budget by first pruning
    /// expired records and then evicting the least recently used documents/favicons.
    fn enforce_lru_budget(&mut self, now: u64, incoming_bytes: u64, incoming_docs: usize) {
        let needs_doc_evict = |s: &Self| {
            incoming_docs > 0 && s.documents.len().saturating_add(incoming_docs) > s.cfg.max_documents
        };
        let needs_byte_evict = |s: &Self| {
            s.index_byte_cap > 0
                && s.estimated_index_bytes.saturating_add(incoming_bytes) > s.index_byte_cap
        };

        if !needs_doc_evict(self) && !needs_byte_evict(self) {
            return;
        }
        self.prune_expired(now);

        while needs_doc_evict(self) || needs_byte_evict(self) {
            if let Some(lru_doc_key) = self
                .documents
                .keys()
                .min_by_key(|k| {
                    self.doc_lru
                        .get(k)
                        .map(|a| a.load(Ordering::Relaxed))
                        .unwrap_or(0)
                })
                .copied()
            {
                self.remove_document_key(&lru_doc_key);
                self.lru_evictions = self.lru_evictions.saturating_add(1);
                continue;
            }
            if let Some(lru_fav_key) = self
                .favicons
                .keys()
                .min_by_key(|k| {
                    self.favicon_lru
                        .get(k)
                        .map(|a| a.load(Ordering::Relaxed))
                        .unwrap_or(0)
                })
                .copied()
            {
                self.remove_favicon_key(&lru_fav_key);
                self.lru_evictions = self.lru_evictions.saturating_add(1);
                continue;
            }
            break;
        }
    }

    fn remove_document_key(&mut self, key: &DhtKey) {
        if let Some(doc) = self.documents.remove(key) {
            if self.db.is_some() {
                self.pending_disk_ops.push(DiskOp::DelDoc(key.0));
            }
            if let Some(sz) = self.doc_bytes.remove(key) {
                self.estimated_index_bytes = self.estimated_index_bytes.saturating_sub(sz);
            }
            self.doc_lru.remove(key);
            let url = doc.url;
            for term in &doc.terms {
                let kw = DhtKey::keyword(term);
                if let Some(list) = self.keyword_postings.get_mut(&kw) {
                    list.retain(|p| p.url != url);
                    if list.is_empty() {
                        self.keyword_postings.remove(&kw);
                    }
                }
            }
            for &cid in &doc.semantic_centroids {
                let sk = DhtKey::semantic(&self.cfg.semantic_codebook_version, cid);
                if let Some(list) = self.semantic_postings.get_mut(&sk) {
                    list.retain(|p| p.url != url);
                    if list.is_empty() {
                        self.semantic_postings.remove(&sk);
                    }
                }
            }
            let tk = DhtKey::temporal(doc.indexed_at / 3600);
            if let Some(list) = self.temporal_postings.get_mut(&tk) {
                list.retain(|p| p.url != url);
                if list.is_empty() {
                    self.temporal_postings.remove(&tk);
                }
            }
        }
    }

    fn remove_favicon_key(&mut self, key: &DhtKey) {
        if self.favicons.remove(key).is_some() {
            if self.db.is_some() {
                self.pending_disk_ops
                    .push(DiskOp::DelFavicon(key.0));
            }
            if let Some(sz) = self.favicon_bytes.remove(key) {
                self.estimated_index_bytes = self.estimated_index_bytes.saturating_sub(sz);
            }
            self.favicon_lru.remove(key);
        }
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
            favicons: self.favicons.len(),
            index_bytes_used: self.estimated_index_bytes,
            index_byte_cap: self.index_byte_cap,
            disk_total_bytes: self.disk_total_bytes,
            max_disk_percent: self.cfg.max_disk_percent,
            lru_evictions: self.lru_evictions,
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

        // Keep top entries preferring independent attestations, then weight, then recency.
        // Fast O(N) single-element eviction without sorting or hashing when `atts` is empty!
        if list.len() > max_total {
            if atts.is_empty() {
                if let Some((worst_idx, _)) = list
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| (p.weight, p.indexed_at))
                {
                    list.swap_remove(worst_idx);
                }
            } else {
                if let Some((worst_idx, _)) = list
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| {
                        (
                            att_count_for(&p.url, &p.content_hash, atts),
                            p.weight,
                            p.indexed_at,
                        )
                    })
                {
                    list.swap_remove(worst_idx);
                }
            }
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

    #[test]
    fn lru_evicts_least_recently_used_documents_under_byte_cap() {
        let mut store = DhtStore::new(DhtStoreConfig {
            min_pow_bits: 0,
            max_index_bytes: Some(2_800),
            max_documents: 100,
            ..Default::default()
        });
        let id = NodeIdentity::generate();

        let r1 = make_record(&id, "https://a.example/one", &["alpha"], 0);
        let r2 = make_record(&id, "https://b.example/two", &["beta"], 0);
        store.put_document(r1).unwrap();
        store.put_document(r2).unwrap();

        // Touch r1 via get_document so r2 becomes the least recently used record
        assert!(store.get_document(&DhtKey::document("https://a.example/one")).is_some());

        let r3 = make_record(&id, "https://c.example/three", &["gamma"], 0);
        store.put_document(r3).unwrap();

        assert!(
            store.get_document(&DhtKey::document("https://a.example/one")).is_some(),
            "recently read document should survive LRU eviction"
        );
        assert!(
            store.get_document(&DhtKey::document("https://b.example/two")).is_none(),
            "least recently used document should be evicted under byte cap"
        );
        assert!(store.counts().lru_evictions >= 1);
    }
}

fn estimate_doc_bytes(rec: &DocumentRecord) -> u64 {
    let base = rec.url.len()
        + rec.title.len()
        + rec.content_hash.len()
        + rec.publisher.len()
        + rec.signature.len()
        + 256;
    let postings = (rec.terms.len() + rec.semantic_centroids.len() + 1) * 160;
    (base + postings) as u64
}

fn estimate_favicon_bytes(fav: &FaviconRecord) -> u64 {
    (fav.domain.len() + fav.data_uri.len() + fav.signature.len() + 192) as u64
}

/// Detect the hosting volume's total & available bytes using POSIX `df -k <path>` and compute
/// a safe LRU byte cap of at most `max_disk_percent`% of total disk (and at most 50% of free space).
pub fn detect_volume_disk_budget(path: &Path, max_disk_percent: f64) -> Option<(u64, u64)> {
    let out = std::process::Command::new("df")
        .arg("-k")
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let data_line = text.lines().nth(1)?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    // POSIX `df -k`: Filesystem  1024-blocks  Used  Available ...
    let total_kb: u64 = cols[1].parse().ok()?;
    let avail_kb: u64 = cols[3].parse().ok()?;
    let total_bytes = total_kb.saturating_mul(1024);
    let avail_bytes = avail_kb.saturating_mul(1024);
    let pct = max_disk_percent.clamp(0.1, 50.0) / 100.0;
    let pct_cap = (total_bytes as f64 * pct) as u64;
    let avail_guard = (avail_bytes as f64 * 0.50) as u64;
    let cap_bytes = pct_cap.min(avail_guard).max(64 * 1024 * 1024);
    Some((total_bytes, cap_bytes))
}
