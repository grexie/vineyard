use crate::crypto::{mine_pow_nonce, verify_pow_nonce, verify_publisher_signature, NodeIdentity};
use crate::error::{Result, VineyardError};
use crate::scoring::CandidateScores;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current Vineyard signed record schema version.
pub const VINEYARD_RECORD_VERSION: u32 = 1;

/// Current Solid `wasip2` extractor schema version stamped onto `DocumentRecord`s.
pub const VINEYARD_EXTRACTOR_VERSION: &str = "vineyard-extractor/0.1.0";

/// Default TTL for published document index records (7 days).
pub const DEFAULT_RECORD_TTL_SECS: u64 = 7 * 24 * 3600;

/// Maximum number of indexed terms per document record (prevents DHT posting bloat).
pub const MAX_TERMS_PER_RECORD: usize = 32;

/// Maximum number of semantic centroids per document record.
pub const MAX_CENTROIDS_PER_RECORD: usize = 4;

/// Dedicated index namespaces inside the Vineyard Kademlia DHT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexNamespace {
    /// Traditional inverted search index (`kw:v1:<term>`).
    Keyword,
    /// Coarse semantic centroid buckets (`sem:v1:<centroid_id>`).
    Semantic,
    /// Content-addressed document metadata (`doc:v1:<url_hash>`).
    Document,
    /// Publisher / domain history and freshness (`dom:v1:<domain>`).
    Domain,
    /// Independent signed verification records (`att:v1:<url_hash>`).
    Attestation,
    /// Recently discovered or updated documents (`tmp:v1:<epoch_hour>`).
    Temporal,
    /// Signed shard manifests (`man:v1:<epoch>`).
    Manifest,
    /// Domain favicon data URIs (`fav:v1:<domain>`).
    Favicon,
}

impl IndexNamespace {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Keyword => "kw:v1:",
            Self::Semantic => "sem:v1:",
            Self::Document => "doc:v1:",
            Self::Domain => "dom:v1:",
            Self::Attestation => "att:v1:",
            Self::Temporal => "tmp:v1:",
            Self::Manifest => "man:v1:",
            Self::Favicon => "fav:v1:",
        }
    }
}

/// How a candidate URL was discovered prior to local Solid verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    DhtKeyword,
    DhtSemantic,
    LocalProvider,
}

/// Compact, signed document index record distributed through the Vineyard DHT.
///
/// Anyone may publish a record; no peer is obliged to trust it without local verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentRecord {
    pub version: u32,
    pub url: String,
    pub content_hash: String,
    #[serde(default = "default_extractor_version")]
    pub extractor_version: String,
    pub title: String,
    pub language: String,
    pub indexed_at: u64,
    pub expires_at: u64,
    pub terms: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_ref: Option<String>,
    /// Coarse IVF/quantized semantic centroid IDs for DHT-routed semantic candidate discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub semantic_centroids: Vec<u32>,
    /// Compact 64-bit binary signature (SimHash / sign-quantized projection) for fast local reranking.
    #[serde(default)]
    pub binary_code: u64,
    pub publisher: String,
    #[serde(default)]
    pub pow_nonce: u64,
    pub signature: String,
}

fn default_extractor_version() -> String {
    VINEYARD_EXTRACTOR_VERSION.to_string()
}

impl DocumentRecord {
    /// Canonical byte representation signed by `publisher` and hashed for PoW.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut sorted_terms = self.terms.clone();
        sorted_terms.sort();
        let mut sorted_centroids = self.semantic_centroids.clone();
        sorted_centroids.sort_unstable();
        serde_json::json!({
            "kind": "vineyard.document.v1",
            "version": self.version,
            "url": self.url,
            "content_hash": self.content_hash,
            "extractor_version": self.extractor_version,
            "title": self.title,
            "language": self.language,
            "indexed_at": self.indexed_at,
            "expires_at": self.expires_at,
            "terms": sorted_terms,
            "embedding_ref": self.embedding_ref,
            "semantic_centroids": sorted_centroids,
            "binary_code": self.binary_code,
            "publisher": self.publisher,
        })
        .to_string()
        .into_bytes()
    }

    /// Sign the record and optionally mine an anti-Sybil PoW nonce.
    pub fn sign(&mut self, identity: &NodeIdentity, pow_difficulty_bits: u32) {
        self.version = VINEYARD_RECORD_VERSION;
        self.publisher = identity.publisher_id();
        self.terms.truncate(MAX_TERMS_PER_RECORD);
        self.semantic_centroids.truncate(MAX_CENTROIDS_PER_RECORD);
        let payload = self.canonical_signing_bytes();
        self.pow_nonce = mine_pow_nonce(&payload, pow_difficulty_bits);
        self.signature = identity.sign_hex(&payload);
    }

    /// Verify cryptographic signature, schema invariants, expiry, and anti-Sybil PoW.
    pub fn verify(&self, now_unix: u64, min_pow_bits: u32) -> Result<()> {
        if self.version != VINEYARD_RECORD_VERSION {
            return Err(VineyardError::InvalidRecord(format!(
                "unsupported record version {}",
                self.version
            )));
        }
        if self.url.is_empty() || self.content_hash.is_empty() {
            return Err(VineyardError::InvalidRecord(
                "url and content_hash must be non-empty".into(),
            ));
        }
        if self.expires_at <= now_unix {
            return Err(VineyardError::InvalidRecord("record expired".into()));
        }
        if self.terms.len() > MAX_TERMS_PER_RECORD {
            return Err(VineyardError::InvalidRecord(format!(
                "too many terms ({} > {})",
                self.terms.len(),
                MAX_TERMS_PER_RECORD
            )));
        }
        if self.semantic_centroids.len() > MAX_CENTROIDS_PER_RECORD {
            return Err(VineyardError::InvalidRecord(format!(
                "too many semantic centroids ({} > {})",
                self.semantic_centroids.len(),
                MAX_CENTROIDS_PER_RECORD
            )));
        }
        let payload = self.canonical_signing_bytes();
        if !verify_pow_nonce(&payload, self.pow_nonce, min_pow_bits) {
            return Err(VineyardError::AntiSybilRejected(format!(
                "record failed {min_pow_bits}-bit PoW check"
            )));
        }
        verify_publisher_signature(&self.publisher, &payload, &self.signature)
    }

    /// Stable content-addressed document reference (`sha256(url || content_hash)`).
    pub fn doc_ref(&self) -> String {
        crate::crypto::prefixed_sha256(format!("{}|{}", self.url, self.content_hash).as_bytes())
    }

    pub fn is_expired(&self, now_unix: u64) -> bool {
        self.expires_at <= now_unix
    }
}

/// Signed, versioned index shard manifest summarizing shard references, epoch, record counts,
/// and integrity hashes for compact replication and open-corpus bootstrapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardRef {
    pub namespace: IndexNamespace,
    pub shard_id: String,
    pub record_count: u64,
    pub byte_size: u64,
    pub integrity_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestRecord {
    pub version: u32,
    pub epoch: u64,
    pub created_at: u64,
    pub total_documents: u64,
    pub total_postings: u64,
    pub shards: Vec<ShardRef>,
    pub integrity_hash: String,
    pub publisher: String,
    pub signature: String,
}

impl ManifestRecord {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "vineyard.manifest.v1",
            "version": self.version,
            "epoch": self.epoch,
            "created_at": self.created_at,
            "total_documents": self.total_documents,
            "total_postings": self.total_postings,
            "shards": self.shards,
            "integrity_hash": self.integrity_hash,
            "publisher": self.publisher,
        })
        .to_string()
        .into_bytes()
    }

    pub fn sign(&mut self, identity: &NodeIdentity) {
        self.version = VINEYARD_RECORD_VERSION;
        self.publisher = identity.publisher_id();
        let shard_bytes = serde_json::to_vec(&self.shards).unwrap_or_default();
        self.integrity_hash = crate::crypto::prefixed_sha256(&shard_bytes);
        let payload = self.canonical_signing_bytes();
        self.signature = identity.sign_hex(&payload);
    }

    pub fn verify(&self) -> Result<()> {
        if self.version != VINEYARD_RECORD_VERSION {
            return Err(VineyardError::InvalidRecord(
                "unsupported manifest version".into(),
            ));
        }
        let shard_bytes = serde_json::to_vec(&self.shards).unwrap_or_default();
        let expected_hash = crate::crypto::prefixed_sha256(&shard_bytes);
        if self.integrity_hash != expected_hash {
            return Err(VineyardError::InvalidRecord(
                "manifest integrity_hash mismatch".into(),
            ));
        }
        let payload = self.canonical_signing_bytes();
        verify_publisher_signature(&self.publisher, &payload, &self.signature)
    }
}

/// Compact posting entry stored in Keyword, Semantic, and Temporal DHT buckets.
///
/// References the underlying `DocumentRecord` by `doc_ref` so posting indexes remain compact
/// and decoupled from full document payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostingEntry {
    #[serde(default)]
    pub doc_ref: String,
    pub url: String,
    pub domain: String,
    pub content_hash: String,
    pub title: String,
    pub language: String,
    pub indexed_at: u64,
    pub expires_at: u64,
    pub publisher: String,
    pub binary_code: u64,
    /// Relative term frequency weight (1..=255) for lexical candidate ranking.
    pub weight: u8,
}

/// Domain-level freshness and publisher history metadata stored under `IndexNamespace::Domain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRecord {
    pub domain: String,
    pub document_count: u32,
    pub last_indexed_at: u64,
    pub distinct_publishers: u32,
}

/// Verification outcome recorded by an independent peer in an `AttestationRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationStatus {
    /// Live fetch succeeded and matched the expected `content_hash`.
    Valid,
    /// Live fetch succeeded, but page content has changed since indexing.
    ContentChanged,
    /// Page could not be reached or returned 4xx/5xx.
    Unreachable,
    /// Page explicitly opted out of indexing (`noindex` / `Cache-Control: private`).
    NoIndex,
    /// Verifier flagged likely spam or prompt injection.
    SpamSuspected,
}

/// Independent signed verification attestation published by any verifying node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationRecord {
    pub version: u32,
    pub url: String,
    pub content_hash: String,
    pub status: AttestationStatus,
    pub verified_at: u64,
    pub expires_at: u64,
    pub verifier: String,
    pub signature: String,
}

impl AttestationRecord {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "vineyard.attestation.v1",
            "version": self.version,
            "url": self.url,
            "content_hash": self.content_hash,
            "status": self.status,
            "verified_at": self.verified_at,
            "expires_at": self.expires_at,
            "verifier": self.verifier,
        })
        .to_string()
        .into_bytes()
    }

    pub fn sign(&mut self, identity: &NodeIdentity) {
        self.version = VINEYARD_RECORD_VERSION;
        self.verifier = identity.publisher_id();
        let payload = self.canonical_signing_bytes();
        self.signature = identity.sign_hex(&payload);
    }

    pub fn verify(&self, now_unix: u64) -> Result<()> {
        if self.version != VINEYARD_RECORD_VERSION {
            return Err(VineyardError::InvalidRecord(
                "unsupported attestation version".into(),
            ));
        }
        if self.expires_at <= now_unix {
            return Err(VineyardError::InvalidRecord("attestation expired".into()));
        }
        let payload = self.canonical_signing_bytes();
        verify_publisher_signature(&self.verifier, &payload, &self.signature)
    }
}

/// Signed deletion / opt-out request for a URL in the DHT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletionTombstone {
    pub version: u32,
    pub url: String,
    pub requested_at: u64,
    pub reason: String,
    pub requester: String,
    pub signature: String,
}

impl DeletionTombstone {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "vineyard.deletion.v1",
            "version": self.version,
            "url": self.url,
            "requested_at": self.requested_at,
            "reason": self.reason,
            "requester": self.requester,
        })
        .to_string()
        .into_bytes()
    }

    pub fn sign(&mut self, identity: &NodeIdentity) {
        self.version = VINEYARD_RECORD_VERSION;
        self.requester = identity.publisher_id();
        let payload = self.canonical_signing_bytes();
        self.signature = identity.sign_hex(&payload);
    }

    pub fn verify(&self) -> Result<()> {
        if self.version != VINEYARD_RECORD_VERSION || self.url.is_empty() {
            return Err(VineyardError::InvalidRecord("invalid tombstone".into()));
        }
        let payload = self.canonical_signing_bytes();
        verify_publisher_signature(&self.requester, &payload, &self.signature)
    }
}

/// Maximum encoded size for a DHT-cached favicon data URI (24 KiB base64 ≈ 18 KiB raw icon).
pub const MAX_FAVICON_DATA_URI_BYTES: usize = 24 * 1024;

/// Signed, versioned domain favicon cached in the Vineyard DHT (`fav:v1:<domain>`).
///
/// Serving favicons from the DHT as `data:` URIs prevents browsers from leaking search
/// result lists or user IPs to third-party origins when rendering results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaviconRecord {
    pub version: u32,
    pub domain: String,
    pub content_type: String,
    pub data_uri: String,
    pub content_hash: String,
    pub fetched_at: u64,
    pub expires_at: u64,
    pub publisher: String,
    pub signature: String,
}

impl FaviconRecord {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        serde_json::json!({
            "kind": "vineyard.favicon.v1",
            "version": self.version,
            "domain": self.domain,
            "content_type": self.content_type,
            "content_hash": self.content_hash,
            "fetched_at": self.fetched_at,
            "expires_at": self.expires_at,
            "publisher": self.publisher,
        })
        .to_string()
        .into_bytes()
    }

    pub fn sign(&mut self, identity: &NodeIdentity) {
        self.version = VINEYARD_RECORD_VERSION;
        self.publisher = identity.publisher_id();
        let payload = self.canonical_signing_bytes();
        self.signature = identity.sign_hex(&payload);
    }

    pub fn verify(&self, now_unix: u64) -> Result<()> {
        if self.version != VINEYARD_RECORD_VERSION || self.domain.is_empty() {
            return Err(VineyardError::InvalidRecord("invalid favicon record".into()));
        }
        if self.expires_at <= now_unix {
            return Err(VineyardError::InvalidRecord("favicon record expired".into()));
        }
        if !self.data_uri.starts_with("data:image/")
            || self.data_uri.len() > MAX_FAVICON_DATA_URI_BYTES
        {
            return Err(VineyardError::InvalidRecord(
                "favicon must be a data:image/* URI <= 24 KiB".into(),
            ));
        }
        let payload = self.canonical_signing_bytes();
        verify_publisher_signature(&self.publisher, &payload, &self.signature)
    }
}

/// Structured extraction result produced inside the Solid `wasip2` extractor sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedDocument {
    pub url: String,
    pub final_url: String,
    pub http_status: u16,
    pub content_type: String,
    pub content_hash: String,
    pub title: String,
    pub excerpt: String,
    pub body_text: String,
    pub language: String,
    pub terms: Vec<String>,
    /// True if the page declares `noindex`, `noai`, or private caching headers.
    pub noindex: bool,
    pub canonical_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_url: Option<String>,
    /// Extracted `<a href="...">` hyperlinks discovered safely inside the Solid sandbox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    pub fetched_at: u64,
    pub raw_bytes: usize,
}

/// Final verified and locally scored search result served to `pinotd` / `pinot.grexie.com`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedResult {
    pub url: String,
    pub final_url: String,
    pub title: String,
    pub excerpt: String,
    pub body_text: String,
    pub content_hash: String,
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon_data_uri: Option<String>,
    pub discovered_via: DiscoverySource,
    pub provider_name: Option<String>,
    pub verified_live: bool,
    pub hash_matched: bool,
    pub attestation_count: u32,
    pub published_to_dht: bool,
    pub indexed_at: u64,
    pub scores: CandidateScores,
}

/// Helper returning current UNIX timestamp in seconds.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
