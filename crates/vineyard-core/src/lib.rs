//! Core types, cryptographic provenance, semantic routing, privacy gating, and
//! Firewater-compatible local scoring for **Vineyard** (Grexie's decentralised search index).

pub mod crypto;
pub mod error;
pub mod privacy;
pub mod record;
pub mod scoring;
pub mod text;

pub use crypto::{blake3_hex, sha256_bytes, sha256_hex, NodeIdentity};
pub use error::{Result, VineyardError};
pub use privacy::{classify_query_privacy, QueryPrivacyClass, QueryPrivacyReport};
pub use record::{
    AttestationRecord, AttestationStatus, DeletionTombstone, DiscoverySource, DocumentRecord,
    DomainRecord, ExtractedDocument, FaviconRecord, IndexNamespace, ManifestRecord, PostingEntry,
    ShardRef, VerifiedResult, MAX_FAVICON_DATA_URI_BYTES, VINEYARD_EXTRACTOR_VERSION,
    VINEYARD_RECORD_VERSION,
};
pub use scoring::{
    detect_prompt_injection, CandidateScores, HeuristicScorer, Scorer, ScoringContext,
    ScoringWeights,
};
pub use text::{
    extract_terms, normalize_domain, normalize_url, EmbeddingVector, HashEmbedder,
    SemanticCodebook, SemanticEmbedder,
};
