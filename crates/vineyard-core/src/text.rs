use crate::crypto::sha256_bytes;
use crate::error::{Result, VineyardError};
use crate::record::MAX_TERMS_PER_RECORD;
use std::collections::{HashMap, HashSet};
use url::Url;

/// Tracking query parameters stripped automatically during URL normalization for privacy
/// and canonical deduplication.
const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "yclid",
    "igshid",
    "ref_src",
    "si",
    "spm",
];

/// High-frequency stop words skipped from DHT keyword buckets to mitigate Zipf hot-key flooding.
const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from", "has", "have", "he",
    "her", "his", "how", "i", "if", "in", "into", "is", "it", "its", "me", "my", "no", "not",
    "of", "on", "or", "our", "out", "she", "so", "that", "the", "their", "them", "then", "there",
    "these", "they", "this", "to", "up", "us", "was", "we", "were", "what", "when", "where",
    "which", "who", "why", "will", "with", "you", "your", "http", "https", "www", "com", "org",
    "net", "html", "htm", "php",
];

/// Normalize a public HTTP(S) URL:
/// - Rejects non-http(s) schemes and embedded credentials (`user:pass@host`)
/// - Lowercases scheme and host, removes default ports and fragments
/// - Strips known tracking query parameters (`utm_*`, `fbclid`, `gclid`, etc.)
/// - Sorts remaining query parameters for canonical deduplication
pub fn normalize_url(raw: &str) -> Result<String> {
    let mut parsed =
        Url::parse(raw.trim()).map_err(|e| VineyardError::InvalidUrl(format!("{raw}: {e}")))?;

    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(VineyardError::InvalidUrl(format!(
                "unsupported URL scheme '{other}'"
            )));
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(VineyardError::InvalidUrl(
            "URLs with embedded credentials are not permitted".into(),
        ));
    }

    if parsed.host_str().is_none() {
        return Err(VineyardError::InvalidUrl("URL missing host".into()));
    }

    parsed.set_fragment(None);

    // Strip tracking query parameters and canonicalize order
    let mut pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            !TRACKING_PARAMS.contains(&lower.as_str()) && !lower.starts_with("utm_")
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if pairs.is_empty() {
        parsed.set_query(None);
    } else {
        pairs.sort();
        let mut serializer = parsed.query_pairs_mut();
        serializer.clear();
        for (k, v) in pairs {
            serializer.append_pair(&k, &v);
        }
    }

    let mut s = parsed.to_string();
    // Normalize bare root trailing slash only if path is empty; keep canonical URL
    if s.ends_with('/') && parsed.path() == "/" && parsed.query().is_none() {
        s.pop();
    }
    Ok(s)
}

/// Extract normalized lowercase domain from a URL.
pub fn normalize_domain(raw_url: &str) -> Result<String> {
    let parsed =
        Url::parse(raw_url.trim()).map_err(|e| VineyardError::InvalidUrl(format!("{raw_url}: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| VineyardError::InvalidUrl("URL missing host".into()))?;
    Ok(host.trim_end_matches('.').to_ascii_lowercase())
}

/// Tokenize text into normalized lowercase terms, stripping stop words and returning
/// `(term, tf_weight)` sorted by descending frequency (capped to `max_terms`).
pub fn extract_terms(text: &str, max_terms: usize) -> Vec<(String, u8)> {
    let stop: HashSet<&str> = STOP_WORDS.iter().copied().collect();
    let mut counts: HashMap<String, u32> = HashMap::new();

    for token in text
        .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
        .map(|t| t.trim_matches(|c| c == '-' || c == '_').to_ascii_lowercase())
    {
        if token.len() < 2 || token.len() > 48 {
            continue;
        }
        if token.chars().all(|c| c.is_ascii_digit()) && token.len() != 4 {
            // Keep 4-digit years (e.g. 2026), drop arbitrary numeric noise
            continue;
        }
        if stop.contains(token.as_str()) {
            continue;
        }
        *counts.entry(token).or_insert(0) += 1;
    }

    let max_count = counts.values().copied().max().unwrap_or(1).max(1);
    let mut ranked: Vec<(String, u32)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(max_terms.min(MAX_TERMS_PER_RECORD));

    ranked
        .into_iter()
        .map(|(term, c)| {
            let scaled = ((c as f64 / max_count as f64) * 255.0).round().clamp(1.0, 255.0) as u8;
            (term, scaled)
        })
        .collect()
}

/// Fixed-dimension normalized float embedding vector.
#[derive(Debug, Clone, PartialEq)]
pub struct EmbeddingVector {
    pub model_version: String,
    pub values: Vec<f32>,
}

impl EmbeddingVector {
    pub fn cosine_similarity(&self, other: &Self) -> f64 {
        if self.values.len() != other.values.len() || self.values.is_empty() {
            return 0.0;
        }
        let mut dot = 0.0f64;
        let mut na = 0.0f64;
        let mut nb = 0.0f64;
        for (&a, &b) in self.values.iter().zip(other.values.iter()) {
            let af = a as f64;
            let bf = b as f64;
            dot += af * bf;
            na += af * af;
            nb += bf * bf;
        }
        let denom = (na * nb).sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (dot / denom).clamp(-1.0, 1.0)
        }
    }

    /// Compress vector into a 64-bit sign-quantized binary signature (for compact DHT postings).
    pub fn to_binary_code(&self) -> u64 {
        let mut code = 0u64;
        for (i, &v) in self.values.iter().take(64).enumerate() {
            if v >= 0.0 {
                code |= 1u64 << i;
            }
        }
        code
    }

    /// Normalized Hamming similarity in [0.0, 1.0] between two 64-bit binary signatures.
    pub fn binary_similarity(a: u64, b: u64) -> f64 {
        let matching = 64 - (a ^ b).count_ones();
        matching as f64 / 64.0
    }
}

/// Pluggable semantic embedder trait.
///
/// `pinotd` can replace the default `HashEmbedder` with a Cellar-distributed Pinot/ONNX
/// embedding model without changing the DHT routing layer.
pub trait SemanticEmbedder: Send + Sync {
    fn model_version(&self) -> &str;
    fn dimension(&self) -> usize;
    fn embed(&self, text: &str) -> EmbeddingVector;
}

/// Deterministic feature-hashing + character n-gram embedder (zero external weights required).
///
/// Produces stable unit-norm 64-D vectors across all nodes for day-one semantic routing,
/// while allowing seamless upgrades to neural Cellar embedders via versioned centroid namespaces.
#[derive(Debug, Clone)]
pub struct HashEmbedder {
    dim: usize,
}

impl Default for HashEmbedder {
    fn default() -> Self {
        Self { dim: 64 }
    }
}

impl HashEmbedder {
    pub fn new(dim: usize) -> Self {
        Self { dim: dim.max(16) }
    }
}

impl SemanticEmbedder for HashEmbedder {
    fn model_version(&self) -> &str {
        "vineyard-hash-v1"
    }

    fn dimension(&self) -> usize {
        self.dim
    }

    fn embed(&self, text: &str) -> EmbeddingVector {
        let mut vec = vec![0.0f32; self.dim];
        let terms = extract_terms(text, 64);

        for (term, weight) in &terms {
            let w = (*weight as f32) / 255.0;
            add_hashed_feature(&mut vec, term.as_bytes(), w);
            // Character 3-grams capture morphological similarity (e.g. search/searching/searched)
            let bytes = term.as_bytes();
            if bytes.len() >= 4 {
                for gram in bytes.windows(3) {
                    add_hashed_feature(&mut vec, gram, w * 0.35);
                }
            }
        }

        // L2 normalize
        let norm: f32 = vec.iter().map(|v| v * v).sum::<f32>().sqrt();
        if norm > 0.0 {
            for v in &mut vec {
                *v /= norm;
            }
        }

        EmbeddingVector {
            model_version: self.model_version().to_string(),
            values: vec,
        }
    }
}

fn add_hashed_feature(vec: &mut [f32], feature: &[u8], weight: f32) {
    let hash = sha256_bytes(feature);
    let dim = vec.len();
    // Use 4 independent projections per feature for smoother cosine geometry
    for proj in 0..4 {
        let base = proj * 4;
        let idx = u16::from_le_bytes([hash[base], hash[base + 1]]) as usize % dim;
        let sign = if hash[base + 2] & 1 == 0 { 1.0f32 } else { -1.0f32 };
        vec[idx] += sign * weight;
    }
}

/// Coarse IVF-style centroid codebook for routing semantic search over an exact-key Kademlia DHT.
///
/// Instead of high-fanout raw LSH, every document is posted to its top-`k` nearest coarse
/// centroids (`sem:v1:<centroid_id>`), keeping DHT lookups bounded and deterministic.
#[derive(Debug, Clone)]
pub struct SemanticCodebook {
    pub version: String,
    centroids: Vec<Vec<f32>>,
}

impl SemanticCodebook {
    /// Generate a deterministic shared coarse centroid codebook (all nodes derive identical
    /// centroids for a given `(version, num_centroids, dim)` tuple).
    pub fn deterministic(version: impl Into<String>, num_centroids: usize, dim: usize) -> Self {
        let version = version.into();
        let mut centroids = Vec::with_capacity(num_centroids);
        for cid in 0..num_centroids {
            let mut v = Vec::with_capacity(dim);
            let mut norm_sq = 0.0f32;
            for d in 0..dim {
                let seed = format!("{version}:{cid}:{d}");
                let h = sha256_bytes(seed.as_bytes());
                let raw = i16::from_le_bytes([h[0], h[1]]) as f32 / 32768.0;
                v.push(raw);
                norm_sq += raw * raw;
            }
            let norm = norm_sq.sqrt().max(1e-6);
            for x in &mut v {
                *x /= norm;
            }
            centroids.push(v);
        }
        Self { version, centroids }
    }

    pub fn default_v1() -> Self {
        Self::deterministic("sem-codebook-v1", 256, 64)
    }

    /// Return the top-`k` nearest centroid IDs for an embedding vector.
    pub fn nearest_centroids(&self, embedding: &EmbeddingVector, k: usize) -> Vec<u32> {
        if embedding.values.is_empty() || self.centroids.is_empty() {
            return Vec::new();
        }
        let mut scored: Vec<(u32, f32)> = self
            .centroids
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                let dot: f32 = c
                    .iter()
                    .zip(embedding.values.iter())
                    .map(|(a, b)| a * b)
                    .sum();
                (idx as u32, dot)
            })
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1));
        scored.into_iter().take(k).map(|(id, _)| id).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_normalization_strips_tracking_and_credentials() {
        let clean =
            normalize_url("HTTPS://Example.COM/article?utm_source=x&b=2&fbclid=abc&a=1#frag")
                .unwrap();
        assert_eq!(clean, "https://example.com/article?a=1&b=2");
        assert!(normalize_url("https://user:pass@example.com/secret").is_err());
        assert!(normalize_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn semantic_codebook_routes_similar_texts_to_overlapping_centroids() {
        let embedder = HashEmbedder::default();
        let codebook = SemanticCodebook::default_v1();
        let e1 = embedder.embed("decentralised kademlia search index verification");
        let e2 = embedder.embed("decentralised kademlia search verification");
        let c1 = codebook.nearest_centroids(&e1, 4);
        let c2 = codebook.nearest_centroids(&e2, 4);
        assert!(e1.cosine_similarity(&e2) > 0.7);
        assert!(c1.iter().any(|id| c2.contains(id)));
    }
}
