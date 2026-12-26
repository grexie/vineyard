use serde::{Deserialize, Serialize};
use vineyard_core::{sha256_bytes, IndexNamespace};

/// 256-bit Kademlia DHT key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DhtKey(pub [u8; 32]);

impl DhtKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let raw = hex::decode(s.trim())?;
        if raw.len() != 32 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Derive a namespaced DHT key: `sha256(namespace_prefix || raw_key)`.
    pub fn namespaced(ns: IndexNamespace, raw_key: &str) -> Self {
        let mut buf = Vec::with_capacity(ns.prefix().len() + raw_key.len());
        buf.extend_from_slice(ns.prefix().as_bytes());
        buf.extend_from_slice(raw_key.as_bytes());
        Self(sha256_bytes(&buf))
    }

    pub fn keyword(term: &str) -> Self {
        Self::namespaced(IndexNamespace::Keyword, &term.to_ascii_lowercase())
    }

    pub fn semantic(codebook_version: &str, centroid_id: u32) -> Self {
        Self::namespaced(
            IndexNamespace::Semantic,
            &format!("{codebook_version}:{centroid_id}"),
        )
    }

    pub fn document(normalized_url: &str) -> Self {
        Self::namespaced(IndexNamespace::Document, normalized_url)
    }

    pub fn domain(normalized_domain: &str) -> Self {
        Self::namespaced(IndexNamespace::Domain, &normalized_domain.to_ascii_lowercase())
    }

    pub fn attestation(normalized_url: &str) -> Self {
        Self::namespaced(IndexNamespace::Attestation, normalized_url)
    }

    pub fn temporal(epoch_hour: u64) -> Self {
        Self::namespaced(IndexNamespace::Temporal, &epoch_hour.to_string())
    }

    pub fn favicon(normalized_domain: &str) -> Self {
        Self::namespaced(IndexNamespace::Favicon, &normalized_domain.to_ascii_lowercase())
    }

    /// Kademlia XOR distance metric.
    pub fn xor_distance(&self, other: &Self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = self.0[i] ^ other.0[i];
        }
        out
    }

    /// Kademlia k-bucket index (0..256), returning `None` if keys are identical.
    pub fn bucket_index(&self, other: &Self) -> Option<usize> {
        let dist = self.xor_distance(other);
        for (byte_idx, &byte) in dist.iter().enumerate() {
            if byte != 0 {
                let leading = byte.leading_zeros() as usize;
                return Some(255 - (byte_idx * 8 + leading));
            }
        }
        None
    }
}

impl std::fmt::Debug for DhtKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DhtKey({})", &self.to_hex()[..16])
    }
}

impl std::fmt::Display for DhtKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for DhtKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for DhtKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        DhtKey::from_hex(&s).map_err(serde::de::Error::custom)
    }
}
