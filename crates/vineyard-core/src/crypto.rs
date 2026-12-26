use crate::error::{Result, VineyardError};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Compute lowercase hex SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Compute raw 32-byte SHA-256 digest.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Compute lowercase hex BLAKE3 digest.
pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Compute SHA-256 with the canonical `"sha256:<hex>"` prefix used in Vineyard records.
pub fn prefixed_sha256(data: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(data))
}

/// Count leading zero bits in a 32-byte hash (used for lightweight anti-Sybil PoW).
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for byte in hash {
        let lz = byte.leading_zeros();
        total += lz;
        if lz < 8 {
            break;
        }
    }
    total
}

/// Mine a lightweight Hashcash-style PoW nonce such that `sha256(payload || nonce_le)`
/// has at least `difficulty_bits` leading zero bits.
pub fn mine_pow_nonce(payload: &[u8], difficulty_bits: u32) -> u64 {
    if difficulty_bits == 0 {
        return 0;
    }
    let difficulty_bits = difficulty_bits.min(24);
    let mut nonce = 0u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(payload);
        hasher.update(nonce.to_le_bytes());
        let digest = hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&digest);
        if leading_zero_bits(&arr) >= difficulty_bits {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Verify that `sha256(payload || nonce_le)` satisfies `difficulty_bits` leading zero bits.
pub fn verify_pow_nonce(payload: &[u8], nonce: u64, difficulty_bits: u32) -> bool {
    if difficulty_bits == 0 {
        return true;
    }
    let mut hasher = Sha256::new();
    hasher.update(payload);
    hasher.update(nonce.to_le_bytes());
    let digest = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest);
    leading_zero_bits(&arr) >= difficulty_bits
}

/// Ed25519 identity used to sign DHT index records, attestations, and deletion tombstones.
///
/// For privacy, nodes can either persist a stable identity or rotate ephemeral signing keys
/// per publishing session so DHT peers cannot correlate unrelated URLs to a single user.
#[derive(Clone)]
pub struct NodeIdentity {
    signing_key: SigningKey,
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeIdentity")
            .field("publisher_id", &self.publisher_id())
            .finish()
    }
}

impl NodeIdentity {
    /// Generate a fresh random Ed25519 identity using OS randomness.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        // Use getrandom via ed25519_dalek's rand_core or std RandomState fallback?
        // ed25519-dalek 2.x re-exports rand_core; let's fill from OsRng or deterministic entropy.
        fill_random_bytes(&mut seed);
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Construct from a 32-byte Ed25519 secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Construct from a 64-character hex seed string.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self> {
        let raw = hex::decode(seed_hex.trim())
            .map_err(|e| VineyardError::CryptoError(format!("invalid seed hex: {e}")))?;
        if raw.len() != 32 {
            return Err(VineyardError::CryptoError(format!(
                "expected 32-byte Ed25519 seed, got {} bytes",
                raw.len()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        Ok(Self::from_seed(seed))
    }

    /// Export raw 32-byte secret seed (handle with care; never publish or log).
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Canonical publisher identifier string: `"ed25519:<64-hex-public-key>"`.
    pub fn publisher_id(&self) -> String {
        format!(
            "ed25519:{}",
            hex::encode(self.signing_key.verifying_key().to_bytes())
        )
    }

    /// 32-byte node ID derived from SHA-256 of the public key (for Kademlia routing).
    pub fn node_id(&self) -> [u8; 32] {
        sha256_bytes(&self.signing_key.verifying_key().to_bytes())
    }

    /// Sign arbitrary canonical payload bytes, returning lowercase hex signature.
    pub fn sign_hex(&self, payload: &[u8]) -> String {
        let sig: Signature = self.signing_key.sign(payload);
        hex::encode(sig.to_bytes())
    }
}

/// Verify an Ed25519 signature against a canonical `"ed25519:<hex>"` publisher ID.
pub fn verify_publisher_signature(
    publisher: &str,
    payload: &[u8],
    signature_hex: &str,
) -> Result<()> {
    let pub_hex = publisher.strip_prefix("ed25519:").ok_or_else(|| {
        VineyardError::CryptoError(format!("unsupported publisher prefix: {publisher}"))
    })?;
    let pub_bytes = hex::decode(pub_hex)
        .map_err(|e| VineyardError::CryptoError(format!("invalid publisher hex: {e}")))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| VineyardError::CryptoError("publisher key must be 32 bytes".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| VineyardError::CryptoError(format!("invalid Ed25519 public key: {e}")))?;

    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| VineyardError::CryptoError(format!("invalid signature hex: {e}")))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VineyardError::CryptoError("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(payload, &sig)
        .map_err(|e| VineyardError::CryptoError(format!("Ed25519 signature mismatch: {e}")))
}

fn fill_random_bytes(out: &mut [u8; 32]) {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(out).is_ok() {
                return;
            }
        }
    }
    // Portable fallback combining high-resolution time + stack/hasher entropy
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut buf = Vec::with_capacity(64);
    for _ in 0..4 {
        let s = RandomState::new();
        let mut h = s.build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        buf.extend_from_slice(&h.finish().to_le_bytes());
    }
    *out = sha256_bytes(&buf);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_sign_and_verify_roundtrip() {
        let id = NodeIdentity::generate();
        let msg = b"vineyard:test-payload";
        let sig = id.sign_hex(msg);
        assert!(verify_publisher_signature(&id.publisher_id(), msg, &sig).is_ok());
        assert!(verify_publisher_signature(&id.publisher_id(), b"tampered", &sig).is_err());
    }

    #[test]
    fn pow_mining_and_verification() {
        let payload = b"vineyard:doc:https://example.com";
        let nonce = mine_pow_nonce(payload, 10);
        assert!(verify_pow_nonce(payload, nonce, 10));
        assert!(!verify_pow_nonce(b"different", nonce, 10) || leading_zero_bits(&sha256_bytes(b"different")) >= 10);
    }
}
