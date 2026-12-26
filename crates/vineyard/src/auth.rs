use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use vineyard_core::crypto::sha256_bytes;
use vineyard_core::record::now_unix_secs;
use vineyard_core::{NodeIdentity, Result, VineyardError};

/// Registered Passkey / WebAuthn Ed25519 credential authorized to access a self-hosted `vineyardd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id: String,
    /// Lowercase hex 32-byte Ed25519 public key (COSE alg `-8` / EdDSA).
    pub public_key_hex: String,
    pub label: String,
}

/// Authentication configuration for `vineyardd`.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Allowed WebAuthn Relying Party IDs (e.g. `vineyard.grexie.com`, `pinot.grexie.com`, `localhost`).
    pub allowed_rp_ids: Vec<String>,
    /// Allowed browser origins (e.g. `https://vineyard.grexie.com`, `https://pinot.grexie.com`).
    pub allowed_origins: Vec<String>,
    /// Authorized Passkey credentials for browser/owner login.
    pub passkeys: Vec<PasskeyCredential>,
    /// Optional static daemon-to-daemon bearer token for `pinotd` -> `vineyardd` lookups.
    pub static_bearer_token: Option<String>,
    /// Require authentication on `/v1/search`, `/v1/verify`, `/v1/publish`, `/v1/policy/*`.
    pub require_auth: bool,
    /// Issued session TTL in seconds (default 3600).
    pub session_ttl_secs: u64,
}

impl AuthConfig {
    pub fn open_local() -> Self {
        Self {
            allowed_rp_ids: vec![
                "localhost".into(),
                "vineyard.grexie.com".into(),
                "pinot.grexie.com".into(),
            ],
            allowed_origins: vec![
                "http://localhost:3000".into(),
                "https://vineyard.grexie.com".into(),
                "https://pinot.grexie.com".into(),
            ],
            passkeys: Vec::new(),
            static_bearer_token: None,
            require_auth: false,
            session_ttl_secs: 3600,
        }
    }
}

/// Challenge issued by `POST /v1/auth/challenge` for WebAuthn / Passkey login.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthChallenge {
    pub challenge_id: String,
    pub challenge_b64url: String,
    pub expires_at: u64,
    pub allowed_rp_ids: Vec<String>,
}

/// Assertion payload submitted to `POST /v1/auth/verify`.
///
/// Supports standard WebAuthn assertion envelopes (`authenticator_data_b64url` + `client_data_json_b64url`
/// + `signature_hex`) as well as direct Ed25519 challenge signatures for CLI/`pinotd` clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPasskeyRequest {
    pub challenge_id: String,
    pub credential_id: String,
    /// Optional base64url WebAuthn `authenticatorData` bytes.
    #[serde(default)]
    pub authenticator_data_b64url: Option<String>,
    /// Optional base64url WebAuthn `clientDataJSON` bytes.
    #[serde(default)]
    pub client_data_json_b64url: Option<String>,
    /// Lowercase hex 64-byte Ed25519 signature over either `authenticatorData || sha256(clientDataJSON)`
    /// (WebAuthn mode) or raw `challenge_bytes` (direct Ed25519 mode).
    pub signature_hex: String,
}

/// Short-lived bearer session returned after Passkey verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub token: String,
    pub credential_id: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone)]
struct PendingChallenge {
    raw_bytes: [u8; 32],
    expires_at: u64,
}

/// Manages Passkey challenge-response login and signed bearer session verification for `vineyardd`.
pub struct AuthManager {
    cfg: AuthConfig,
    session_secret: [u8; 32],
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    sessions: Mutex<HashMap<String, AuthSession>>,
}

impl AuthManager {
    pub fn new(cfg: AuthConfig) -> Self {
        let ephemeral = NodeIdentity::generate();
        Self {
            cfg,
            session_secret: ephemeral.to_seed_bytes(),
            challenges: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    pub fn requires_auth(&self) -> bool {
        self.cfg.require_auth
            || !self.cfg.passkeys.is_empty()
            || self.cfg.static_bearer_token.is_some()
    }

    /// Issue a fresh 32-byte single-use WebAuthn / Passkey authentication challenge (valid 120s).
    pub fn create_challenge(&self) -> AuthChallenge {
        let now = now_unix_secs();
        let raw_bytes = NodeIdentity::generate().to_seed_bytes();
        let challenge_id = hex::encode(&sha256_bytes(&raw_bytes)[..16]);
        let challenge_b64url = URL_SAFE_NO_PAD.encode(raw_bytes);
        let expires_at = now + 120;

        let mut map = self.challenges.lock().expect("challenges lock");
        map.retain(|_, c| c.expires_at > now);
        map.insert(
            challenge_id.clone(),
            PendingChallenge {
                raw_bytes,
                expires_at,
            },
        );

        AuthChallenge {
            challenge_id,
            challenge_b64url,
            expires_at,
            allowed_rp_ids: self.cfg.allowed_rp_ids.clone(),
        }
    }

    /// Verify a Passkey / Ed25519 assertion against a pending challenge and mint a bearer session.
    pub fn verify_passkey(&self, req: &VerifyPasskeyRequest) -> Result<AuthSession> {
        let now = now_unix_secs();
        let pending = {
            let mut map = self.challenges.lock().expect("challenges lock");
            map.retain(|_, c| c.expires_at > now);
            map.remove(&req.challenge_id)
        }
        .ok_or_else(|| VineyardError::CryptoError("unknown or expired auth challenge".into()))?;

        let cred = self
            .cfg
            .passkeys
            .iter()
            .find(|c| c.credential_id == req.credential_id)
            .ok_or_else(|| VineyardError::CryptoError("unknown passkey credential_id".into()))?;

        let pub_bytes = hex::decode(&cred.public_key_hex)
            .map_err(|e| VineyardError::CryptoError(format!("invalid passkey pubkey hex: {e}")))?;
        let pub_arr: [u8; 32] = pub_bytes
            .try_into()
            .map_err(|_| VineyardError::CryptoError("passkey pubkey must be 32 bytes".into()))?;
        let verifying_key = VerifyingKey::from_bytes(&pub_arr)
            .map_err(|e| VineyardError::CryptoError(format!("invalid Ed25519 key: {e}")))?;

        let sig_bytes = hex::decode(&req.signature_hex)
            .map_err(|e| VineyardError::CryptoError(format!("invalid signature hex: {e}")))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| VineyardError::CryptoError("signature must be 64 bytes".into()))?;
        let signature = Signature::from_bytes(&sig_arr);

        let expected_b64 = URL_SAFE_NO_PAD.encode(pending.raw_bytes);
        let signed_payload = match (&req.authenticator_data_b64url, &req.client_data_json_b64url) {
            (Some(auth_b64), Some(cd_b64)) => {
                let auth_data = URL_SAFE_NO_PAD
                    .decode(auth_b64)
                    .map_err(|e| VineyardError::CryptoError(format!("bad authenticatorData: {e}")))?;
                let client_data_raw = URL_SAFE_NO_PAD
                    .decode(cd_b64)
                    .map_err(|e| VineyardError::CryptoError(format!("bad clientDataJSON: {e}")))?;

                let cd: serde_json::Value = serde_json::from_slice(&client_data_raw)?;
                if cd.get("type").and_then(|v| v.as_str()) != Some("webauthn.get") {
                    return Err(VineyardError::CryptoError(
                        "clientDataJSON type must be webauthn.get".into(),
                    ));
                }
                if cd.get("challenge").and_then(|v| v.as_str()) != Some(expected_b64.as_str()) {
                    return Err(VineyardError::CryptoError(
                        "WebAuthn challenge mismatch".into(),
                    ));
                }
                if !self.cfg.allowed_origins.is_empty() {
                    let origin = cd.get("origin").and_then(|v| v.as_str()).unwrap_or("");
                    if !self.cfg.allowed_origins.iter().any(|o| o == origin) {
                        return Err(VineyardError::CryptoError(format!(
                            "WebAuthn origin '{origin}' is not allowed"
                        )));
                    }
                }
                // Verify RP ID hash in authenticatorData[0..32] if allowed_rp_ids is configured
                if auth_data.len() < 37 {
                    return Err(VineyardError::CryptoError(
                        "authenticatorData too short".into(),
                    ));
                }
                if !self.cfg.allowed_rp_ids.is_empty() {
                    let rp_ok = self
                        .cfg
                        .allowed_rp_ids
                        .iter()
                        .any(|rp| sha256_bytes(rp.as_bytes()) == auth_data[0..32]);
                    if !rp_ok {
                        return Err(VineyardError::CryptoError(
                            "WebAuthn RP ID hash mismatch".into(),
                        ));
                    }
                }
                // User Presence (UP) bit (0x01) must be set in flags byte (offset 32)
                if auth_data[32] & 0x01 == 0 {
                    return Err(VineyardError::CryptoError(
                        "WebAuthn User Presence flag not set".into(),
                    ));
                }

                let cd_hash = sha256_bytes(&client_data_raw);
                let mut msg = Vec::with_capacity(auth_data.len() + 32);
                msg.extend_from_slice(&auth_data);
                msg.extend_from_slice(&cd_hash);
                msg
            }
            (None, None) => pending.raw_bytes.to_vec(),
            _ => {
                return Err(VineyardError::CryptoError(
                    "both authenticatorData and clientDataJSON must be provided for WebAuthn mode"
                        .into(),
                ));
            }
        };

        verifying_key
            .verify(&signed_payload, &signature)
            .map_err(|e| VineyardError::CryptoError(format!("passkey signature invalid: {e}")))?;

        let ttl = if self.cfg.session_ttl_secs == 0 {
            3600
        } else {
            self.cfg.session_ttl_secs
        };
        let expires_at = now + ttl;
        let mut h = Sha256::new();
        h.update(self.session_secret);
        h.update(req.credential_id.as_bytes());
        h.update(pending.raw_bytes);
        h.update(expires_at.to_le_bytes());
        let token = format!("vy_{}", hex::encode(h.finalize()));

        let session = AuthSession {
            token: token.clone(),
            credential_id: req.credential_id.clone(),
            expires_at,
        };
        let mut sessions = self.sessions.lock().expect("sessions lock");
        sessions.retain(|_, s| s.expires_at > now);
        sessions.insert(token, session.clone());
        Ok(session)
    }

    /// Validate an `Authorization: Bearer <token>` header value.
    pub fn authorize_bearer(&self, auth_header: Option<&str>) -> bool {
        if !self.requires_auth() {
            return true;
        }
        let Some(raw) = auth_header else {
            return false;
        };
        let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) else {
            return false;
        };
        if let Some(ref static_tok) = self.cfg.static_bearer_token {
            if constant_time_eq(token.as_bytes(), static_tok.as_bytes()) {
                return true;
            }
        }
        let now = now_unix_secs();
        let mut sessions = self.sessions.lock().expect("sessions lock");
        sessions.retain(|_, s| s.expires_at > now);
        sessions
            .get(token)
            .map(|s| s.expires_at > now)
            .unwrap_or(false)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Lightweight per-client sliding-window rate limiter to protect low-cost hosted `vineyard.grexie.com`
/// resources from abuse without storing any user queries.
pub struct RateLimiter {
    max_per_minute: usize,
    windows: Mutex<HashMap<String, Vec<u64>>>,
}

impl RateLimiter {
    pub fn new(max_per_minute: usize) -> Self {
        Self {
            max_per_minute,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if the client key is within quota; `false` if rate-limited.
    pub fn allow(&self, client_key: &str) -> bool {
        if self.max_per_minute == 0 {
            return true;
        }
        let now = now_unix_secs();
        let mut map = self.windows.lock().expect("ratelimit lock");
        // Keep map bounded under high-cardinality traffic
        if map.len() > 10_000 {
            map.retain(|_, ts| {
                ts.retain(|&t| now.saturating_sub(t) < 60);
                !ts.is_empty()
            });
        }
        let entry = map.entry(client_key.to_string()).or_default();
        entry.retain(|&t| now.saturating_sub(t) < 60);
        if entry.len() >= self.max_per_minute {
            return false;
        }
        entry.push(now);
        true
    }
}
