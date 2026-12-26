use thiserror::Error;

pub type Result<T> = std::result::Result<T, VineyardError>;

#[derive(Debug, Error)]
pub enum VineyardError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("blocked by SSRF or network policy: {0}")]
    SsrfBlocked(String),

    #[error("blocked by local privacy or blocklist policy: {0}")]
    PolicyBlocked(String),

    #[error("cryptographic verification failed: {0}")]
    CryptoError(String),

    #[error("record rejected: {0}")]
    InvalidRecord(String),

    #[error("anti-Sybil proof-of-work or rate limit failed: {0}")]
    AntiSybilRejected(String),

    #[error("Solid sandbox execution failed: {0}")]
    SandboxError(String),

    #[error("DHT error: {0}")]
    DhtError(String),

    #[error("search provider '{provider}' error: {message}")]
    ProviderError { provider: String, message: String },

    #[error("network fetch error: {0}")]
    FetchError(String),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("internal error: {0}")]
    Internal(String),
}
