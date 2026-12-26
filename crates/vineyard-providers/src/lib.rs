//! Pluggable local search providers for **Vineyard**.
//!
//! Design invariants:
//! - Provider credentials (Tavily, Brave, Exa, SearXNG, custom HTTP) stay **exclusively**
//!   on the user's local machine / `vineyardd` instance.
//! - Credentials are redacted in `Debug` output and are never published to the DHT or exposed
//!   over `list_providers()`.
//! - Provider results are treated as **untrusted URL leads** — `vineyard` independently fetches,
//!   verifies inside the Solid sandbox, and scores each public page before serving or seeding
//!   extracted public-web metadata into the Vineyard DHT.

pub mod http_client;
pub mod providers;

pub use http_client::{HttpRequestSpec, HttpResponseData, ProviderHttpClient};
pub use providers::{
    BraveProvider, CustomHttpProvider, ExaProvider, MockSearchProvider, SearxngProvider,
    TavilyProvider,
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use vineyard_core::{Result, VineyardError};

/// Zero-leak wrapper for local API keys (always prints `[REDACTED]` in Debug/Display).
#[derive(Clone)]
pub struct SecretKey(String);

impl SecretKey {
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// A URL lead returned by a local search provider prior to independent local verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderCandidate {
    pub url: String,
    pub title: String,
    pub snippet: String,
    pub provider_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_date: Option<String>,
}

/// Public, credential-free metadata describing a registered local search provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderInfo {
    pub name: String,
    pub kind: String,
    pub configured: bool,
    /// Whether public URLs discovered via this provider may be independently fetched,
    /// verified, and contributed to the Vineyard DHT.
    pub supports_seeding: bool,
}

/// Pluggable local search provider trait.
///
/// Users can plug in Tavily, Brave, SearXNG, Exa, or any custom search backend locally.
#[async_trait]
pub trait SearchProvider: Send + Sync {
    /// Unique name (e.g. `"tavily"`, `"brave"`, `"searxng"`, `"exa"`, `"custom"`).
    fn name(&self) -> &str;

    /// Provider kind identifier.
    fn kind(&self) -> &str;

    /// Whether verified public URLs from this provider may be published to the Vineyard DHT.
    fn supports_seeding(&self) -> bool {
        true
    }

    /// Execute a local search query using the user's own credentials / endpoint.
    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>>;

    fn info(&self) -> ProviderInfo {
        ProviderInfo {
            name: self.name().to_string(),
            kind: self.kind().to_string(),
            configured: true,
            supports_seeding: self.supports_seeding(),
        }
    }
}

/// Registry of user-configured local search providers with ordered fallback support.
#[derive(Default)]
pub struct ProviderRegistry {
    order: Vec<String>,
    providers: HashMap<String, Arc<dyn SearchProvider>>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a registry automatically from standard local environment variables:
    /// - `TAVILY_API_KEY`
    /// - `BRAVE_API_KEY`
    /// - `EXA_API_KEY`
    /// - `SEARXNG_URL`
    pub fn from_env() -> Self {
        let mut reg = Self::new();
        if let Ok(key) = std::env::var("TAVILY_API_KEY") {
            if !key.trim().is_empty() {
                reg.register(Arc::new(TavilyProvider::new(SecretKey::new(key))));
            }
        }
        if let Ok(key) = std::env::var("BRAVE_API_KEY") {
            if !key.trim().is_empty() {
                reg.register(Arc::new(BraveProvider::new(SecretKey::new(key))));
            }
        }
        if let Ok(key) = std::env::var("EXA_API_KEY") {
            if !key.trim().is_empty() {
                reg.register(Arc::new(ExaProvider::new(SecretKey::new(key))));
            }
        }
        if let Ok(url) = std::env::var("SEARXNG_URL") {
            if !url.trim().is_empty() {
                reg.register(Arc::new(SearxngProvider::new(url)));
            }
        }
        reg
    }

    pub fn register(&mut self, provider: Arc<dyn SearchProvider>) {
        let name = provider.name().to_ascii_lowercase();
        if !self.providers.contains_key(&name) {
            self.order.push(name.clone());
        }
        self.providers.insert(name, provider);
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn SearchProvider>> {
        self.providers.get(&name.to_ascii_lowercase()).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    pub fn list_info(&self) -> Vec<ProviderInfo> {
        self.order
            .iter()
            .filter_map(|name| self.providers.get(name).map(|p| p.info()))
            .collect()
    }

    /// Execute search using an explicit provider name if given, or try configured providers
    /// in registration priority order until one succeeds.
    pub async fn search(
        &self,
        preferred: Option<&str>,
        query: &str,
        limit: usize,
    ) -> Result<(String, bool, Vec<ProviderCandidate>)> {
        if let Some(name) = preferred {
            let provider = self.get(name).ok_or_else(|| VineyardError::ProviderError {
                provider: name.to_string(),
                message: "provider is not configured locally".into(),
            })?;
            let results = provider.search(query, limit).await?;
            return Ok((
                provider.name().to_string(),
                provider.supports_seeding(),
                results,
            ));
        }

        let mut last_err = None;
        for name in &self.order {
            if let Some(provider) = self.providers.get(name) {
                match provider.search(query, limit).await {
                    Ok(results) if !results.is_empty() => {
                        return Ok((
                            provider.name().to_string(),
                            provider.supports_seeding(),
                            results,
                        ));
                    }
                    Ok(_) => continue,
                    Err(e) => last_err = Some(e),
                }
            }
        }

        Err(last_err.unwrap_or_else(|| VineyardError::ProviderError {
            provider: "none".into(),
            message: "no local search provider configured or returned results".into(),
        }))
    }
}
