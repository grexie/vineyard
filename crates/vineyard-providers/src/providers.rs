use crate::http_client::{HttpRequestSpec, ProviderHttpClient};
use crate::{ProviderCandidate, SearchProvider, SecretKey};
use async_trait::async_trait;
use serde_json::Value;
use url::Url;
use vineyard_core::{Result, VineyardError};

/// **Tavily** local search provider (`https://api.tavily.com/search`).
#[derive(Debug, Clone)]
pub struct TavilyProvider {
    api_key: SecretKey,
    endpoint: String,
    search_depth: String,
    supports_seeding: bool,
    client: ProviderHttpClient,
}

impl TavilyProvider {
    pub fn new(api_key: SecretKey) -> Self {
        Self {
            api_key,
            endpoint: "https://api.tavily.com/search".to_string(),
            search_depth: "basic".to_string(),
            supports_seeding: true,
            client: ProviderHttpClient::default(),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    pub fn with_seeding(mut self, allow: bool) -> Self {
        self.supports_seeding = allow;
        self
    }
}

#[async_trait]
impl SearchProvider for TavilyProvider {
    fn name(&self) -> &str {
        "tavily"
    }

    fn kind(&self) -> &str {
        "tavily"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let payload = serde_json::json!({
            "api_key": self.api_key.expose(),
            "query": query,
            "search_depth": self.search_depth,
            "max_results": limit.clamp(1, 20),
            "include_answer": false,
            "include_raw_content": false,
        });
        let resp = self
            .client
            .send(HttpRequestSpec {
                method: "POST".into(),
                url: self.endpoint.clone(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: serde_json::to_vec(&payload)?,
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: "tavily".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        let json: Value = serde_json::from_slice(&resp.body)?;
        let arr = json
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.to_string();
                let title = item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let snippet = item
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let published_date = item
                    .get("published_date")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Some(ProviderCandidate {
                    url,
                    title,
                    snippet,
                    provider_name: "tavily".into(),
                    published_date,
                })
            })
            .collect())
    }
}

/// **Brave Search** local provider (`https://api.search.brave.com/res/v1/web/search`).
#[derive(Debug, Clone)]
pub struct BraveProvider {
    api_key: SecretKey,
    endpoint: String,
    supports_seeding: bool,
    client: ProviderHttpClient,
}

impl BraveProvider {
    pub fn new(api_key: SecretKey) -> Self {
        Self {
            api_key,
            endpoint: "https://api.search.brave.com/res/v1/web/search".to_string(),
            supports_seeding: true,
            client: ProviderHttpClient::default(),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }
}

#[async_trait]
impl SearchProvider for BraveProvider {
    fn name(&self) -> &str {
        "brave"
    }

    fn kind(&self) -> &str {
        "brave"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let mut url = Url::parse(&self.endpoint)
            .map_err(|e| VineyardError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("q", query)
            .append_pair("count", &limit.clamp(1, 20).to_string());

        let resp = self
            .client
            .send(HttpRequestSpec {
                method: "GET".into(),
                url: url.to_string(),
                headers: vec![("x-subscription-token".into(), self.api_key.expose().into())],
                body: Vec::new(),
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: "brave".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        let json: Value = serde_json::from_slice(&resp.body)?;
        let arr = json
            .pointer("/web/results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.to_string();
                let title = item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let snippet = item
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let published_date = item
                    .get("age")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Some(ProviderCandidate {
                    url,
                    title,
                    snippet,
                    provider_name: "brave".into(),
                    published_date,
                })
            })
            .collect())
    }
}

/// **SearXNG** self-hosted metasearch provider (`<base_url>/search?format=json&q=...`).
#[derive(Debug, Clone)]
pub struct SearxngProvider {
    base_url: String,
    supports_seeding: bool,
    client: ProviderHttpClient,
}

impl SearxngProvider {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            supports_seeding: true,
            client: ProviderHttpClient::default(),
        }
    }
}

#[async_trait]
impl SearchProvider for SearxngProvider {
    fn name(&self) -> &str {
        "searxng"
    }

    fn kind(&self) -> &str {
        "searxng"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let mut url = Url::parse(&format!("{}/search", self.base_url))
            .map_err(|e| VineyardError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("q", query)
            .append_pair("format", "json");

        let resp = self
            .client
            .send(HttpRequestSpec {
                method: "GET".into(),
                url: url.to_string(),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: "searxng".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        let json: Value = serde_json::from_slice(&resp.body)?;
        let arr = json
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr
            .into_iter()
            .take(limit)
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.to_string();
                let title = item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let snippet = item
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let published_date = item
                    .get("publishedDate")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Some(ProviderCandidate {
                    url,
                    title,
                    snippet,
                    provider_name: "searxng".into(),
                    published_date,
                })
            })
            .collect())
    }
}

/// **Exa** local neural search provider (`https://api.exa.ai/search`).
#[derive(Debug, Clone)]
pub struct ExaProvider {
    api_key: SecretKey,
    endpoint: String,
    supports_seeding: bool,
    client: ProviderHttpClient,
}

impl ExaProvider {
    pub fn new(api_key: SecretKey) -> Self {
        Self {
            api_key,
            endpoint: "https://api.exa.ai/search".to_string(),
            supports_seeding: true,
            client: ProviderHttpClient::default(),
        }
    }
}

#[async_trait]
impl SearchProvider for ExaProvider {
    fn name(&self) -> &str {
        "exa"
    }

    fn kind(&self) -> &str {
        "exa"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let payload = serde_json::json!({
            "query": query,
            "numResults": limit.clamp(1, 20),
        });
        let resp = self
            .client
            .send(HttpRequestSpec {
                method: "POST".into(),
                url: self.endpoint.clone(),
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("x-api-key".into(), self.api_key.expose().into()),
                ],
                body: serde_json::to_vec(&payload)?,
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: "exa".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        let json: Value = serde_json::from_slice(&resp.body)?;
        let arr = json
            .get("results")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr
            .into_iter()
            .filter_map(|item| {
                let url = item.get("url")?.as_str()?.to_string();
                let title = item
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let snippet = item
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let published_date = item
                    .get("publishedDate")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                Some(ProviderCandidate {
                    url,
                    title,
                    snippet,
                    provider_name: "exa".into(),
                    published_date,
                })
            })
            .collect())
    }
}

/// Generic JSON HTTP search provider for plugging in any custom or future search API locally.
#[derive(Debug, Clone)]
pub struct CustomHttpProvider {
    pub provider_name: String,
    pub endpoint: String,
    pub query_param: String,
    pub headers: Vec<(String, SecretKey)>,
    pub results_pointer: String,
    pub url_field: String,
    pub title_field: String,
    pub snippet_field: String,
    pub supports_seeding: bool,
    pub client: ProviderHttpClient,
}

#[async_trait]
impl SearchProvider for CustomHttpProvider {
    fn name(&self) -> &str {
        &self.provider_name
    }

    fn kind(&self) -> &str {
        "custom_http"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let mut url =
            Url::parse(&self.endpoint).map_err(|e| VineyardError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut().append_pair(&self.query_param, query);
        let headers = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.expose().to_string()))
            .collect();
        let resp = self
            .client
            .send(HttpRequestSpec {
                method: "GET".into(),
                url: url.to_string(),
                headers,
                body: Vec::new(),
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: self.provider_name.clone(),
                message: format!("HTTP {}", resp.status),
            });
        }
        let json: Value = serde_json::from_slice(&resp.body)?;
        let arr = json
            .pointer(&self.results_pointer)
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(arr
            .into_iter()
            .take(limit)
            .filter_map(|item| {
                let url = item.get(&self.url_field)?.as_str()?.to_string();
                let title = item
                    .get(&self.title_field)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let snippet = item
                    .get(&self.snippet_field)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                Some(ProviderCandidate {
                    url,
                    title,
                    snippet,
                    provider_name: self.provider_name.clone(),
                    published_date: None,
                })
            })
            .collect())
    }
}

/// Deterministic in-memory provider for unit/integration tests and offline demos.
#[derive(Debug, Clone)]
pub struct MockSearchProvider {
    provider_name: String,
    candidates: Vec<ProviderCandidate>,
    supports_seeding: bool,
}

impl MockSearchProvider {
    pub fn new(provider_name: impl Into<String>, candidates: Vec<ProviderCandidate>) -> Self {
        Self {
            provider_name: provider_name.into(),
            candidates,
            supports_seeding: true,
        }
    }

    pub fn with_seeding(mut self, allow: bool) -> Self {
        self.supports_seeding = allow;
        self
    }
}

#[async_trait]
impl SearchProvider for MockSearchProvider {
    fn name(&self) -> &str {
        &self.provider_name
    }

    fn kind(&self) -> &str {
        "mock"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let q_lower = query.to_ascii_lowercase();
        let q_words: Vec<&str> = q_lower.split_whitespace().collect();
        let mut matched: Vec<ProviderCandidate> = self
            .candidates
            .iter()
            .filter(|c| {
                let hay = format!("{} {} {}", c.title, c.snippet, c.url).to_ascii_lowercase();
                q_words.iter().any(|w| w.len() >= 2 && hay.contains(w))
            })
            .cloned()
            .collect();
        if matched.is_empty() {
            matched = self.candidates.clone();
        }
        matched.truncate(limit);
        Ok(matched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProviderRegistry;
    use std::sync::Arc;

    #[test]
    fn secret_key_is_redacted_in_debug() {
        let k = SecretKey::new("tvly-super-secret-123");
        let dbg = format!("{k:?}");
        assert!(!dbg.contains("tvly-super-secret"));
        assert!(dbg.contains("REDACTED"));
    }

    #[tokio::test]
    async fn registry_supports_pluggable_provider_selection_and_fallback() {
        let mut reg = ProviderRegistry::new();
        reg.register(Arc::new(MockSearchProvider::new(
            "tavily",
            vec![ProviderCandidate {
                url: "https://solid.grexie.com".into(),
                title: "Solid Runtime".into(),
                snippet: "Portable WASI Preview 2".into(),
                provider_name: "tavily".into(),
                published_date: None,
            }],
        )));
        reg.register(Arc::new(MockSearchProvider::new(
            "brave",
            vec![ProviderCandidate {
                url: "https://pinot.grexie.com".into(),
                title: "Pinot".into(),
                snippet: "Decentralised AI".into(),
                provider_name: "brave".into(),
                published_date: None,
            }],
        )));

        let (used, seeding, res) = reg.search(Some("brave"), "pinot", 5).await.unwrap();
        assert_eq!(used, "brave");
        assert!(seeding);
        assert_eq!(res[0].url, "https://pinot.grexie.com");

        let info = reg.list_info();
        assert_eq!(info.len(), 2);
    }
}
