use crate::http_client::{HttpRequestSpec, ProviderHttpClient};
use crate::{ProviderCandidate, SearchProvider, SecretKey};
use async_trait::async_trait;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::GzDecoder;
use futures::stream::{self, StreamExt};
use serde_json::Value;
use std::collections::HashSet;
use std::io::Read;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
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

/// **Wikipedia** zero-key public encyclopedia discovery provider (`https://en.wikipedia.org/w/api.php`).
///
/// Uses the free MediaWiki Search API with `User-Agent: vineyard/1.0`. Every discovered page
/// is independently fetched, Solid-verified, and Firewater-scored locally before serving or
/// publishing to the Vineyard DHT.
#[derive(Debug, Clone)]
pub struct WikipediaProvider {
    endpoint: String,
    wiki_base: String,
    supports_seeding: bool,
    client: ProviderHttpClient,
}

impl Default for WikipediaProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl WikipediaProvider {
    pub fn new() -> Self {
        Self {
            endpoint: "https://en.wikipedia.org/w/api.php".to_string(),
            wiki_base: "https://en.wikipedia.org/wiki/".to_string(),
            supports_seeding: true,
            client: ProviderHttpClient::with_timeout(Duration::from_secs(3)),
        }
    }

    pub fn with_endpoint(mut self, endpoint: impl Into<String>, wiki_base: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self.wiki_base = wiki_base.into();
        self
    }
}

#[async_trait]
impl SearchProvider for WikipediaProvider {
    fn name(&self) -> &str {
        "wikipedia"
    }

    fn kind(&self) -> &str {
        "wikipedia-opensearch"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    fn is_free_community(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let mut url = Url::parse(&self.endpoint)
            .map_err(|e| VineyardError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("action", "query")
            .append_pair("list", "search")
            .append_pair("srsearch", query)
            .append_pair("srlimit", &limit.clamp(1, 15).to_string())
            .append_pair("format", "json")
            .append_pair("utf8", "1");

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
                provider: "wikipedia".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        parse_wikipedia_response(&resp.body, &self.wiki_base, limit)
    }
}

pub fn parse_wikipedia_response(
    body: &[u8],
    wiki_base: &str,
    limit: usize,
) -> Result<Vec<ProviderCandidate>> {
    let json: Value = serde_json::from_slice(body)?;
    let arr = json
        .pointer("/query/search")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let base = wiki_base.trim_end_matches('/');
    Ok(arr
        .into_iter()
        .take(limit)
        .filter_map(|item| {
            let title = item.get("title")?.as_str()?.trim();
            if title.is_empty() {
                return None;
            }
            let slug = percent_encode_wiki_title(title);
            let url = format!("{base}/{slug}");
            let raw_snippet = item
                .get("snippet")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let snippet = strip_simple_html_tags(raw_snippet);
            let published_date = item
                .get("timestamp")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            Some(ProviderCandidate {
                url,
                title: title.to_string(),
                snippet,
                provider_name: "wikipedia".into(),
                published_date,
            })
        })
        .collect())
}

fn percent_encode_wiki_title(title: &str) -> String {
    let underscored = title.replace(' ', "_");
    let mut out = String::with_capacity(underscored.len() + 8);
    for b in underscored.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':' | b'(' | b')' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn strip_simple_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#039;", "'")
        .replace("&#39;", "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

const DEFAULT_YACY_SEEDLISTS: &[&str] = &[
    "https://sonst.mifritscher.de/yacy/seed.txt",
    "https://aahso.net/yacyseed",
];

const DEFAULT_YACY_FALLBACK_PEERS: &[&str] = &[
    "http://188.40.170.101:8090",
    "http://178.254.30.106:8090",
    "http://yacy.013578.xyz",
];

/// **YaCy `freeworld` P2P DHT** zero-key community search provider.
///
/// Queries a user's own `YACY_URL` / `YACY_SEEDS` if configured, or dynamically discovers live
/// public `freeworld` peers from the YaCy seedlists (cached in memory for 30 minutes) and queries
/// up to 3 peers concurrently over HTTP/JSON (`yacysearch.json`). Zero Java runtime needed; every
/// returned lead is independently fetched and verified inside Vineyard's Solid sandbox.
#[derive(Debug, Clone)]
pub struct YaCyProvider {
    explicit_peers: Vec<String>,
    seedlists: Vec<String>,
    cached_peers: Arc<RwLock<Option<(Instant, Vec<String>)>>>,
    supports_seeding: bool,
    client: ProviderHttpClient,
}

impl Default for YaCyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl YaCyProvider {
    pub fn new() -> Self {
        Self {
            explicit_peers: Vec::new(),
            seedlists: DEFAULT_YACY_SEEDLISTS.iter().map(|s| s.to_string()).collect(),
            cached_peers: Arc::new(RwLock::new(None)),
            supports_seeding: true,
            client: ProviderHttpClient::with_timeout(Duration::from_millis(2_600)),
        }
    }

    pub fn from_env() -> Self {
        let mut peers = Vec::new();
        if let Ok(u) = std::env::var("YACY_URL") {
            let trimmed = u.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                peers.push(trimmed.to_string());
            }
        }
        if let Ok(list) = std::env::var("YACY_SEEDS") {
            for item in list.split(',') {
                let trimmed = item.trim().trim_end_matches('/');
                if !trimmed.is_empty() && !peers.contains(&trimmed.to_string()) {
                    peers.push(trimmed.to_string());
                }
            }
        }
        Self {
            explicit_peers: peers,
            ..Self::new()
        }
    }

    pub fn with_peers(peers: Vec<String>) -> Self {
        Self {
            explicit_peers: peers
                .into_iter()
                .map(|p| p.trim_end_matches('/').to_string())
                .filter(|p| !p.is_empty())
                .collect(),
            ..Self::new()
        }
    }

    async fn resolve_peers(&self) -> Vec<String> {
        if !self.explicit_peers.is_empty() {
            return self.explicit_peers.clone();
        }
        {
            let guard = self.cached_peers.read().expect("yacy cache lock");
            if let Some((ts, ref peers)) = *guard {
                if ts.elapsed() < Duration::from_secs(1800) && !peers.is_empty() {
                    return peers.clone();
                }
            }
        }

        let seed_client = ProviderHttpClient::with_timeout(Duration::from_secs(3));
        let mut discovered = Vec::new();
        for seedlist in &self.seedlists {
            if let Ok(resp) = seed_client
                .send(HttpRequestSpec {
                    method: "GET".into(),
                    url: seedlist.clone(),
                    headers: vec![("accept".into(), "text/plain".into())],
                    body: Vec::new(),
                })
                .await
            {
                if (200..300).contains(&resp.status) {
                    let parsed = parse_yacy_seedlist(&resp.body, 12);
                    if !parsed.is_empty() {
                        discovered = parsed;
                        break;
                    }
                }
            }
        }

        for fb in DEFAULT_YACY_FALLBACK_PEERS {
            let s = fb.to_string();
            if !discovered.contains(&s) {
                discovered.push(s);
            }
        }

        *self.cached_peers.write().expect("yacy cache lock") =
            Some((Instant::now(), discovered.clone()));
        discovered
    }
}

#[async_trait]
impl SearchProvider for YaCyProvider {
    fn name(&self) -> &str {
        "yacy"
    }

    fn kind(&self) -> &str {
        "yacy-freeworld-dht"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    fn is_free_community(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let peers = self.resolve_peers().await;
        if peers.is_empty() {
            return Ok(Vec::new());
        }
        let max_records = limit.clamp(1, 15).to_string();
        let fanout: Vec<String> = peers.into_iter().take(3).collect();

        let results: Vec<Vec<ProviderCandidate>> = stream::iter(fanout)
            .map(|peer| {
                let client = self.client.clone();
                let q = query.to_string();
                let mr = max_records.clone();
                async move {
                    let endpoint = format!("{}/yacysearch.json", peer.trim_end_matches('/'));
                    let Ok(mut url) = Url::parse(&endpoint) else {
                        return Vec::new();
                    };
                    url.query_pairs_mut()
                        .append_pair("query", &q)
                        .append_pair("maximumRecords", &mr)
                        .append_pair("resource", "global")
                        .append_pair("verify", "false");
                    match client
                        .send(HttpRequestSpec {
                            method: "GET".into(),
                            url: url.to_string(),
                            headers: Vec::new(),
                            body: Vec::new(),
                        })
                        .await
                    {
                        Ok(resp) if (200..300).contains(&resp.status) => {
                            parse_yacy_response(&resp.body, limit).unwrap_or_default()
                        }
                        _ => Vec::new(),
                    }
                }
            })
            .buffer_unordered(3)
            .collect()
            .await;

        let mut merged = Vec::new();
        let mut seen = HashSet::new();
        for batch in results {
            for cand in batch {
                if seen.insert(cand.url.clone()) {
                    merged.push(cand);
                    if merged.len() >= limit {
                        break;
                    }
                }
            }
            if merged.len() >= limit {
                break;
            }
        }
        Ok(merged)
    }
}

/// Parse YaCy `seed.txt` lines (`z|<gzip-b64url>` or `b|<b64url>`) into ranked public HTTP peer URLs.
pub fn parse_yacy_seedlist(body: &[u8], max_peers: usize) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut ranked: Vec<(String, u64, String)> = Vec::new();
    let mut seen = HashSet::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        let decoded = if let Some(b64) = line.strip_prefix("z|") {
            let Ok(compressed) = URL_SAFE_NO_PAD
                .decode(b64.trim_end_matches('='))
                .or_else(|_| URL_SAFE.decode(b64))
            else {
                continue;
            };
            let mut gz = GzDecoder::new(&compressed[..]);
            let mut s = String::new();
            if gz.read_to_string(&mut s).is_err() {
                continue;
            }
            s
        } else if let Some(b64) = line.strip_prefix("b|") {
            let Ok(bytes) = URL_SAFE_NO_PAD
                .decode(b64.trim_end_matches('='))
                .or_else(|_| URL_SAFE.decode(b64))
            else {
                continue;
            };
            String::from_utf8_lossy(&bytes).into_owned()
        } else {
            continue;
        };

        let inner = decoded.trim().trim_start_matches('{').trim_end_matches('}');
        let mut ip = String::new();
        let mut port = "8090".to_string();
        let mut last_seen = String::new();
        let mut ri: u64 = 0;

        for pair in inner.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                match k.trim() {
                    "IP" => ip = v.trim().to_string(),
                    "Port" => port = v.trim().to_string(),
                    "LastSeen" => last_seen = v.trim().to_string(),
                    "rI" => ri = v.trim().parse().unwrap_or(0),
                    _ => {}
                }
            }
        }

        if ip.is_empty() || ip.contains(':') || !is_public_yacy_host(&ip) {
            continue;
        }
        let Ok(port_num) = port.parse::<u16>() else {
            continue;
        };
        if port_num == 0 {
            continue;
        }
        let base = if port_num == 80 {
            format!("http://{ip}")
        } else if port_num == 443 {
            format!("https://{ip}")
        } else {
            format!("http://{ip}:{port_num}")
        };
        if seen.insert(base.clone()) {
            ranked.push((last_seen, ri, base));
        }
    }

    // Sort newest `LastSeen` first, breaking ties by largest index size (`rI`)
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    ranked
        .into_iter()
        .take(max_peers)
        .map(|(_, _, url)| url)
        .collect()
}

fn is_public_yacy_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".local") || lower.ends_with(".internal") {
        return false;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                !v4.is_private()
                    && !v4.is_loopback()
                    && !v4.is_link_local()
                    && !v4.is_broadcast()
                    && !v4.is_unspecified()
                    && !v4.is_multicast()
            }
            IpAddr::V6(_) => false,
        };
    }
    host.contains('.')
}

pub fn parse_yacy_response(body: &[u8], limit: usize) -> Result<Vec<ProviderCandidate>> {
    let json: Value = serde_json::from_slice(body)?;
    let items = json
        .pointer("/channels/0/items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(items
        .into_iter()
        .filter_map(|item| {
            let link = item.get("link")?.as_str()?.trim();
            let parsed = Url::parse(link).ok()?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return None;
            }
            let host = parsed.host_str()?;
            if !is_public_yacy_host(host) {
                return None;
            }
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let snippet = strip_simple_html_tags(
                item.get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
            let published_date = item
                .get("pubDate")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            Some(ProviderCandidate {
                url: link.to_string(),
                title,
                snippet,
                provider_name: "yacy".into(),
                published_date,
            })
        })
        .take(limit)
        .collect())
}

const DEFAULT_COMMON_CRAWL_COLLINFO: &str = "https://index.commoncrawl.org/collinfo.json";
const DEFAULT_COMMON_CRAWL_CDX_FALLBACK: &str =
    "https://index.commoncrawl.org/CC-MAIN-2026-51-index";

/// **Common Crawl CDX** zero-key open web corpus discovery provider & autonomous crawler seeder.
///
/// Lazily resolves the latest Common Crawl CDX index from `index.commoncrawl.org/collinfo.json`
/// (cached for 6 hours). Used both as a lightweight free discovery provider and to seed
/// `vineyardd`'s autonomous background crawler frontier on fresh installs.
#[derive(Debug, Clone)]
pub struct CommonCrawlProvider {
    collinfo_url: String,
    cached_cdx_api: Arc<RwLock<Option<(Instant, String)>>>,
    supports_seeding: bool,
    search_client: ProviderHttpClient,
    seed_client: ProviderHttpClient,
}

impl Default for CommonCrawlProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl CommonCrawlProvider {
    pub fn new() -> Self {
        Self {
            collinfo_url: DEFAULT_COMMON_CRAWL_COLLINFO.to_string(),
            cached_cdx_api: Arc::new(RwLock::new(None)),
            supports_seeding: true,
            search_client: ProviderHttpClient::with_timeout(Duration::from_millis(2_800)),
            seed_client: ProviderHttpClient::with_timeout(Duration::from_secs(8)),
        }
    }

    pub async fn resolve_latest_cdx_api(&self) -> String {
        {
            let guard = self.cached_cdx_api.read().expect("cc cache lock");
            if let Some((ts, ref api)) = *guard {
                if ts.elapsed() < Duration::from_secs(6 * 3600) {
                    return api.clone();
                }
            }
        }
        let resolved = match self
            .search_client
            .send(HttpRequestSpec {
                method: "GET".into(),
                url: self.collinfo_url.clone(),
                headers: Vec::new(),
                body: Vec::new(),
            })
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                parse_common_crawl_collinfo(&resp.body)
                    .unwrap_or_else(|| DEFAULT_COMMON_CRAWL_CDX_FALLBACK.to_string())
            }
            _ => DEFAULT_COMMON_CRAWL_CDX_FALLBACK.to_string(),
        };
        *self.cached_cdx_api.write().expect("cc cache lock") =
            Some((Instant::now(), resolved.clone()));
        resolved
    }

    /// Fetch a batch of public HTML URLs from Common Crawl's CDX index for seeding the
    /// autonomous background crawler frontier (respecting `robots.txt` and bandwidth caps later).
    pub async fn fetch_seed_urls(&self, url_pattern: &str, limit: usize) -> Result<Vec<String>> {
        let cdx_api = self.resolve_latest_cdx_api().await;
        let mut url =
            Url::parse(&cdx_api).map_err(|e| VineyardError::InvalidUrl(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("url", url_pattern)
            .append_pair("output", "json")
            .append_pair("limit", &limit.clamp(1, 50).to_string())
            .append_pair("filter", "status:200")
            .append_pair("filter", "mime:text/html");

        let resp = self
            .seed_client
            .send(HttpRequestSpec {
                method: "GET".into(),
                url: url.to_string(),
                headers: vec![("accept".into(), "application/x-ndjson, application/json".into())],
                body: Vec::new(),
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: "commoncrawl".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        let cands = parse_common_crawl_cdx_ndjson(&resp.body, limit);
        Ok(cands.into_iter().map(|c| c.url).collect())
    }
}

#[async_trait]
impl SearchProvider for CommonCrawlProvider {
    fn name(&self) -> &str {
        "commoncrawl"
    }

    fn kind(&self) -> &str {
        "commoncrawl-cdx"
    }

    fn supports_seeding(&self) -> bool {
        self.supports_seeding
    }

    fn is_free_community(&self) -> bool {
        true
    }

    async fn search(&self, query: &str, limit: usize) -> Result<Vec<ProviderCandidate>> {
        let Some((pattern, match_type)) = build_common_crawl_query_pattern(query) else {
            return Ok(Vec::new());
        };
        let cdx_api = self.resolve_latest_cdx_api().await;
        let mut url =
            Url::parse(&cdx_api).map_err(|e| VineyardError::InvalidUrl(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("url", &pattern);
            if let Some(mt) = match_type {
                pairs.append_pair("matchType", mt);
            }
            pairs
                .append_pair("output", "json")
                .append_pair("limit", &limit.clamp(1, 12).to_string())
                .append_pair("filter", "status:200")
                .append_pair("filter", "mime:text/html");
        }

        let resp = self
            .search_client
            .send(HttpRequestSpec {
                method: "GET".into(),
                url: url.to_string(),
                headers: vec![("accept".into(), "application/x-ndjson, application/json".into())],
                body: Vec::new(),
            })
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(VineyardError::ProviderError {
                provider: "commoncrawl".into(),
                message: format!("HTTP {}", resp.status),
            });
        }
        Ok(parse_common_crawl_cdx_ndjson(&resp.body, limit))
    }
}

fn build_common_crawl_query_pattern(query: &str) -> Option<(String, Option<&'static str>)> {
    // 1. If the query contains a domain token (e.g. "rust-lang.org"), query that domain directly.
    for tok in query.split_whitespace() {
        let clean = tok
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
            .to_ascii_lowercase();
        if clean.contains('.')
            && clean.len() >= 4
            && clean.split('.').all(|p| !p.is_empty())
            && !clean.starts_with('.')
            && !clean.ends_with('.')
        {
            return Some((clean, Some("domain")));
        }
    }
    // 2. Otherwise pick the longest distinctive alphanumeric term and query `*.<term>.org/*`
    const STOP: &[&str] = &[
        "the", "and", "for", "with", "from", "that", "this", "what", "how", "why", "who",
        "when", "where", "into", "about", "search", "find",
    ];
    let best = query
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 4 && !STOP.contains(&s.as_str()))
        .max_by_key(|s| s.len())?;
    Some((format!("{best}.org"), Some("domain")))
}

pub fn parse_common_crawl_collinfo(body: &[u8]) -> Option<String> {
    let val: Value = serde_json::from_slice(body).ok()?;
    let arr = val.as_array()?;
    arr.first()?
        .get("cdx-api")?
        .as_str()
        .map(|s| s.to_string())
}

pub fn parse_common_crawl_cdx_ndjson(body: &[u8], limit: usize) -> Vec<ProviderCandidate> {
    let text = String::from_utf8_lossy(body);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(url) = val.get("url").and_then(|v| v.as_str()) else {
            continue;
        };
        let Ok(parsed) = Url::parse(url) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        if !seen.insert(url.to_string()) {
            continue;
        }
        let host = parsed.host_str().unwrap_or("");
        let path_title = parsed
            .path()
            .trim_matches('/')
            .replace(['-', '_', '/'], " ");
        let title = if path_title.is_empty() {
            host.to_string()
        } else {
            format!("{host} — {path_title}")
        };
        let timestamp = val
            .get("timestamp")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        out.push(ProviderCandidate {
            url: url.to_string(),
            title,
            snippet: format!("Discovered in Common Crawl index ({host})"),
            provider_name: "commoncrawl".into(),
            published_date: timestamp,
        });
        if out.len() >= limit {
            break;
        }
    }
    out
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

    #[test]
    fn parses_wikipedia_search_api_json() {
        let fixture = br#"{
            "query": {
                "search": [
                    {
                        "title": "WebAssembly",
                        "snippet": "<span class=\"searchmatch\">WebAssembly</span> &amp; WASI Preview 2",
                        "timestamp": "2026-12-01T10:00:00Z"
                    },
                    {
                        "title": "Kademlia DHT",
                        "snippet": "Distributed hash table &quot;routing&quot;",
                        "timestamp": "2026-11-20T00:00:00Z"
                    }
                ]
            }
        }"#;
        let res = parse_wikipedia_response(fixture, "https://en.wikipedia.org/wiki/", 5).unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].url, "https://en.wikipedia.org/wiki/WebAssembly");
        assert_eq!(res[0].snippet, "WebAssembly & WASI Preview 2");
        assert_eq!(res[0].provider_name, "wikipedia");
        assert_eq!(res[1].url, "https://en.wikipedia.org/wiki/Kademlia_DHT");
        assert_eq!(res[1].snippet, "Distributed hash table \"routing\"");
    }

    #[test]
    fn parses_yacy_seedlist_and_search_json() {
        let raw_seed1 = "{Port=8090,LastSeen=20261226000000,rI=8460527,IP=188.40.170.101}";
        let raw_seed_priv = "{Port=8090,LastSeen=20261226111111,rI=99999999,IP=192.168.1.50}";
        let line1 = format!("b|{}", URL_SAFE_NO_PAD.encode(raw_seed1.as_bytes()));
        let line2 = format!("b|{}", URL_SAFE_NO_PAD.encode(raw_seed_priv.as_bytes()));
        let seed_body = format!("{line1}\n{line2}\n");
        let peers = parse_yacy_seedlist(seed_body.as_bytes(), 5);
        assert_eq!(peers, vec!["http://188.40.170.101:8090".to_string()]);

        let yacy_json = br#"{
            "channels": [{
                "items": [
                    {
                        "title": "Rust and WebAssembly",
                        "link": "https://rustwasm.github.io/docs/book/",
                        "description": "<b>Rust</b> compiled to Wasm",
                        "pubDate": "Tue, 01 Dec 2026 00:00:00 GMT"
                    },
                    {
                        "title": "Local Admin",
                        "link": "http://127.0.0.1:8090/Status.html",
                        "description": "Should be filtered"
                    }
                ]
            }]
        }"#;
        let res = parse_yacy_response(yacy_json, 5).unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].url, "https://rustwasm.github.io/docs/book/");
        assert_eq!(res[0].snippet, "Rust compiled to Wasm");
        assert_eq!(res[0].provider_name, "yacy");
    }

    #[test]
    fn parses_common_crawl_collinfo_and_cdx_ndjson() {
        let collinfo = br#"[
            {"id":"CC-MAIN-2026-51","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2026-51-index"}
        ]"#;
        assert_eq!(
            parse_common_crawl_collinfo(collinfo).as_deref(),
            Some("https://index.commoncrawl.org/CC-MAIN-2026-51-index")
        );

        let ndjson = br#"{"url":"https://webassembly.org/docs/","mime":"text/html","status":"200","timestamp":"20261210120000"}
{"url":"https://webassembly.org/docs/","mime":"text/html","status":"200","timestamp":"20261209120000"}
{"url":"https://webassembly.org/roadmap/","mime":"text/html","status":"200","timestamp":"20261208120000"}
"#;
        let res = parse_common_crawl_cdx_ndjson(ndjson, 5);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].url, "https://webassembly.org/docs/");
        assert_eq!(res[1].url, "https://webassembly.org/roadmap/");
        assert_eq!(res[0].provider_name, "commoncrawl");
    }

    #[test]
    fn from_env_enables_free_community_providers_by_default() {
        let reg = ProviderRegistry::from_env();
        let names: Vec<String> = reg.list_info().into_iter().map(|i| i.name).collect();
        assert!(names.contains(&"wikipedia".to_string()));
        assert!(names.contains(&"yacy".to_string()));
        assert!(names.contains(&"commoncrawl".to_string()));
    }
}
