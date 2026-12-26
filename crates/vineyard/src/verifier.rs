use async_trait::async_trait;
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::Request;
use serde::Serialize;
use solid_core::net::{is_blocked_ssrf_ip, NetworkTunnel, TunnelHttpRequest};
use solid_core::{
    CapabilityCeiling, FsPolicy, MemFs, MeteringConfig, MountEntry, NetPolicy, SolidEngine,
    Supervisor, WorkerOutcome, WorkerSpec,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;
use url::Url;
use vineyard_core::record::{now_unix_secs, MAX_FAVICON_DATA_URI_BYTES};
use vineyard_core::{normalize_url, ExtractedDocument, Result, VineyardError};

/// Embedded compiled `wasm32-wasip2` untrusted HTML/text extractor component.
pub const EMBEDDED_EXTRACTOR_WASM: &[u8] = include_bytes!("../assets/vineyard_extractor.wasm");

/// Canonical HTTP `User-Agent` sent on all Vineyard web crawling and verification requests.
pub const VINEYARD_CRAWLER_USER_AGENT: &str = "vineyard/1.0";

/// Resource ceilings for Solid WASI Preview 2 untrusted document verification.
#[derive(Debug, Clone)]
pub struct VerifierConfig {
    /// Deterministic Wasmtime fuel cap per extracted document.
    pub fuel_per_document: u64,
    /// Epoch tick interval for wall-clock enforcement.
    pub epoch_interval: Duration,
    /// Maximum wall-clock execution time for parsing one untrusted page inside Solid.
    pub sandbox_timeout: Duration,
    /// Maximum Wasm linear memory per document worker (bytes).
    pub max_memory_bytes: usize,
    /// Maximum raw HTTP response bytes fetched from an origin server.
    pub max_fetch_bytes: usize,
    /// Timeout for fetching an origin URL over HTTP/HTTPS.
    pub fetch_timeout: Duration,
    /// Maximum HTTP redirects followed (every hop re-checked against SSRF policy).
    pub max_redirects: usize,
    /// Optional override Wasm bytes (defaults to `EMBEDDED_EXTRACTOR_WASM`).
    pub custom_extractor_wasm: Option<Vec<u8>>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        Self {
            fuel_per_document: 120_000_000,
            epoch_interval: Duration::from_millis(10),
            sandbox_timeout: Duration::from_millis(2_500),
            max_memory_bytes: 32 * 1024 * 1024,
            max_fetch_bytes: 2 * 1024 * 1024,
            fetch_timeout: Duration::from_secs(6),
            max_redirects: 3,
            custom_extractor_wasm: None,
        }
    }
}

impl VerifierConfig {
    /// Stricter metering preset for low-resource hosted `vineyard.grexie.com` gateways.
    pub fn low_resource_hosted() -> Self {
        Self {
            fuel_per_document: 10_000_000,
            epoch_interval: Duration::from_millis(10),
            sandbox_timeout: Duration::from_millis(750),
            max_memory_bytes: 8 * 1024 * 1024,
            max_fetch_bytes: 512 * 1024,
            fetch_timeout: Duration::from_secs(4),
            max_redirects: 2,
            custom_extractor_wasm: None,
        }
    }
}

/// Raw HTTP response retrieved from a public web origin before Solid sandbox parsing.
#[derive(Debug, Clone)]
pub struct RawFetchedPage {
    pub url: String,
    pub final_url: String,
    pub http_status: u16,
    pub content_type: String,
    pub robots_header: String,
    pub cache_control: String,
    pub body: Vec<u8>,
}

/// Telemetry emitted after executing the Solid WASI Preview 2 extractor sandbox.
#[derive(Debug, Clone)]
pub struct SolidSandboxReport {
    pub document: ExtractedDocument,
    pub fuel_consumed: u64,
    pub duration_ms: u64,
}

/// Pluggable page fetcher trait (allows SSRF-safe direct fetch, privacy `NetworkTunnel` fetch,
/// or deterministic in-memory fixtures in tests).
#[async_trait]
pub trait PageFetcher: Send + Sync {
    async fn fetch(&self, url: &str) -> Result<RawFetchedPage>;
}

/// Production SSRF-safe, DNS-rebinding-resistant, zero-tracking public web fetcher.
///
/// Security & privacy properties:
/// - Rejects non-HTTP(S) schemes and embedded credentials.
/// - Resolves DNS upfront and blocks every private, loopback, link-local/IMDS, CGNAT, ULA,
///   multicast, NAT64/6to4/Teredo, and IPv4-mapped internal IP via `solid_core::net::is_blocked_ssrf_ip`.
/// - Connects directly to the pinned validated `SocketAddr` (no DNS rebinding TOCTOU).
/// - Re-validates every HTTP redirect target against the same SSRF rules.
/// - Sends **no cookies, no `Referer`, no user-identifying headers**, and caps body size strictly.
#[derive(Debug, Clone)]
pub struct SsrfSafeHttpFetcher {
    pub timeout: Duration,
    pub max_bytes: usize,
    pub max_redirects: usize,
    /// Allow connecting to loopback only in explicit local test harnesses (ALWAYS `false` in prod).
    pub allow_loopback_for_tests: bool,
}

impl Default for SsrfSafeHttpFetcher {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            max_bytes: 2 * 1024 * 1024,
            max_redirects: 3,
            allow_loopback_for_tests: false,
        }
    }
}

#[async_trait]
impl PageFetcher for SsrfSafeHttpFetcher {
    async fn fetch(&self, raw_url: &str) -> Result<RawFetchedPage> {
        let initial_url = normalize_url(raw_url)?;
        let mut current = initial_url.clone();

        for hop in 0..=self.max_redirects {
            let parsed = Url::parse(&current)
                .map_err(|e| VineyardError::InvalidUrl(format!("{current}: {e}")))?;
            let scheme = parsed.scheme().to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err(VineyardError::SsrfBlocked(format!(
                    "disallowed scheme '{scheme}'"
                )));
            }
            let raw_host = parsed
                .host_str()
                .ok_or_else(|| VineyardError::InvalidUrl("URL missing host".into()))?;
            let host = solid_core::net::normalize_host(raw_host);
            let port = parsed
                .port_or_known_default()
                .unwrap_or(if scheme == "https" { 443 } else { 80 });

            // Check IP literals immediately (handles IPv4, bracketed IPv6 like [::1], and ::ffff:v4)
            // before invoking DNS, then resolve hostnames and check EVERY returned IP.
            let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                vec![SocketAddr::new(ip, port)]
            } else {
                lookup_host((host.as_str(), port))
                    .await
                    .map_err(|e| VineyardError::FetchError(format!("DNS resolve {host}: {e}")))?
                    .collect()
            };
            if addrs.is_empty() {
                return Err(VineyardError::FetchError(format!(
                    "DNS returned no addresses for {host}"
                )));
            }
            for addr in &addrs {
                let blocked = is_blocked_ssrf_ip(addr.ip())
                    && !(self.allow_loopback_for_tests && addr.ip().is_loopback());
                if blocked {
                    return Err(VineyardError::SsrfBlocked(format!(
                        "resolved IP {} for '{}' is in a blocked private/internal range",
                        addr.ip(),
                        host
                    )));
                }
            }
            let pinned_addr = addrs[0];

            let mut path_and_query = parsed.path().to_string();
            if let Some(q) = parsed.query() {
                path_and_query.push('?');
                path_and_query.push_str(q);
            }
            let authority =
                if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                };

            let req = Request::builder()
                .method("GET")
                .uri(path_and_query)
                .header("host", authority)
                .header("user-agent", VINEYARD_CRAWLER_USER_AGENT)
                .header("accept", "text/html,text/plain,application/xhtml+xml;q=0.9,*/*;q=0.1")
                .header("accept-language", "en")
                .body(Full::new(Bytes::new()))
                .map_err(|e| VineyardError::FetchError(e.to_string()))?;

            let resp = tokio::time::timeout(
                self.timeout,
                fetch_pinned(pinned_addr, &scheme, &host, req, self.max_bytes),
            )
            .await
            .map_err(|_| VineyardError::FetchError(format!("timeout fetching {current}")))??;

            if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                if hop == self.max_redirects {
                    return Err(VineyardError::FetchError("too many HTTP redirects".into()));
                }
                let Some(loc) = resp.location else {
                    return Err(VineyardError::FetchError(
                        "redirect missing Location header".into(),
                    ));
                };
                let next_url = parsed
                    .join(&loc)
                    .map_err(|e| VineyardError::InvalidUrl(format!("bad redirect {loc}: {e}")))?;
                current = normalize_url(next_url.as_str())?;
                continue;
            }

            return Ok(RawFetchedPage {
                url: initial_url,
                final_url: current,
                http_status: resp.status,
                content_type: resp.content_type,
                robots_header: resp.robots_header,
                cache_control: resp.cache_control,
                body: resp.body,
            });
        }

        Err(VineyardError::FetchError("redirect loop exhausted".into()))
    }
}

/// Privacy-relay fetcher that routes all outbound verification HTTP requests through a
/// `solid_core::NetworkTunnel` (e.g., Tor, WireGuard, SOCKS, or an anonymized egress relay).
pub struct TunneledPageFetcher {
    tunnel: Arc<dyn NetworkTunnel>,
    max_bytes: usize,
}

impl TunneledPageFetcher {
    pub fn new(tunnel: Arc<dyn NetworkTunnel>, max_bytes: usize) -> Self {
        Self { tunnel, max_bytes }
    }
}

#[async_trait]
impl PageFetcher for TunneledPageFetcher {
    async fn fetch(&self, raw_url: &str) -> Result<RawFetchedPage> {
        let canonical = normalize_url(raw_url)?;
        let resp = self
            .tunnel
            .send_http(TunnelHttpRequest {
                method: "GET".into(),
                uri: canonical.clone(),
                headers: vec![
                    ("user-agent".into(), VINEYARD_CRAWLER_USER_AGENT.into()),
                    ("accept".into(), "text/html,text/plain".into()),
                ],
                body: Bytes::new(),
            })
            .await
            .map_err(|e| VineyardError::FetchError(e.to_string()))?;

        if resp.body.len() > self.max_bytes {
            return Err(VineyardError::FetchError(format!(
                "tunneled response exceeded {} bytes",
                self.max_bytes
            )));
        }

        let header = |name: &str| -> String {
            resp.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };

        Ok(RawFetchedPage {
            url: canonical.clone(),
            final_url: canonical,
            http_status: resp.status,
            content_type: header("content-type"),
            robots_header: header("x-robots-tag"),
            cache_control: header("cache-control"),
            body: resp.body.to_vec(),
        })
    }
}

/// Deterministic in-memory `PageFetcher` for offline tests and reproducible benchmarks.
/// (Content is still verified inside the real Solid `wasip2` sandbox!)
#[derive(Default, Clone)]
pub struct InMemoryPageFetcher {
    pages: Arc<RwLock<HashMap<String, RawFetchedPage>>>,
}

impl InMemoryPageFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_html(&self, url: &str, html: impl Into<String>) {
        let canonical = normalize_url(url).unwrap_or_else(|_| url.to_string());
        self.insert_raw(RawFetchedPage {
            url: canonical.clone(),
            final_url: canonical,
            http_status: 200,
            content_type: "text/html; charset=utf-8".into(),
            robots_header: String::new(),
            cache_control: "public, max-age=3600".into(),
            body: html.into().into_bytes(),
        });
    }

    pub fn insert_raw(&self, page: RawFetchedPage) {
        let canonical = normalize_url(&page.url).unwrap_or_else(|_| page.url.clone());
        self.pages
            .write()
            .expect("pages lock")
            .insert(canonical, page);
    }
}

#[async_trait]
impl PageFetcher for InMemoryPageFetcher {
    async fn fetch(&self, url: &str) -> Result<RawFetchedPage> {
        let canonical = normalize_url(url)?;
        self.pages
            .read()
            .expect("pages lock")
            .get(&canonical)
            .cloned()
            .ok_or_else(|| VineyardError::FetchError(format!("not found in mock web: {canonical}")))
    }
}

#[derive(Serialize)]
struct SandboxExtractorInput<'a> {
    url: &'a str,
    final_url: &'a str,
    http_status: u16,
    content_type: &'a str,
    robots_header: &'a str,
    cache_control: &'a str,
    fetched_at: u64,
    raw_body: String,
}

/// Solid-backed untrusted document verifier.
///
/// Combines SSRF-safe page fetching with an attenuated Solid `Supervisor` (`CapabilityCeiling::sandboxed()`,
/// `NetPolicy::Deny`, isolated `MemFs`, fuel/memory/wall-clock limits) running the real
/// `vineyard-extractor-wasm` (`wasm32-wasip2`) component.
pub struct SolidVerifier {
    cfg: VerifierConfig,
    sandbox_supervisor: Supervisor,
    compiled_extractor: solid_core::ComponentSource,
    fetcher: Arc<dyn PageFetcher>,
}

impl SolidVerifier {
    /// Create a verifier backed by Solid + the default pinned-IP SSRF-safe HTTP fetcher.
    pub fn new(cfg: VerifierConfig) -> Result<Self> {
        let fetcher = Arc::new(SsrfSafeHttpFetcher {
            timeout: cfg.fetch_timeout,
            max_bytes: cfg.max_fetch_bytes,
            max_redirects: cfg.max_redirects,
            allow_loopback_for_tests: false,
        });
        Self::with_fetcher(cfg, fetcher)
    }

    /// Create a verifier with a custom `PageFetcher` (e.g. `TunneledPageFetcher` or `InMemoryPageFetcher`).
    pub fn with_fetcher(cfg: VerifierConfig, fetcher: Arc<dyn PageFetcher>) -> Result<Self> {
        let metering = MeteringConfig::default()
            .with_fuel(cfg.fuel_per_document)
            .with_epoch_interval(cfg.epoch_interval)
            .with_max_memory_bytes(cfg.max_memory_bytes);

        let engine = SolidEngine::new(metering)
            .map_err(|e| VineyardError::SandboxError(format!("SolidEngine init failed: {e}")))?;
        let wasm_bytes = cfg
            .custom_extractor_wasm
            .as_deref()
            .unwrap_or(EMBEDDED_EXTRACTOR_WASM);
        // Compile the WASI Preview 2 component ONCE per verifier so per-page sandboxing runs in ~1-3ms
        // without repeating Cranelift JIT compilation.
        let compiled = engine
            .compile_component(wasm_bytes)
            .map_err(|e| VineyardError::SandboxError(format!("extractor compile failed: {e}")))?;

        let root = Supervisor::new_root(engine);
        let mut ceiling = CapabilityCeiling::sandboxed();
        ceiling.max_fuel = Some(cfg.fuel_per_document);
        ceiling.max_memory_bytes = Some(cfg.max_memory_bytes);
        ceiling.max_timeout = Some(cfg.sandbox_timeout);
        let sandbox_supervisor = root
            .child_supervisor(ceiling)
            .map_err(|e| VineyardError::SandboxError(format!("child_supervisor failed: {e}")))?;

        Ok(Self {
            cfg,
            sandbox_supervisor,
            compiled_extractor: solid_core::ComponentSource::Compiled(compiled),
            fetcher,
        })
    }

    /// Fetch raw HTTP bytes safely through the pinned-IP SSRF-safe fetcher (used by
    /// `fetch_and_verify`, `fetch_favicon`, and the polite autonomous crawler for `robots.txt`).
    pub async fn fetch_raw(&self, url: &str) -> Result<RawFetchedPage> {
        self.fetcher.fetch(url).await
    }

    /// Fetch a public URL safely and extract/hash its contents inside the Solid `wasip2` sandbox.
    pub async fn fetch_and_verify(&self, url: &str) -> Result<SolidSandboxReport> {
        let raw = self.fetcher.fetch(url).await?;
        if !(200..400).contains(&raw.http_status) {
            return Err(VineyardError::FetchError(format!(
                "origin returned HTTP {} for {}",
                raw.http_status, raw.final_url
            )));
        }
        self.extract_in_solid_sandbox(&raw).await
    }

    /// Run untrusted HTML/text through the real `vineyard-extractor-wasm` component inside Solid.
    pub async fn extract_in_solid_sandbox(
        &self,
        raw: &RawFetchedPage,
    ) -> Result<SolidSandboxReport> {
        let input = SandboxExtractorInput {
            url: &raw.url,
            final_url: &raw.final_url,
            http_status: raw.http_status,
            content_type: &raw.content_type,
            robots_header: &raw.robots_header,
            cache_control: &raw.cache_control,
            fetched_at: now_unix_secs(),
            raw_body: String::from_utf8_lossy(&raw.body).into_owned(),
        };
        let input_bytes = serde_json::to_vec(&input)?;

        let mem_fs = Arc::new(MemFs::new());
        mem_fs.insert_file("input.json", input_bytes);

        let mut spec = WorkerSpec::from_bytes(Vec::new())
            .with_fs_policy(FsPolicy::MountTable(vec![MountEntry::new(
                "/work",
                mem_fs.clone(),
                false,
            )]))
            .with_net_policy(NetPolicy::Deny)
            .with_fuel(self.cfg.fuel_per_document)
            .with_timeout(self.cfg.sandbox_timeout)
            .with_capture_stdio(true);
        spec.component = self.compiled_extractor.clone();
        spec.max_memory_bytes = Some(self.cfg.max_memory_bytes);

        let report = self
            .sandbox_supervisor
            .run_component(spec)
            .await
            .map_err(|e| VineyardError::SandboxError(format!("Solid worker execution failed: {e}")))?;

        if report.outcome != WorkerOutcome::Completed {
            return Err(VineyardError::SandboxError(format!(
                "Solid extractor did not complete cleanly: {:?} (stderr: {})",
                report.outcome,
                String::from_utf8_lossy(&report.stderr)
            )));
        }

        let out_bytes = mem_fs.get_file("output.json").ok_or_else(|| {
            VineyardError::SandboxError(format!(
                "Solid extractor produced no /work/output.json (stderr: {})",
                String::from_utf8_lossy(&report.stderr)
            ))
        })?;
        let document: ExtractedDocument = serde_json::from_slice(&out_bytes)?;

        Ok(SolidSandboxReport {
            document,
            fuel_consumed: report.fuel_consumed.unwrap_or(0),
            duration_ms: report.elapsed.as_millis() as u64,
        })
    }

    /// Fetch a site's favicon via the SSRF-safe fetcher (zero cookies/Referer) and return
    /// `(mime_type, data_uri)` suitable for compact caching in the Vineyard DHT (`fav:v1:<domain>`).
    pub async fn fetch_favicon(
        &self,
        page_url: &str,
        favicon_href: Option<&str>,
    ) -> Option<(String, String)> {
        const MAX_RAW_FAVICON_BYTES: usize = 16 * 1024;
        let base = Url::parse(page_url).ok()?;

        // Handle inline `data:image/*` icons declared directly in `<link rel="icon">`
        if let Some(href) = favicon_href.map(str::trim) {
            if href.starts_with("data:image/") && href.len() <= MAX_FAVICON_DATA_URI_BYTES {
                let mime = href
                    .strip_prefix("data:")
                    .and_then(|rest| rest.split([';', ',']).next())
                    .unwrap_or("image/png")
                    .to_ascii_lowercase();
                if is_safe_favicon_mime(&mime) {
                    return Some((mime, href.to_string()));
                }
            }
        }

        let mut candidates: Vec<String> = Vec::with_capacity(2);
        if let Some(href) = favicon_href.map(str::trim).filter(|s| !s.is_empty() && !s.starts_with("data:")) {
            if let Ok(resolved) = base.join(href) {
                if matches!(resolved.scheme(), "http" | "https") {
                    candidates.push(resolved.to_string());
                }
            }
        }
        if let Ok(root_ico) = base.join("/favicon.ico") {
            let ico_str = root_ico.to_string();
            if !candidates.contains(&ico_str) {
                candidates.push(ico_str);
            }
        }

        for icon_url in candidates {
            let Ok(Ok(raw)) = tokio::time::timeout(
                Duration::from_millis(1_200),
                self.fetcher.fetch(&icon_url),
            )
            .await
            else {
                continue;
            };
            if !(200..300).contains(&raw.http_status)
                || raw.body.is_empty()
                || raw.body.len() > MAX_RAW_FAVICON_BYTES
            {
                continue;
            }
            let Some(mime) = detect_favicon_mime(&raw.content_type, &raw.body) else {
                continue;
            };
            let encoded = base64::engine::general_purpose::STANDARD.encode(&raw.body);
            let data_uri = format!("data:{mime};base64,{encoded}");
            if data_uri.len() <= MAX_FAVICON_DATA_URI_BYTES {
                return Some((mime, data_uri));
            }
        }

        None
    }
}

fn is_safe_favicon_mime(mime: &str) -> bool {
    matches!(
        mime,
        "image/svg+xml"
            | "image/png"
            | "image/x-icon"
            | "image/vnd.microsoft.icon"
            | "image/webp"
            | "image/jpeg"
            | "image/gif"
    )
}

fn detect_favicon_mime(content_type: &str, body: &[u8]) -> Option<String> {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if is_safe_favicon_mime(&ct) {
        // Guard against HTML 404/error pages served with a misleading header or empty SVG
        let trimmed = std::str::from_utf8(body).ok().map(str::trim_start);
        if ct == "image/svg+xml" {
            let s = trimmed?;
            if !(s.starts_with("<svg") || s.starts_with("<?xml")) {
                return None;
            }
        }
        return Some(ct);
    }
    // Sniff magic bytes when origins return `application/octet-stream` or empty Content-Type
    if body.len() >= 8 && &body[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("image/png".into());
    }
    if body.len() >= 4 && (&body[..4] == b"\x00\x00\x01\x00" || &body[..4] == b"\x00\x00\x02\x00") {
        return Some("image/x-icon".into());
    }
    if body.len() >= 12 && &body[..4] == b"RIFF" && &body[8..12] == b"WEBP" {
        return Some("image/webp".into());
    }
    if body.len() >= 3 && &body[..3] == b"\xff\xd8\xff" {
        return Some("image/jpeg".into());
    }
    if body.len() >= 6 && (&body[..6] == b"GIF87a" || &body[..6] == b"GIF89a") {
        return Some("image/gif".into());
    }
    if let Ok(s) = std::str::from_utf8(body) {
        let t = s.trim_start();
        if t.starts_with("<svg") || (t.starts_with("<?xml") && t.contains("<svg")) {
            return Some("image/svg+xml".into());
        }
    }
    None
}

struct PinnedHttpResponse {
    status: u16,
    content_type: String,
    robots_header: String,
    cache_control: String,
    location: Option<String>,
    body: Vec<u8>,
}

async fn fetch_pinned(
    addr: SocketAddr,
    scheme: &str,
    host: &str,
    req: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<PinnedHttpResponse> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| VineyardError::FetchError(format!("connect {addr}: {e}")))?;
    if scheme == "https" {
        let tls_cfg = shared_tls_config()?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| VineyardError::FetchError(format!("invalid TLS SNI {host}: {e}")))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| VineyardError::FetchError(format!("TLS handshake {host}: {e}")))?;
        run_http1_limited(tls, req, max_bytes).await
    } else {
        run_http1_limited(tcp, req, max_bytes).await
    }
}

async fn run_http1_limited<S>(
    stream: S,
    req: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<PinnedHttpResponse>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(HyperIo(stream))
        .await
        .map_err(|e| VineyardError::FetchError(format!("http1 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| VineyardError::FetchError(format!("http1 send: {e}")))?;

    let status = resp.status().as_u16();
    let get_hdr = |name: &str| -> String {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let content_type = get_hdr("content-type");
    let robots_header = get_hdr("x-robots-tag");
    let cache_control = get_hdr("cache-control");
    let location = resp
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let mut body = resp.into_body();
    let mut buf = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| VineyardError::FetchError(format!("body read: {e}")))?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_bytes {
                return Err(VineyardError::FetchError(format!(
                    "origin response exceeded {max_bytes} byte limit"
                )));
            }
            buf.extend_from_slice(&data);
        }
    }

    Ok(PinnedHttpResponse {
        status,
        content_type,
        robots_header,
        cache_control,
        location,
        body: buf.to_vec(),
    })
}

fn shared_tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static TLS_CFG: OnceLock<std::result::Result<Arc<rustls::ClientConfig>, String>> =
        OnceLock::new();
    let res = TLS_CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(cfg))
    });
    res.clone().map_err(VineyardError::FetchError)
}

struct HyperIo<S>(S);

impl<S: AsyncRead + Unpin> hyper::rt::Read for HyperIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut tmp = [0u8; 8192];
        let max = buf.remaining().min(tmp.len());
        let mut rb = ReadBuf::new(&mut tmp[..max]);
        match Pin::new(&mut self.0).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                buf.put_slice(rb.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> hyper::rt::Write for HyperIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
