use crate::node::{SearchOptions, SearchResponse, VineyardNode};
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use serde::Serialize;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use vineyard_core::{DocumentRecord, Result, VerifiedResult, VineyardError};
use vineyard_dht::DhtStats;
use vineyard_providers::{ProviderInfo, SecretKey};

/// Unified async search client trait consumed by `pinotd`.
///
/// Implemented by BOTH:
/// - [`VineyardClient`] — connects `pinotd` over HTTP/HTTPS (with optional Passkey/bearer token)
///   to a self-hosted `vineyardd` daemon (or low-cost `vineyard.grexie.com` endpoint).
/// - [`VineyardNode`] — embeds Vineyard directly in-process when desired.
#[async_trait]
pub trait VineyardSearchClient: Send + Sync {
    async fn search(&self, query: &str, options: SearchOptions) -> Result<SearchResponse>;
    async fn verify_url(
        &self,
        url: &str,
        expected_content_hash: Option<&str>,
    ) -> Result<VerifiedResult>;
    async fn publish_url(&self, url: &str) -> Result<DocumentRecord>;
    async fn list_providers(&self) -> Result<Vec<ProviderInfo>>;
    async fn dht_stats(&self) -> Result<DhtStats>;
}

#[async_trait]
impl VineyardSearchClient for VineyardNode {
    async fn search(&self, query: &str, options: SearchOptions) -> Result<SearchResponse> {
        VineyardNode::search(self, query, options).await
    }

    async fn verify_url(
        &self,
        url: &str,
        expected_content_hash: Option<&str>,
    ) -> Result<VerifiedResult> {
        VineyardNode::verify_url(self, url, expected_content_hash).await
    }

    async fn publish_url(&self, url: &str) -> Result<DocumentRecord> {
        VineyardNode::publish_url(self, url).await
    }

    async fn list_providers(&self) -> Result<Vec<ProviderInfo>> {
        Ok(VineyardNode::list_providers(self))
    }

    async fn dht_stats(&self) -> Result<DhtStats> {
        Ok(VineyardNode::dht_stats(self))
    }
}

/// Remote HTTP/HTTPS client used by `pinotd` to connect to `vineyardd` for lookups.
///
/// Supports optional Passkey session or static daemon-to-daemon bearer token authentication.
#[derive(Debug, Clone)]
pub struct VineyardClient {
    base_url: String,
    bearer_token: Option<SecretKey>,
    timeout: Duration,
    max_response_bytes: usize,
}

impl VineyardClient {
    /// Connect to a `vineyardd` instance (e.g. `"http://127.0.0.1:7432"` or `"https://vineyard.example.com"`).
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token: None,
            timeout: Duration::from_secs(20),
            max_response_bytes: 8 * 1024 * 1024,
        }
    }

    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(SecretKey::new(token));
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn post_json<Req: Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
    ) -> Result<Resp> {
        let bytes = serde_json::to_vec(body)?;
        let raw = self.request("POST", path, bytes).await?;
        Ok(serde_json::from_slice(&raw)?)
    }

    async fn get_json<Resp: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Resp> {
        let raw = self.request("GET", path, Vec::new()).await?;
        Ok(serde_json::from_slice(&raw)?)
    }

    async fn request(&self, method: &str, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        let full = format!("{}{}", self.base_url, path);
        let parsed =
            Url::parse(&full).map_err(|e| VineyardError::InvalidUrl(format!("{full}: {e}")))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed
            .host_str()
            .ok_or_else(|| VineyardError::InvalidUrl("vineyardd URL missing host".into()))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let mut uri = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            uri.push('?');
            uri.push_str(q);
        }
        let authority = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", authority)
            .header("user-agent", "PinotVineyardClient/0.1")
            .header("accept", "application/json");
        if !body.is_empty() {
            builder = builder.header("content-type", "application/json");
        }
        if let Some(ref tok) = self.bearer_token {
            builder = builder.header("authorization", format!("Bearer {}", tok.expose()));
        }
        let req = builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| VineyardError::FetchError(e.to_string()))?;

        let max_bytes = self.max_response_bytes;
        let fut = async move {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| VineyardError::FetchError(format!("connect vineyardd {host}:{port}: {e}")))?;
            let (status, resp_bytes) = if scheme == "https" {
                let tls_cfg = shared_tls_config()?;
                let connector = TlsConnector::from(tls_cfg);
                let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|e| VineyardError::FetchError(format!("invalid TLS SNI {host}: {e}")))?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| VineyardError::FetchError(format!("TLS handshake {host}: {e}")))?;
                send_http1(tls, req, max_bytes).await?
            } else {
                send_http1(tcp, req, max_bytes).await?
            };

            if !(200..300).contains(&status) {
                let text = String::from_utf8_lossy(&resp_bytes);
                return Err(VineyardError::FetchError(format!(
                    "vineyardd returned HTTP {status}: {text}"
                )));
            }
            Ok(resp_bytes)
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| VineyardError::FetchError("vineyardd request timed out".into()))?
    }
}

#[async_trait]
impl VineyardSearchClient for VineyardClient {
    async fn search(&self, query: &str, options: SearchOptions) -> Result<SearchResponse> {
        #[derive(Serialize)]
        struct Body<'a> {
            query: &'a str,
            options: SearchOptions,
        }
        self.post_json("/v1/search", &Body { query, options }).await
    }

    async fn verify_url(
        &self,
        url: &str,
        expected_content_hash: Option<&str>,
    ) -> Result<VerifiedResult> {
        #[derive(Serialize)]
        struct Body<'a> {
            url: &'a str,
            expected_content_hash: Option<&'a str>,
        }
        self.post_json(
            "/v1/verify",
            &Body {
                url,
                expected_content_hash,
            },
        )
        .await
    }

    async fn publish_url(&self, url: &str) -> Result<DocumentRecord> {
        #[derive(Serialize)]
        struct Body<'a> {
            url: &'a str,
        }
        self.post_json("/v1/publish", &Body { url }).await
    }

    async fn list_providers(&self) -> Result<Vec<ProviderInfo>> {
        self.get_json("/v1/providers").await
    }

    async fn dht_stats(&self) -> Result<DhtStats> {
        self.get_json("/v1/dht/stats").await
    }
}

async fn send_http1<S>(
    stream: S,
    req: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>)>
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
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| VineyardError::FetchError(format!("http1 body: {e}")))?
        .to_bytes();
    if body.len() > max_bytes {
        return Err(VineyardError::FetchError(format!(
            "vineyardd response exceeded {max_bytes} bytes"
        )));
    }
    Ok((status, body.to_vec()))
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
