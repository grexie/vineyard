use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use vineyard_core::{Result, VineyardError};

#[derive(Debug, Clone)]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponseData {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Lightweight, TLS-backed HTTP/1.1 client for local search providers.
///
/// Sends zero cookies, zero Referer headers, and enforces strict response size & timeout caps.
#[derive(Debug, Clone)]
pub struct ProviderHttpClient {
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl Default for ProviderHttpClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(12),
            max_response_bytes: 4 * 1024 * 1024,
        }
    }
}

impl ProviderHttpClient {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            ..Self::default()
        }
    }

    pub async fn send(&self, req: HttpRequestSpec) -> Result<HttpResponseData> {
        let parsed =
            Url::parse(&req.url).map_err(|e| VineyardError::InvalidUrl(format!("{}: {e}", req.url)))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(VineyardError::InvalidUrl(format!(
                "unsupported provider scheme: {scheme}"
            )));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| VineyardError::InvalidUrl("provider URL missing host".into()))?
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let mut path_and_query = parsed.path().to_string();
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }

        let max_bytes = self.max_response_bytes;
        let fut = async move {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| VineyardError::FetchError(format!("connect {host}:{port}: {e}")))?;

            let authority = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                host.clone()
            } else {
                format!("{host}:{port}")
            };

            let has_accept = req
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("accept"));
            let mut builder = Request::builder()
                .method(req.method.as_str())
                .uri(path_and_query)
                .header("host", authority)
                .header("user-agent", "vineyard/1.0");
            if !has_accept {
                builder = builder.header("accept", "application/json");
            }
            for (k, v) in &req.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            let hyper_req = builder
                .body(Full::new(Bytes::from(req.body)))
                .map_err(|e| VineyardError::FetchError(e.to_string()))?;

            if scheme == "https" {
                let tls_cfg = shared_tls_config()?;
                let connector = TlsConnector::from(tls_cfg);
                let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                    .map_err(|e| VineyardError::FetchError(format!("invalid TLS SNI {host}: {e}")))?;
                let tls = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| VineyardError::FetchError(format!("TLS handshake {host}: {e}")))?;
                execute_http1(tls, hyper_req, max_bytes).await
            } else {
                execute_http1(tcp, hyper_req, max_bytes).await
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| VineyardError::FetchError("provider HTTP request timed out".into()))?
    }
}

async fn execute_http1<S>(
    stream: S,
    req: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<HttpResponseData>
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
        .map_err(|e| VineyardError::FetchError(format!("http1 request failed: {e}")))?;
    let status = resp.status().as_u16();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| VineyardError::FetchError(format!("http1 read body: {e}")))?
        .to_bytes();
    if body.len() > max_bytes {
        return Err(VineyardError::FetchError(format!(
            "provider response exceeded {max_bytes} bytes"
        )));
    }
    Ok(HttpResponseData {
        status,
        body: body.to_vec(),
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
