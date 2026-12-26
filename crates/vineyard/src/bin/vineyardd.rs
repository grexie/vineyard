//! **vineyardd** — Self-hosted & low-resource hosted Vineyard DHT + Solid verification daemon.
//!
//! - **`pinotd`** connects to `vineyardd` over HTTP/HTTPS (`VineyardClient`) for search lookups.
//! - **`vineyard.grexie.com`** or **`pinot.grexie.com`** can connect directly to your own
//!   self-hosted `vineyardd` using **Passkey (WebAuthn)** authentication so all searches and
//!   verification execute on your own infrastructure, with your own pluggable local search
//!   providers (`TAVILY_API_KEY`, `BRAVE_API_KEY`, `EXA_API_KEY`, `SEARXNG_URL`).
//! - Or pass `--hosted-low-cost` to run a strictly metered, rate-limited public DHT search
//!   gateway for `vineyard.grexie.com` that bounds Grexie-owned CPU, memory, and bandwidth.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use serde::Deserialize;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use vineyard::{
    AuthConfig, AuthManager, PasskeyCredential, RateLimiter, SearchOptions, VerifyPasskeyRequest,
    VineyardConfig, VineyardNode,
};
use vineyard_dht::transport::DhtRpcHandler;
use vineyard_dht::DhtRpcRequest;

struct DaemonState {
    node: Arc<VineyardNode>,
    auth: Arc<AuthManager>,
    rate_limiter: Arc<RateLimiter>,
    allowed_origins: Vec<String>,
    hosted_low_cost: bool,
}

#[derive(Deserialize)]
struct SearchBody {
    query: String,
    #[serde(default)]
    options: SearchOptions,
}

#[derive(Deserialize)]
struct VerifyBody {
    url: String,
    #[serde(default)]
    expected_content_hash: Option<String>,
}

#[derive(Deserialize)]
struct PublishBody {
    url: String,
}

#[derive(Deserialize)]
struct DomainBody {
    domain: String,
}

#[derive(Deserialize)]
struct DeleteBody {
    url: String,
    #[serde(default = "default_delete_reason")]
    reason: String,
}

fn default_delete_reason() -> String {
    "user deletion request".into()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(());
    }

    let mut bind_addr = std::env::var("VINEYARD_BIND").unwrap_or_else(|_| "127.0.0.1:7432".into());
    let mut advertise_endpoint = std::env::var("VINEYARD_ENDPOINT").ok();
    let mut bootstrap_peers: Vec<String> = std::env::var("VINEYARD_BOOTSTRAP")
        .ok()
        .map(|s| {
            s.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let mut hosted_low_cost = std::env::var("VINEYARD_HOSTED_LOW_COST")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut light_mode = std::env::var("VINEYARD_LIGHT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut rate_limit_per_min: usize = if hosted_low_cost { 30 } else { 0 };
    let mut auth_cfg = AuthConfig::open_local();
    if let Ok(tok) = std::env::var("VINEYARD_API_TOKEN") {
        if !tok.trim().is_empty() {
            auth_cfg.static_bearer_token = Some(tok);
            auth_cfg.require_auth = true;
        }
    }

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--endpoint" if i + 1 < args.len() => {
                advertise_endpoint = Some(args[i + 1].clone());
                i += 2;
            }
            "--bootstrap" if i + 1 < args.len() => {
                bootstrap_peers.push(args[i + 1].clone());
                i += 2;
            }
            "--hosted-low-cost" => {
                hosted_low_cost = true;
                if rate_limit_per_min == 0 {
                    rate_limit_per_min = 30;
                }
                i += 1;
            }
            "--light" => {
                light_mode = true;
                i += 1;
            }
            "--rate-limit" if i + 1 < args.len() => {
                rate_limit_per_min = args[i + 1].parse().unwrap_or(30);
                i += 2;
            }
            "--api-token" if i + 1 < args.len() => {
                auth_cfg.static_bearer_token = Some(args[i + 1].clone());
                auth_cfg.require_auth = true;
                i += 2;
            }
            "--passkey" if i + 1 < args.len() => {
                // Format: <credential_id>:<ed25519_pubkey_hex>
                if let Some((cid, pk)) = args[i + 1].split_once(':') {
                    auth_cfg.passkeys.push(PasskeyCredential {
                        credential_id: cid.to_string(),
                        public_key_hex: pk.to_string(),
                        label: "cli-registered".into(),
                    });
                    auth_cfg.require_auth = true;
                }
                i += 2;
            }
            "--allow-origin" if i + 1 < args.len() => {
                auth_cfg.allowed_origins.push(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let mut cfg = if hosted_low_cost {
        VineyardConfig::low_resource_hosted()
    } else {
        VineyardConfig::default()
    };
    if light_mode {
        cfg.dht.store = vineyard_dht::DhtStoreConfig::lightweight();
    }
    cfg.dht.advertise_endpoint =
        advertise_endpoint.unwrap_or_else(|| format!("http://{bind_addr}"));

    let node = VineyardNode::new(cfg)?;
    if !bootstrap_peers.is_empty() {
        let count = node.dht().bootstrap(&bootstrap_peers).await;
        eprintln!("[vineyardd] bootstrapped against {count} peer responses");
    }

    let providers = node.list_providers();
    eprintln!(
        "[vineyardd] listening on http://{bind_addr} (node_id={}, hosted_low_cost={}, auth_required={}, local_providers={})",
        &node.dht().node_id().to_hex()[..16],
        hosted_low_cost,
        auth_cfg.require_auth,
        providers.len()
    );

    let allowed_origins = auth_cfg.allowed_origins.clone();
    let state = Arc::new(DaemonState {
        node,
        auth: Arc::new(AuthManager::new(auth_cfg)),
        rate_limiter: Arc::new(RateLimiter::new(rate_limit_per_min)),
        allowed_origins,
        hosted_low_cost,
    });

    let listener = TcpListener::bind(&bind_addr).await?;
    loop {
        let (stream, remote_addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let service = service_fn(move |req| handle_http(req, remote_addr, state.clone()));
            let _ = http1::Builder::new()
                .serve_connection(HyperIo(stream), service)
                .await;
        });
    }
}

async fn handle_http(
    req: Request<hyper::body::Incoming>,
    remote_addr: SocketAddr,
    state: Arc<DaemonState>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if req.method() == Method::OPTIONS {
        return Ok(with_cors(
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap(),
            origin.as_deref(),
            &state.allowed_origins,
        ));
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let auth_header = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    let resp = match (&method, path.as_str()) {
        (&Method::GET, "/health") => json_response(
            StatusCode::OK,
            &serde_json::json!({
                "status": "ok",
                "service": "vineyardd",
                "hosted_low_cost": state.hosted_low_cost,
                "auth_required": state.auth.requires_auth(),
            }),
        ),
        (&Method::POST, "/v1/auth/challenge") => {
            let challenge = state.auth.create_challenge();
            json_response(StatusCode::OK, &challenge)
        }
        (&Method::POST, "/v1/auth/verify") => match read_json::<VerifyPasskeyRequest>(req).await {
            Ok(body) => match state.auth.verify_passkey(&body) {
                Ok(session) => json_response(StatusCode::OK, &session),
                Err(e) => error_response(StatusCode::UNAUTHORIZED, &e.to_string()),
            },
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (&Method::GET, "/v1/auth/me") => {
            let authed = state.auth.authorize_bearer(auth_header.as_deref());
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "authenticated": authed,
                    "auth_required": state.auth.requires_auth(),
                    "hosted_low_cost": state.hosted_low_cost,
                }),
            )
        }
        (&Method::POST, "/v1/dht/rpc") => match read_json::<DhtRpcRequest>(req).await {
            Ok(rpc) => {
                let reply = state.node.dht().handle_rpc(rpc);
                json_response(StatusCode::OK, &reply)
            }
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        _ => {
            if !state.auth.authorize_bearer(auth_header.as_deref()) {
                error_response(StatusCode::UNAUTHORIZED, "passkey or bearer auth required")
            } else if !state.rate_limiter.allow(&remote_addr.ip().to_string()) {
                error_response(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded")
            } else {
                handle_authed(method, &path, req, state.clone()).await
            }
        }
    };

    Ok(with_cors(resp, origin.as_deref(), &state.allowed_origins))
}

async fn handle_authed(
    method: Method,
    path: &str,
    req: Request<hyper::body::Incoming>,
    state: Arc<DaemonState>,
) -> Response<Full<Bytes>> {
    match (method, path) {
        (Method::POST, "/v1/search") => match read_json::<SearchBody>(req).await {
            Ok(mut body) => {
                if state.hosted_low_cost {
                    // Low-cost hosted gateway bounds result fanout and defaults to DHT-only
                    // so Grexie-owned infrastructure does not burn commercial API credits.
                    body.options.limit = body.options.limit.clamp(1, 6);
                    if state.node.list_providers().is_empty() {
                        body.options.mode = vineyard::SearchMode::DhtOnly;
                    }
                }
                match state.node.search(&body.query, body.options).await {
                    Ok(res) => json_response(StatusCode::OK, &res),
                    Err(e) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
                }
            }
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (Method::POST, "/v1/verify") => match read_json::<VerifyBody>(req).await {
            Ok(body) => match state
                .node
                .verify_url(&body.url, body.expected_content_hash.as_deref())
                .await
            {
                Ok(res) => json_response(StatusCode::OK, &res),
                Err(e) => error_response(StatusCode::BAD_GATEWAY, &e.to_string()),
            },
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (Method::POST, "/v1/publish") => match read_json::<PublishBody>(req).await {
            Ok(body) => match state.node.publish_url(&body.url).await {
                Ok(rec) => json_response(StatusCode::OK, &rec),
                Err(e) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
            },
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (Method::POST, "/v1/search/stream") => match read_json::<SearchBody>(req).await {
            Ok(mut body) => {
                if state.hosted_low_cost {
                    body.options.limit = body.options.limit.clamp(1, 6);
                    if state.node.list_providers().is_empty() {
                        body.options.mode = vineyard::SearchMode::DhtOnly;
                    }
                }
                let (tx, mut rx) = tokio::sync::mpsc::channel(32);
                let node = state.node.clone();
                let query = body.query.clone();
                let opts = body.options;
                let handle = tokio::spawn(async move { node.search_stream(&query, opts, tx).await });
                let mut ndjson = Vec::new();
                while let Some(ev) = rx.recv().await {
                    if let Ok(line) = serde_json::to_vec(&ev) {
                        ndjson.extend_from_slice(&line);
                        ndjson.push(b'\n');
                    }
                }
                match handle.await {
                    Ok(Ok(_)) => Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/x-ndjson")
                        .header("cache-control", "no-store")
                        .body(Full::new(Bytes::from(ndjson)))
                        .unwrap(),
                    Ok(Err(e)) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
                    Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
                }
            }
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (Method::GET, "/v1/providers") => json_response(StatusCode::OK, &state.node.list_providers()),
        (Method::GET, "/v1/dht/stats") => json_response(StatusCode::OK, &state.node.dht_stats()),
        (Method::GET, "/v1/dht/manifest") => {
            json_response(StatusCode::OK, &state.node.dht_manifest())
        }
        (Method::POST, "/v1/policy/blocklist") => match read_json::<DomainBody>(req).await {
            Ok(body) => {
                state.node.add_blocklist_domain(body.domain);
                json_response(StatusCode::OK, &serde_json::json!({ "ok": true }))
            }
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (Method::DELETE, "/v1/policy/blocklist") => match read_json::<DomainBody>(req).await {
            Ok(body) => {
                state.node.remove_blocklist_domain(&body.domain);
                json_response(StatusCode::OK, &serde_json::json!({ "ok": true }))
            }
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        (Method::POST, "/v1/policy/delete") => match read_json::<DeleteBody>(req).await {
            Ok(body) => match state.node.submit_deletion(&body.url, body.reason).await {
                Ok(replicated) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({ "ok": true, "replicated_peers": replicated }),
                ),
                Err(e) => error_response(StatusCode::BAD_REQUEST, &e.to_string()),
            },
            Err(msg) => error_response(StatusCode::BAD_REQUEST, &msg),
        },
        _ => error_response(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn read_json<T: serde::de::DeserializeOwned>(
    req: Request<hyper::body::Incoming>,
) -> std::result::Result<T, String> {
    let bytes = req
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed to read body: {e}"))?
        .to_bytes();
    if bytes.len() > 1024 * 1024 {
        return Err("request body exceeded 1 MiB limit".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON: {e}"))
}

fn json_response<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

fn error_response(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, &serde_json::json!({ "error": message }))
}

fn with_cors(
    mut resp: Response<Full<Bytes>>,
    origin: Option<&str>,
    allowed: &[String],
) -> Response<Full<Bytes>> {
    if let Some(orig) = origin {
        if allowed.is_empty() || allowed.iter().any(|a| a == orig) {
            if let Ok(val) = orig.parse() {
                resp.headers_mut()
                    .insert("access-control-allow-origin", val);
            }
            resp.headers_mut().insert(
                "access-control-allow-methods",
                "GET, POST, DELETE, OPTIONS".parse().unwrap(),
            );
            resp.headers_mut().insert(
                "access-control-allow-headers",
                "content-type, authorization".parse().unwrap(),
            );
        }
    }
    resp
}

fn print_usage() {
    println!(
        "vineyardd — Solid-backed Vineyard decentralised search daemon\n\
         \n\
         USAGE:\n\
           vineyardd [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --bind <HOST:PORT>              Bind address (default: 127.0.0.1:7432)\n\
           --endpoint <URL>                Public DHT peer RPC endpoint\n\
           --bootstrap <URL>               Seed Vineyard peer URL (repeatable)\n\
           --hosted-low-cost               Enable strict low-resource hosted mode (vineyard.grexie.com)\n\
           --light                         Lightweight node (discovery/verification without hosting shards)\n\
           --rate-limit <N>                Max requests per minute per client IP\n\
           --api-token <TOKEN>             Static bearer token for pinotd -> vineyardd auth\n\
           --passkey <CRED_ID:PUBKEY_HEX>  Register authorized ES256/Ed25519 Passkey credential\n\
           --allow-origin <ORIGIN>         Allow browser CORS origin (e.g. https://vineyard.grexie.com)\n\
         \n\
         LOCAL PLUGGABLE PROVIDERS (credentials stay strictly on this host):\n\
           TAVILY_API_KEY                  Enable Tavily local search provider\n\
           BRAVE_API_KEY                   Enable Brave Search local provider\n\
           EXA_API_KEY                     Enable Exa local search provider\n\
           SEARXNG_URL                     Enable self-hosted SearXNG provider\n"
    );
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
