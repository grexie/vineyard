//! **vineyardd** — Self-hosted & low-resource hosted Vineyard DHT + Solid verification daemon.
//!
//! - **`pinotd`** connects to `vineyardd` over HTTP/HTTPS (`VineyardClient`) for search lookups.
//! - **`vineyard.grexie.com`** or **`pinot.grexie.com`** can connect directly to your own
//!   self-hosted `vineyardd` using **Passkey (WebAuthn)** authentication so all searches and
//!   verification execute on your own infrastructure, with your own pluggable local search
//!   providers (`TAVILY_API_KEY`, `BRAVE_API_KEY`, `EXA_API_KEY`, `SEARXNG_URL`).
//! - Or pass `--hosted-low-cost` to run a strictly metered, rate-limited public DHT search
//!   gateway for `vineyard.grexie.com` that bounds Grexie-owned CPU, memory, and bandwidth.

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use url::Url;
use vineyard::{
    AuthConfig, AuthManager, CrawlOptions, PasskeyCredential, RateLimiter, SearchEvent,
    SearchOptions, VerifyPasskeyRequest, VineyardConfig, VineyardNode,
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
struct CrawlBody {
    #[serde(alias = "domain")]
    url: String,
    #[serde(default)]
    max_pages: Option<usize>,
    #[serde(default)]
    max_depth: Option<usize>,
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
    let mut data_dir: Option<std::path::PathBuf> = std::env::var("VINEYARD_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(std::path::PathBuf::from);
    let mut max_disk_percent: f64 = std::env::var("VINEYARD_MAX_DISK_PERCENT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10.0);
    let mut enable_crawl = std::env::var("VINEYARD_CRAWL")
        .map(|v| !(v == "0" || v.eq_ignore_ascii_case("false") || v.eq_ignore_ascii_case("off")))
        .unwrap_or(true);
    let mut crawl_mbps: f64 = std::env::var("VINEYARD_CRAWL_MBPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4.0);
    let mut crawl_monthly_gb: u64 = std::env::var("VINEYARD_CRAWL_MONTHLY_GB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(648);
    let mut connect_hub = std::env::var("VINEYARD_CONNECT").ok().filter(|s| !s.trim().is_empty());
    let mut node_name = std::env::var("VINEYARD_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(default_machine_hostname);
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
            "--connect" if i + 1 < args.len() => {
                connect_hub = Some(args[i + 1].clone());
                i += 2;
            }
            "--name" if i + 1 < args.len() => {
                node_name = args[i + 1].clone();
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = Some(std::path::PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--max-disk-percent" if i + 1 < args.len() => {
                max_disk_percent = args[i + 1].parse().unwrap_or(10.0);
                i += 2;
            }
            "--crawl" => {
                enable_crawl = true;
                i += 1;
            }
            "--no-crawl" => {
                enable_crawl = false;
                i += 1;
            }
            "--crawl-mbps" if i + 1 < args.len() => {
                crawl_mbps = args[i + 1].parse().unwrap_or(4.0);
                enable_crawl = true;
                i += 2;
            }
            "--crawl-monthly-gb" if i + 1 < args.len() => {
                crawl_monthly_gb = args[i + 1].parse().unwrap_or(648);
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
    cfg.dht.store.data_dir = data_dir;
    cfg.dht.store.max_disk_percent = max_disk_percent.clamp(0.1, 50.0);
    cfg.crawler.enabled = enable_crawl && !hosted_low_cost;
    cfg.crawler.bandwidth_ceiling_bps = (crawl_mbps.clamp(0.1, 100.0) * 1_000_000.0) as u64;
    cfg.crawler.monthly_byte_cap = crawl_monthly_gb.saturating_mul(1024 * 1024 * 1024);
    cfg.dht.advertise_endpoint =
        advertise_endpoint.unwrap_or_else(|| format!("http://{bind_addr}"));

    let node = VineyardNode::new(cfg)?;
    node.start_autonomous_crawler();
    if !bootstrap_peers.is_empty() {
        let count = node.dht().bootstrap(&bootstrap_peers).await;
        eprintln!("[vineyardd] bootstrapped against {count} peer responses");
    }

    let providers = node.list_providers();
    let dstats = node.dht_stats();
    eprintln!(
        "[vineyardd] listening on http://{bind_addr} (node_id={}, hosted_low_cost={}, auth_required={}, local_providers={}, lru_cap_gib={:.1}, crawl={})",
        &node.dht().node_id().to_hex()[..16],
        hosted_low_cost,
        auth_cfg.require_auth,
        providers.len(),
        dstats.index_byte_cap as f64 / (1024.0 * 1024.0 * 1024.0),
        node.crawler_stats().enabled,
    );

    let first_passkey = auth_cfg.passkeys.first().cloned();
    let allowed_origins = auth_cfg.allowed_origins.clone();
    let state = Arc::new(DaemonState {
        node: node.clone(),
        auth: Arc::new(AuthManager::new(auth_cfg)),
        rate_limiter: Arc::new(RateLimiter::new(rate_limit_per_min)),
        allowed_origins,
        hosted_low_cost,
    });

    // If `--connect <HUB_URL>` is set (e.g. `https://vineyard.grexie.com`), establish an outbound
    // reverse-link relay so private nodes behind NAT/Tailscale never need inbound ports exposed!
    if let Some(hub_url) = connect_hub {
        if let Some(pk) = first_passkey {
            let relay_node = node.clone();
            let relay_name = node_name.clone();
            tokio::spawn(async move {
                run_outbound_relay(hub_url, relay_name, pk, relay_node).await;
            });
        } else {
            eprintln!("[vineyardd] --connect requires --passkey <CRED_ID:PUBKEY_HEX>");
        }
    }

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
        (Method::POST, "/v1/crawl") => match read_json::<CrawlBody>(req).await {
            Ok(body) => {
                let mut opts = CrawlOptions::default();
                if let Some(mp) = body.max_pages {
                    opts.max_pages = mp;
                }
                if let Some(md) = body.max_depth {
                    opts.max_depth = md;
                }
                if state.hosted_low_cost {
                    opts.max_pages = opts.max_pages.clamp(1, 6);
                    opts.max_depth = opts.max_depth.clamp(0, 1);
                }
                match state.node.crawl_domain(&body.url, opts).await {
                    Ok(res) => json_response(StatusCode::OK, &res),
                    Err(e) => error_response(StatusCode::BAD_GATEWAY, &e.to_string()),
                }
            }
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
        (Method::GET, "/v1/crawler/stats") => {
            json_response(StatusCode::OK, &state.node.crawler_stats())
        }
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
           --connect <HUB_URL>             Connect outbound to vineyard.grexie.com (no inbound ports)\n\
           --name <NODE_NAME>              Node label advertised over --connect (default: machine hostname)\n\
           --data-dir <PATH>               Persistent LRU DHT index directory\n\
           --max-disk-percent <PCT>        Max % of hosting disk used by local LRU index (default: 10)\n\
           --crawl                         Enable polite autonomous background web crawler (default: on)\n\
           --no-crawl                      Disable autonomous background web crawling\n\
           --crawl-mbps <MBPS>             Background crawl bandwidth ceiling in Mbps (default: 4.0)\n\
           --crawl-monthly-gb <GB>         Monthly background crawl data cap in GiB (default: 648)\n\
           --allow-origin <ORIGIN>         Allow browser CORS origin (e.g. https://vineyard.grexie.com)\n\
         \n\
         LOCAL PLUGGABLE PROVIDERS (credentials stay strictly on this host):\n\
           TAVILY_API_KEY                  Enable Tavily local search provider\n\
           BRAVE_API_KEY                   Enable Brave Search local provider\n\
           EXA_API_KEY                     Enable Exa local search provider\n\
           SEARXNG_URL                     Enable self-hosted SearXNG provider\n\
         \n\
         BUILT-IN FREE COMMUNITY PROVIDERS (enabled by default alongside the Vineyard DHT):\n\
           wikipedia                       Wikimedia MediaWiki Search API (zero key)\n\
           yacy                            YaCy freeworld P2P DHT peers (override via YACY_URL / YACY_SEEDS)\n\
           commoncrawl                     Common Crawl CDX index + autonomous frontier seeding\n\
           VINEYARD_DISABLE_FREE_PROVIDERS=1  Disable built-in free community providers\n"
    );
}

fn default_machine_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim().trim_end_matches(".local");
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").arg("-s").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return s;
            }
        }
    }
    "vineyard-node".to_string()
}

struct HyperIo<S>(S);

/// Outbound RFC 6455 WebSocket reverse-link relay loop (`wss://<hub>/ws/node`).
///
/// Zero polling, zero idle Wasm fuel, zero idle `solid:db` RCU: `solid-daemon` holds the
/// WebSocket open in Rust/Tokio, answers Ping/Pong on the host, and wakes Wasm only when a
/// real search request or result frame is exchanged.
async fn run_outbound_relay(
    hub_url: String,
    node_name: String,
    passkey: PasskeyCredential,
    node: Arc<VineyardNode>,
) {
    let hub = hub_url.trim_end_matches('/').to_string();
    eprintln!("[vineyardd] outbound WebSocket relay enabled -> {hub}/ws/node (name='{node_name}')");

    loop {
        match run_ws_session(&hub, &node_name, &passkey, node.clone()).await {
            Ok(()) => eprintln!("[vineyardd] WebSocket relay closed; reconnecting in 3s..."),
            Err(e) => eprintln!("[vineyardd] WebSocket relay error: {e}; reconnecting in 4s..."),
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncRw for T {}

async fn run_ws_session(
    hub: &str,
    node_name: &str,
    passkey: &PasskeyCredential,
    node: Arc<VineyardNode>,
) -> anyhow::Result<()> {
    let ws_url = format!("{hub}/ws/node");
    let parsed = Url::parse(&ws_url)?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let is_tls = scheme == "https" || scheme == "wss";
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("missing host in --connect URL"))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .unwrap_or(if is_tls { 443 } else { 80 });
    let path = parsed.path().to_string();
    let host_hdr = if (is_tls && port == 443) || (!is_tls && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    let mut stream: Box<dyn AsyncRw> = if is_tls {
        let tls_cfg = relay_tls_config()?;
        let connector = TlsConnector::from(tls_cfg);
        let sni = rustls::pki_types::ServerName::try_from(host.clone())?;
        let tls = connector.connect(sni, tcp).await?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };

    // RFC 6455 HTTP/1.1 Upgrade handshake
    let key_bytes = &vineyard::core::NodeIdentity::generate().to_seed_bytes()[..16];
    let ws_key = B64_STD.encode(key_bytes);
    let handshake = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         User-Agent: vineyardd-ws/0.1\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes()).await?;
    stream.flush().await?;

    // Read HTTP response headers up to \r\n\r\n
    let mut resp_buf = Vec::with_capacity(512);
    let mut one = [0u8; 1];
    loop {
        stream.read_exact(&mut one).await?;
        resp_buf.push(one[0]);
        if resp_buf.len() >= 4 && &resp_buf[resp_buf.len() - 4..] == b"\r\n\r\n" {
            break;
        }
        if resp_buf.len() > 16 * 1024 {
            anyhow::bail!("WebSocket handshake response too large");
        }
    }
    let header_text = String::from_utf8_lossy(&resp_buf);
    if !header_text.starts_with("HTTP/1.1 101") {
        let first_line = header_text.lines().next().unwrap_or("");
        anyhow::bail!("WebSocket upgrade rejected: {first_line}");
    }

    // Send Passkey-bound `node_register` frame immediately
    let reg = json!({
        "type": "node_register",
        "name": node_name,
        "credential_id": passkey.credential_id,
        "public_key_hex": passkey.public_key_hex,
        "dht_stats": node.dht_stats(),
        "providers": node.list_providers(),
    });
    ws_write_frame(&mut stream, 0x1, &serde_json::to_vec(&reg)?).await?;

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (out_tx, mut out_rx) = mpsc::channel::<(u8, Vec<u8>)>(64);

    // Dedicated cancel-safe WebSocket writer task (handles outbound search/RPC frames + 25s Pings)
    let writer_handle = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
        ping_interval.tick().await;
        loop {
            tokio::select! {
                maybe_msg = out_rx.recv() => {
                    match maybe_msg {
                        Some((op, payload)) => {
                            if ws_write_frame(&mut writer, op, &payload).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                _ = ping_interval.tick() => {
                    // RFC 6455 Ping answered natively by solid-daemon host (0 Wasm fuel, 0 DB RCU!)
                    if ws_write_frame(&mut writer, 0x9, b"ping").await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    while let Some((opcode, payload)) = ws_read_frame(&mut reader).await? {
        match opcode {
            0x8 => {
                let _ = out_tx.send((0x8, Vec::new())).await;
                break;
            }
            0x9 => {
                let _ = out_tx.send((0xA, payload)).await;
            }
            0xA => {} // Pong
            0x1 => {
                let Ok(msg) = serde_json::from_slice::<Value>(&payload) else {
                    continue;
                };
                match msg["type"].as_str().unwrap_or("") {
                    "node_registered" => {
                        eprintln!(
                            "[vineyardd] WebSocket connected to {hub} as '{}' (zero-poll WSS active)",
                            msg["node_id"].as_str().unwrap_or(node_name)
                        );
                    }
                    "node_error" => {
                        writer_handle.abort();
                        anyhow::bail!(
                            "hub rejected node registration: {}",
                            msg["error"].as_str().unwrap_or("unknown")
                        );
                    }
                    "search_request" => {
                        let req_id = msg["req_id"].as_str().unwrap_or("").to_string();
                        let reply_conn = msg["reply_conn"].as_str().unwrap_or("").to_string();
                        let reply_key = msg["reply_key"].as_str().unwrap_or("").to_string();
                        let mcp_mode = msg["mcp_mode"].as_bool().unwrap_or(false);
                        let query = msg["query"].as_str().unwrap_or("").to_string();
                        let mut opts: SearchOptions =
                            serde_json::from_value(msg["options"].clone()).unwrap_or_default();
                        if mcp_mode {
                            opts.skip_favicons = true;
                        }
                        eprintln!("[vineyardd] WSS search {req_id} received (mcp_mode={mcp_mode})");
                        let n = node.clone();
                        let tx = out_tx.clone();
                                tokio::spawn(async move {
                                    let started = tokio::time::Instant::now();
                                    let (ev_tx, mut ev_rx) = mpsc::channel::<SearchEvent>(64);
                                    let stream_tx = tx.clone();
                                    let stream_req_id = req_id.clone();
                                    let stream_reply_conn = reply_conn.clone();
                                    let stream_reply_key = reply_key.clone();
                                    let fwd = tokio::spawn(async move {
                                        let mut streamed = 0usize;
                                        while let Some(ev) = ev_rx.recv().await {
                                            if let SearchEvent::Result { mut result } = ev {
                                                let seq = streamed;
                                                streamed += 1;
                                                if mcp_mode {
                                                    truncate_string_chars(&mut result.body_text, 12_000);
                                                    result.favicon_data_uri = None;
                                                }
                                                let item_frame = json!({
                                                    "type": "search_result",
                                                    "req_id": stream_req_id,
                                                    "seq": seq,
                                                    "reply_conn": stream_reply_conn,
                                                    "reply_key": stream_reply_key,
                                                    "result": result,
                                                });
                                                if let Ok(bytes) = serde_json::to_vec(&item_frame) {
                                                    let _ = stream_tx.send((0x1, bytes)).await;
                                                }
                                            }
                                        }
                                        streamed
                                    });
                                    match n.search_stream(&query, opts, ev_tx).await {
                                        Ok(mut resp) => {
                                            let count = fwd.await.unwrap_or(resp.results.len());
                                            // Share compact public DHT records (NEVER the query!)
                                            // for verified public pages published to the DHT (bounded so
                                            // `search_complete` stays lean for Wasm fuel limits).
                                            let dht_sync: Vec<Value> = if resp.privacy_class.allows_dht_publish() {
                                                resp.results
                                                    .iter()
                                                    .filter(|r| r.published_to_dht)
                                                    .take(6)
                                                    .map(|r| {
                                                        let terms: Vec<String> = vineyard::core::extract_terms(
                                                            &format!("{} {}", r.title, r.excerpt),
                                                            16,
                                                        )
                                                        .into_iter()
                                                        .map(|(t, _)| t)
                                                        .collect();
                                                        let small_fav = r
                                                            .favicon_data_uri
                                                            .as_deref()
                                                            .filter(|s| s.len() <= 8 * 1024);
                                                        json!({
                                                            "url": r.final_url,
                                                            "title": r.title,
                                                            "excerpt": r.excerpt,
                                                            "content_hash": r.content_hash,
                                                            "language": r.language,
                                                            "terms": terms,
                                                            "indexed_at": r.indexed_at,
                                                            "favicon_data_uri": small_fav,
                                                        })
                                                    })
                                                    .collect()
                                            } else {
                                                Vec::new()
                                            };
                                            let total_results = resp.results.len();
                                            let ordered_urls: Vec<String> = resp
                                                .results
                                                .iter()
                                                .map(|r| r.final_url.clone())
                                                .collect();
                                            // Keep `search_complete` strictly under Wasm fuel/memory limits:
                                            // - For MCP (`mcp_mode=true`): include the complete merged, score-sorted
                                            //   `results` array capped to ~48 KiB total (favicons already stripped).
                                            // - For Browser (`mcp_mode=false`): every result with full `body_text`
                                            //   and favicon was already streamed in `search_result` frames above, so
                                            //   send `ordered_urls` + `total_results` (avoiding a ~300 KiB duplicate frame!).
                                            let complete_results = if mcp_mode {
                                                cap_results_for_rpc(&mut resp.results);
                                                resp.results
                                            } else {
                                                Vec::new()
                                            };
                                            let done_frame = json!({
                                                "type": "search_complete",
                                                "req_id": req_id,
                                                "reply_conn": reply_conn,
                                                "reply_key": reply_key,
                                                "ok": true,
                                                "total_results": total_results,
                                                "ordered_urls": ordered_urls,
                                                "dht_stats": n.dht_stats(),
                                                "dht_sync": dht_sync,
                                                "response": {
                                                    "query": resp.query,
                                                    "privacy_class": resp.privacy_class,
                                                    "privacy_reasons": resp.privacy_reasons,
                                                    "used_dht": resp.used_dht,
                                                    "used_provider": resp.used_provider,
                                                    "used_providers": resp.used_providers,
                                                    "dht_candidate_count": resp.dht_candidate_count,
                                                    "published_count": resp.published_count,
                                                    "results": complete_results,
                                                }
                                            });
                                            eprintln!(
                                                "[vineyardd] WSS search {req_id} done in {}ms ({count}/{total_results} results, providers={:?}, published={})",
                                                started.elapsed().as_millis(),
                                                resp.used_providers,
                                                resp.published_count
                                            );
                                            if let Ok(bytes) = serde_json::to_vec(&done_frame) {
                                                let _ = tx.send((0x1, bytes)).await;
                                            }
                                        }
                                        Err(e) => {
                                            let _ = fwd.await;
                                            eprintln!("[vineyardd] WSS search {req_id} failed: {e}");
                                            let err_frame = json!({
                                                "type": "search_complete",
                                                "req_id": req_id,
                                                "reply_conn": reply_conn,
                                                "reply_key": reply_key,
                                                "ok": false,
                                                "error": e.to_string(),
                                            });
                                            if let Ok(bytes) = serde_json::to_vec(&err_frame) {
                                                let _ = tx.send((0x1, bytes)).await;
                                            }
                                        }
                                    }
                                });
                            }
                            "rpc_request" => {
                                let req_id = msg["req_id"].as_str().unwrap_or("").to_string();
                                let op = msg["op"].as_str().unwrap_or("").to_string();
                                let payload = msg["payload"].clone();
                                let n = node.clone();
                                let tx = out_tx.clone();
                                tokio::spawn(async move {
                                    let started = tokio::time::Instant::now();
                                    let res: std::result::Result<Value, String> = match op.as_str() {
                                        "search" => {
                                            let q = payload["query"].as_str().unwrap_or("");
                                            let opts: SearchOptions =
                                                serde_json::from_value(payload["options"].clone())
                                                    .unwrap_or_default();
                                            n.search(q, opts)
                                                .await
                                                .map(|mut r| {
                                                    cap_results_for_rpc(&mut r.results);
                                                    serde_json::to_value(r).unwrap_or(Value::Null)
                                                })
                                                .map_err(|e| e.to_string())
                                        }
                                        "crawl" => {
                                            let target = payload["url"]
                                                .as_str()
                                                .or_else(|| payload["domain"].as_str())
                                                .unwrap_or("");
                                            let opts = CrawlOptions {
                                                max_pages: payload["max_pages"]
                                                    .as_u64()
                                                    .map(|v| v as usize)
                                                    .unwrap_or(12),
                                                max_depth: payload["max_depth"]
                                                    .as_u64()
                                                    .map(|v| v as usize)
                                                    .unwrap_or(2),
                                            };
                                            n.crawl_domain(target, opts)
                                                .await
                                                .map(|mut r| {
                                                    cap_results_for_rpc(&mut r.pages);
                                                    serde_json::to_value(r).unwrap_or(Value::Null)
                                                })
                                                .map_err(|e| e.to_string())
                                        }
                                        "verify_url" => {
                                            let url = payload["url"].as_str().unwrap_or("");
                                            let hash = payload["expected_content_hash"].as_str();
                                            n.verify_url(url, hash)
                                                .await
                                                .map(|mut r| {
                                                    truncate_string_chars(&mut r.body_text, 65_536);
                                                    serde_json::to_value(r).unwrap_or(Value::Null)
                                                })
                                                .map_err(|e| e.to_string())
                                        }
                                        "publish_url" => {
                                            let url = payload["url"].as_str().unwrap_or("");
                                            n.publish_url(url)
                                                .await
                                                .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                                                .map_err(|e| e.to_string())
                                        }
                                        "dht_stats" => {
                                            let mut stats_val =
                                                serde_json::to_value(n.dht_stats()).unwrap_or(Value::Null);
                                            if let Some(obj) = stats_val.as_object_mut() {
                                                obj.insert(
                                                    "crawler".into(),
                                                    serde_json::to_value(n.crawler_stats())
                                                        .unwrap_or(Value::Null),
                                                );
                                            }
                                            Ok(stats_val)
                                        }
                                        other => Err(format!("unknown rpc op '{other}'")),
                                    };
                                    let frame = match res {
                                        Ok(val) => {
                                            eprintln!(
                                                "[vineyardd] MCP rpc '{op}' {req_id} ok in {}ms",
                                                started.elapsed().as_millis()
                                            );
                                            json!({
                                                "type": "rpc_reply",
                                                "req_id": req_id,
                                                "final": true,
                                                "ok": true,
                                                "response": val,
                                            })
                                        }
                                        Err(err) => {
                                            eprintln!("[vineyardd] MCP rpc '{op}' {req_id} err: {err}");
                                            json!({
                                                "type": "rpc_reply",
                                                "req_id": req_id,
                                                "final": true,
                                                "ok": false,
                                                "error": err,
                                            })
                                        }
                                    };
                                    if let Ok(bytes) = serde_json::to_vec(&frame) {
                                        let _ = tx.send((0x1, bytes)).await;
                                    }
                                });
                            }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    writer_handle.abort();
    Ok(())
}

/// Write a masked RFC 6455 client WebSocket frame.
async fn ws_write_frame<S: AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0f)); // FIN=1
    let len = payload.len();
    if len <= 125 {
        header.push(0x80 | (len as u8));
    } else if len <= 65_535 {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask_seed = vineyard::core::NodeIdentity::generate().to_seed_bytes();
    let mask = [mask_seed[0], mask_seed[1], mask_seed[2], mask_seed[3]];
    header.extend_from_slice(&mask);
    stream.write_all(&header).await?;

    let mut masked = payload.to_vec();
    for (i, b) in masked.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    stream.write_all(&masked).await?;
    stream.flush().await?;
    Ok(())
}

/// Read an RFC 6455 WebSocket frame (reassembling fragmented continuation frames if any).
async fn ws_read_frame<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
) -> anyhow::Result<Option<(u8, Vec<u8>)>> {
    let mut msg_opcode = 0u8;
    let mut acc = Vec::new();
    loop {
        let mut h2 = [0u8; 2];
        match stream.read_exact(&mut h2).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let fin = (h2[0] & 0x80) != 0;
        let opcode = h2[0] & 0x0f;
        let masked = (h2[1] & 0x80) != 0;
        let mut len = (h2[1] & 0x7f) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await?;
            len = u16::from_be_bytes(ext) as usize;
        } else if len == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await?;
            len = u64::from_be_bytes(ext) as usize;
        }
        if len > 8 * 1024 * 1024 {
            anyhow::bail!("incoming WebSocket frame exceeded 8 MiB");
        }
        let mask = if masked {
            let mut m = [0u8; 4];
            stream.read_exact(&mut m).await?;
            Some(m)
        } else {
            None
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).await?;
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
        }
        if opcode >= 0x8 {
            // Control frame (Close/Ping/Pong)
            return Ok(Some((opcode, payload)));
        }
        if opcode != 0 {
            msg_opcode = opcode;
        }
        acc.extend_from_slice(&payload);
        if fin {
            return Ok(Some((msg_opcode, acc)));
        }
    }
}

fn relay_tls_config() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    static CFG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let res = CFG.get_or_init(|| {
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
    res.clone().map_err(|e| anyhow::anyhow!(e))
}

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

/// Keep rich verified `body_text` on every MCP RPC result while staying lean for Wasm JSON
/// serialization fuel budgets and LLM context windows (strips base64 favicons on text-only MCP).
fn cap_results_for_rpc(results: &mut [vineyard::core::VerifiedResult]) {
    if results.is_empty() {
        return;
    }
    let max_chars = (48_000 / results.len()).min(10_000);
    for r in results.iter_mut() {
        truncate_string_chars(&mut r.body_text, max_chars);
        r.favicon_data_uri = None;
    }
}

fn truncate_string_chars(s: &mut String, max_chars: usize) {
    if let Some((byte_idx, _)) = s.char_indices().nth(max_chars) {
        s.truncate(byte_idx);
    }
}
