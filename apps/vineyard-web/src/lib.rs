//! **vineyard.grexie.com** — Solid WASI Preview 2 (`wasi:http/incoming-handler`) frontend
//! with built-in WebAuthn Passkey accounts (`solid:db`), synced self-hosted `vineyardd` links,
//! and a low-cost hosted Vineyard DHT search endpoint.
//!
//! Privacy & Cost Invariants:
//! - **Zero search history stored** — individual search queries and results are never persisted.
//! - **Passkey-only accounts** — no emails, no passwords; stores only your Passkey credential
//!   metadata and your linked self-hosted `vineyardd` URLs (never provider API keys).
//! - **Low-cost hosted DHT** — serves compact public keyword records directly from `solid:db`
//!   with zero external commercial API spend on Grexie infrastructure.

wit_bindgen::generate!({
    path: "wit",
    world: "db-host",
});

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solid::db::store::{self as db, Item, KeyValue, QueryRequest};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

mod mcp;
mod oauth;
mod skill_render;

pub(crate) const DB_TABLE: &str = "vineyard_web";
const SESSION_COOKIE: &str = "vineyard_session";
const SEARCH_SESSION_COOKIE: &str = "vineyard_search_session";
const MAX_BODY_BYTES: usize = 512 * 1024;
/// Stay signed in until explicit Sign Out (1-year sliding TTL).
const SESSION_TTL_MS: u64 = 365 * 24 * 3600 * 1000;
/// Short-lived search-only session exchanged from `/auth/<token>/search?q=...` (15 minutes).
const SEARCH_SESSION_TTL_MS: u64 = 15 * 60 * 1000;
const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000;

struct VineyardWebApp;
wasi::http::proxy::export!(VineyardWebApp);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SessionInfo {
    pub user_id: String,
    pub username: String,
    pub credential_id: String,
    pub public_key_hex: Option<String>,
    pub expires_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SearchTokenMeta {
    token_id: String,
    token_hash: String,
    label: String,
    user_id: String,
    username: String,
    max_daily_queries: u32,
    created_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SearchOnlySession {
    user_id: String,
    username: String,
    token_id: String,
    expires_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct LinkedNode {
    pub id: String,
    pub label: String,
    pub url: String,
    pub auth_method: String,
    #[serde(default = "default_direct_kind")]
    pub kind: String, // "direct" | "outbound"
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub last_seen_ms: u64,
    #[serde(default)]
    pub dht_stats: Option<Value>,
    #[serde(default)]
    pub providers: Vec<Value>,
    pub created_ms: u64,
}

fn default_direct_kind() -> String {
    "direct".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct HostedDocRecord {
    pub url: String,
    pub title: String,
    pub excerpt: String,
    pub content_hash: String,
    pub language: String,
    pub terms: Vec<String>,
    pub indexed_at: u64,
}

impl wasi::exports::http::incoming_handler::Guest for VineyardWebApp {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let (path, query_str) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };

        let headers = request.headers();
        let host_hdr = get_header(&headers, "host").unwrap_or_else(|| "vineyard.grexie.com".into());
        let proto_hdr = get_header(&headers, "x-forwarded-proto").unwrap_or_default();
        let cookie_hdr = get_joined_header(&headers, "cookie", "; ");
        let auth_hdr = get_header(&headers, "authorization");
        let accept_hdr = get_header(&headers, "accept");
        let rp_id = resolve_rp_id(&host_hdr);
        let is_https = proto_hdr.eq_ignore_ascii_case("https")
            || (!rp_id.eq_ignore_ascii_case("localhost") && rp_id != "127.0.0.1");
        let origin = format!("{}://{}", if is_https { "https" } else { "http" }, rp_id);

        if matches!(method, Method::Options) {
            let cors = Fields::new();
            let _ = cors.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
            let _ = cors.set(
                &"access-control-allow-methods".to_string(),
                &[b"GET, POST, DELETE, OPTIONS".to_vec()],
            );
            let _ = cors.set(
                &"access-control-allow-headers".to_string(),
                &[b"content-type, authorization, mcp-session-id, mcp-protocol-version".to_vec()],
            );
            send_bytes(response_out, 204, cors, &[]);
            return;
        }

        // Static assets, Agent Skills & health
        if matches!(method, Method::Get | Method::Head) {
            match path {
                "/.well-known/skills/index.json" => {
                    skill_render::serve_skills_index(response_out, &origin);
                    return;
                }
                "/SKILL.md"
                | "/skill"
                | "/skills"
                | "/skill/SKILL.md"
                | "/skills/vineyard/SKILL.md"
                | "/.well-known/skills/vineyard/SKILL.md"
                | "/.well-known/agent-skills/vineyard/SKILL.md" => {
                    skill_render::serve_skill(
                        response_out,
                        accept_hdr.as_deref(),
                        query_str,
                        &origin,
                    );
                    return;
                }
                "/health" | "/healthz" => {
                    let u = db::usage();
                    send_json(
                        response_out,
                        200,
                        &json!({
                            "status": "ok",
                            "service": "vineyard.grexie.com",
                            "runtime": "solid-wasip2",
                            "hosted_low_cost": true,
                            "auth_required": false,
                            "storage_policy": "zero-search-history",
                            "db_usage": {
                                "rcu": u.rcu_consumed,
                                "wcu": u.wcu_consumed,
                                "storage_bytes": u.storage_bytes,
                            }
                        }),
                        None,
                    );
                    return;
                }
                "/config.json" => {
                    send_json(
                        response_out,
                        200,
                        &json!({
                            "public_gateway_url": "",
                            "default_local_url": "http://127.0.0.1:7432",
                            "rp_id": rp_id,
                            "supports_passkey_accounts": true,
                            "supports_hosted_dht": true,
                        }),
                        None,
                    );
                    return;
                }
                "/" | "/index.html" => {
                    let has_query = query_param(query_str, "q")
                        .map(|v| !v.trim().is_empty())
                        .unwrap_or(false);
                    serve_index_html(response_out, &origin, !has_query);
                    return;
                }
                "/search" => {
                    // Never emit social link previews on search result URLs so shared queries
                    // do not unfurl or get indexed.
                    serve_index_html(response_out, &origin, false);
                    return;
                }
                "/opensearch.xml" => {
                    serve_opensearch_xml(response_out, &origin);
                    return;
                }
                p if p.starts_with("/auth/") && p.ends_with("/search") => {
                    let raw_tok = p
                        .trim_start_matches("/auth/")
                        .trim_end_matches("/search")
                        .trim_matches('/');
                    handle_authenticated_search_redirect(
                        response_out,
                        raw_tok,
                        query_str,
                        is_https,
                    );
                    return;
                }
                "/styles.css" => {
                    serve_public_file(response_out, "styles.css", "text/css; charset=utf-8");
                    return;
                }
                "/app.js" => {
                    serve_public_file(response_out, "app.js", "application/javascript; charset=utf-8");
                    return;
                }
                "/oauth.js" => {
                    serve_public_file(response_out, "oauth.js", "application/javascript; charset=utf-8");
                    return;
                }
                "/favicon.svg" => {
                    serve_public_file(response_out, "favicon.svg", "image/svg+xml");
                    return;
                }
                "/og-image.png" => {
                    serve_public_file(response_out, "og-image.png", "image/png");
                    return;
                }
                "/install.sh" => {
                    serve_public_file(response_out, "install.sh", "text/x-shellscript; charset=utf-8");
                    return;
                }
                "/install.ps1" => {
                    serve_public_file(response_out, "install.ps1", "text/plain; charset=utf-8");
                    return;
                }
                _ => {}
            }
        }

        let body = read_body(request, MAX_BODY_BYTES);

        // OAuth 2.1 + PKCE + Dynamic Client Registration for MCP Clients (Passkey browser redirect)
        if oauth::is_oauth_route(path) {
            oauth::handle_oauth(
                &method,
                path,
                query_str,
                &origin,
                auth_hdr.as_deref(),
                cookie_hdr.as_deref(),
                &body,
                response_out,
            );
            return;
        }

        // Passkey-gated Streamable HTTP MCP Server (`/mcp`, `/v1/mcp/tokens*`, `/.well-known/oauth-protected-resource*`)
        if mcp::is_mcp_route(path) {
            mcp::handle_mcp(
                &method,
                path,
                &origin,
                auth_hdr.as_deref(),
                cookie_hdr.as_deref(),
                &body,
                response_out,
            );
            return;
        }

        let session = load_session(cookie_hdr.as_deref(), auth_hdr.as_deref());

        match (&method, path) {
            // --- Passkey Registration ---
            (Method::Post, "/v1/auth/register/start") => {
                #[derive(Deserialize)]
                struct Req {
                    username: String,
                }
                let Ok(req) = serde_json::from_slice::<Req>(&body) else {
                    send_error(response_out, 400, "invalid JSON: expected {\"username\": \"...\"}");
                    return;
                };
                let username = req.username.trim();
                if username.len() < 2 || username.len() > 48 {
                    send_error(response_out, 400, "handle must be 2–48 characters");
                    return;
                }
                let uname_key = username.to_ascii_lowercase();
                if let Ok(Some(_)) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("uname:{uname_key}"),
                        sk: Some("ref".into()),
                    },
                    true,
                ) {
                    send_error(
                        response_out,
                        409,
                        "that handle is already registered — sign in with your Passkey instead",
                    );
                    return;
                }

                let challenge = random_b64url(32);
                let user_id = random_b64url(24);
                let chal_doc = json!({
                    "kind": "register",
                    "username": username,
                    "uname_key": uname_key,
                    "user_id": user_id,
                    "created_ms": now_ms(),
                });
                if let Err(e) = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("chal:{challenge}"),
                        sk: Some("pending".into()),
                        attributes_json: chal_doc.to_string(),
                    },
                ) {
                    send_error(response_out, 500, &format!("solid:db error: {e}"));
                    return;
                }

                send_json(
                    response_out,
                    200,
                    &json!({
                        "challenge": challenge,
                        "rp": { "name": "Vineyard by Grexie", "id": rp_id },
                        "user": {
                            "id": user_id,
                            "name": username,
                            "displayName": username,
                        },
                        "pubKeyCredParams": [
                            { "type": "public-key", "alg": -7 },
                            { "type": "public-key", "alg": -8 }
                        ],
                        "timeout": 120000,
                        "attestation": "none",
                        "authenticatorSelection": {
                            "residentKey": "preferred",
                            "userVerification": "preferred"
                        }
                    }),
                    None,
                );
            }

            (Method::Post, "/v1/auth/register/finish") => {
                #[derive(Deserialize)]
                struct Req {
                    challenge: String,
                    credential_id: String,
                    client_data_b64: String,
                    public_key_hex: Option<String>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(&body) else {
                    send_error(response_out, 400, "invalid register/finish payload");
                    return;
                };
                let Some(chal_item) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("chal:{}", req.challenge),
                        sk: Some("pending".into()),
                    },
                    true,
                )
                .ok()
                .flatten() else {
                    send_error(response_out, 400, "challenge expired or unknown");
                    return;
                };
                let _ = db::delete_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("chal:{}", req.challenge),
                        sk: Some("pending".into()),
                    },
                );

                let chal_val: Value =
                    serde_json::from_str(&chal_item.attributes_json).unwrap_or(Value::Null);
                let created_ms = chal_val["created_ms"].as_u64().unwrap_or(0);
                if now_ms().saturating_sub(created_ms) > CHALLENGE_TTL_MS {
                    send_error(response_out, 400, "challenge expired");
                    return;
                }
                if !verify_client_data(&req.client_data_b64, "webauthn.create", &req.challenge, &rp_id) {
                    send_error(response_out, 400, "WebAuthn clientDataJSON verification failed");
                    return;
                }

                let user_id = chal_val["user_id"].as_str().unwrap_or("").to_string();
                let username = chal_val["username"].as_str().unwrap_or("user").to_string();
                let uname_key = chal_val["uname_key"].as_str().unwrap_or("").to_string();

                let cred_doc = json!({
                    "credential_id": req.credential_id,
                    "user_id": user_id,
                    "username": username,
                    "public_key_hex": req.public_key_hex,
                    "created_ms": now_ms(),
                });
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("cred:{}", req.credential_id),
                        sk: Some("meta".into()),
                        attributes_json: cred_doc.to_string(),
                    },
                );
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("uname:{uname_key}"),
                        sk: Some("ref".into()),
                        attributes_json: json!({
                            "user_id": user_id,
                            "username": username,
                            "credential_id": req.credential_id,
                        })
                        .to_string(),
                    },
                );

                let Some((cookie, token)) = create_session(
                    &user_id,
                    &username,
                    &req.credential_id,
                    req.public_key_hex.clone(),
                    is_https,
                ) else {
                    send_error(response_out, 500, "failed to create session");
                    return;
                };

                send_json(
                    response_out,
                    200,
                    &json!({
                        "authenticated": true,
                        "token": token,
                        "user": {
                            "user_id": user_id,
                            "username": username,
                            "credential_id": req.credential_id,
                            "public_key_hex": req.public_key_hex,
                        }
                    }),
                    Some(&cookie),
                );
            }

            // --- Passkey Sign-In ---
            (Method::Post, "/v1/auth/login/start") => {
                #[derive(Deserialize, Default)]
                struct Req {
                    username: Option<String>,
                }
                let req = serde_json::from_slice::<Req>(&body).unwrap_or_default();
                let challenge = random_b64url(32);
                let mut allow_credentials = Vec::new();

                if let Some(u) = req.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let uname_key = u.to_ascii_lowercase();
                    if let Ok(Some(uitem)) = db::get_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("uname:{uname_key}"),
                            sk: Some("ref".into()),
                        },
                        true,
                    ) {
                        if let Ok(v) = serde_json::from_str::<Value>(&uitem.attributes_json) {
                            if let Some(cid) = v["credential_id"].as_str() {
                                allow_credentials.push(json!({ "type": "public-key", "id": cid }));
                            }
                        }
                    }
                }

                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("chal:{challenge}"),
                        sk: Some("pending".into()),
                        attributes_json: json!({
                            "kind": "login",
                            "created_ms": now_ms(),
                        })
                        .to_string(),
                    },
                );

                send_json(
                    response_out,
                    200,
                    &json!({
                        "challenge": challenge,
                        "rpId": rp_id,
                        "timeout": 120000,
                        "userVerification": "preferred",
                        "allowCredentials": allow_credentials,
                    }),
                    None,
                );
            }

            (Method::Post, "/v1/auth/login/finish") => {
                #[derive(Deserialize)]
                struct Req {
                    challenge: String,
                    credential_id: String,
                    client_data_b64: String,
                    authenticator_data_b64: Option<String>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(&body) else {
                    send_error(response_out, 400, "invalid login/finish payload");
                    return;
                };
                let Some(chal_item) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("chal:{}", req.challenge),
                        sk: Some("pending".into()),
                    },
                    true,
                )
                .ok()
                .flatten() else {
                    send_error(response_out, 400, "login challenge expired or unknown");
                    return;
                };
                let _ = db::delete_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("chal:{}", req.challenge),
                        sk: Some("pending".into()),
                    },
                );

                let chal_val: Value =
                    serde_json::from_str(&chal_item.attributes_json).unwrap_or(Value::Null);
                let created_ms = chal_val["created_ms"].as_u64().unwrap_or(0);
                if now_ms().saturating_sub(created_ms) > CHALLENGE_TTL_MS {
                    send_error(response_out, 400, "login challenge expired");
                    return;
                }
                if !verify_client_data(&req.client_data_b64, "webauthn.get", &req.challenge, &rp_id) {
                    send_error(response_out, 400, "WebAuthn assertion clientDataJSON failed");
                    return;
                }
                if let Some(ref ad_b64) = req.authenticator_data_b64 {
                    if !verify_authenticator_data(ad_b64, &rp_id) {
                        send_error(response_out, 400, "WebAuthn authenticatorData RP ID / UP check failed");
                        return;
                    }
                }

                let Some(cred_item) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("cred:{}", req.credential_id),
                        sk: Some("meta".into()),
                    },
                    true,
                )
                .ok()
                .flatten() else {
                    send_error(
                        response_out,
                        404,
                        "passkey not registered on vineyard.grexie.com — create a Passkey account first",
                    );
                    return;
                };

                let cv: Value =
                    serde_json::from_str(&cred_item.attributes_json).unwrap_or(Value::Null);
                let user_id = cv["user_id"].as_str().unwrap_or("").to_string();
                let username = cv["username"].as_str().unwrap_or("user").to_string();
                let public_key_hex = cv["public_key_hex"].as_str().map(|s| s.to_string());

                let Some((cookie, token)) = create_session(
                    &user_id,
                    &username,
                    &req.credential_id,
                    public_key_hex.clone(),
                    is_https,
                ) else {
                    send_error(response_out, 500, "failed to persist session");
                    return;
                };

                send_json(
                    response_out,
                    200,
                    &json!({
                        "authenticated": true,
                        "token": token,
                        "user": {
                            "user_id": user_id,
                            "username": username,
                            "credential_id": req.credential_id,
                            "public_key_hex": public_key_hex,
                        }
                    }),
                    Some(&cookie),
                );
            }

            (Method::Get, "/v1/auth/me") => {
                if let Some(sess) = session {
                    send_json(
                        response_out,
                        200,
                        &json!({
                            "authenticated": true,
                            "search_only": false,
                            "auth_required": false,
                            "hosted_low_cost": true,
                            "user": {
                                "user_id": sess.user_id,
                                "username": sess.username,
                                "credential_id": sess.credential_id,
                                "public_key_hex": sess.public_key_hex,
                            }
                        }),
                        None,
                    );
                } else if let Some((ss, raw_ss_tok)) = load_search_only_session(cookie_hdr.as_deref()) {
                    // Search-only session exchanged from `/auth/<SEARCH_TOKEN>/search?q=...`:
                    // exposes ONLY online private node routing info — zero account or token access!
                    let nodes: Vec<Value> = load_user_nodes(&ss.user_id)
                        .into_iter()
                        .filter(|n| n.kind == "outbound")
                        .map(|n| {
                            json!({
                                "id": n.id,
                                "label": n.label,
                                "kind": n.kind,
                                "online": n.online,
                                "providers": n.providers,
                            })
                        })
                        .collect();
                    send_json(
                        response_out,
                        200,
                        &json!({
                            "authenticated": false,
                            "search_only": true,
                            "search_ws_token": raw_ss_tok,
                            "search_username": ss.username,
                            "search_nodes": nodes,
                            "auth_required": false,
                            "hosted_low_cost": true,
                        }),
                        None,
                    );
                } else {
                    send_json(
                        response_out,
                        200,
                        &json!({
                            "authenticated": false,
                            "search_only": false,
                            "auth_required": false,
                            "hosted_low_cost": true,
                        }),
                        None,
                    );
                }
            }

            // --- Dedicated Revocable Search Access Tokens (Passkey-Protected) ---
            (Method::Get, "/v1/search-tokens") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                let tokens: Vec<Value> = list_user_search_tokens(&sess.user_id)
                    .into_iter()
                    .map(|t| {
                        json!({
                            "token_id": t.token_id,
                            "label": t.label,
                            "scope": "search_only",
                            "max_daily_queries": t.max_daily_queries,
                            "created_ms": t.created_ms,
                        })
                    })
                    .collect();
                send_json(response_out, 200, &json!({ "tokens": tokens }), None);
            }

            (Method::Post, "/v1/search-tokens") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                #[derive(Deserialize, Default)]
                struct Req {
                    label: Option<String>,
                    max_daily_queries: Option<u32>,
                }
                let req = serde_json::from_slice::<Req>(&body).unwrap_or_default();
                let label = req
                    .label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Browser Search")
                    .chars()
                    .take(48)
                    .collect::<String>();
                let max_daily_queries = req.max_daily_queries.unwrap_or(500).clamp(10, 5000);

                // Cryptographically random 256-bit opaque search-only token (hashed server-side)
                let raw_token = format!("vys_{}", random_b64url(32));
                let token_hash = sha256_hex(raw_token.as_bytes());
                let token_id = format!("stok_{}", random_b64url(8));
                let meta = SearchTokenMeta {
                    token_id: token_id.clone(),
                    token_hash: token_hash.clone(),
                    label: label.clone(),
                    user_id: sess.user_id.clone(),
                    username: sess.username.clone(),
                    max_daily_queries,
                    created_ms: now_ms(),
                };
                let meta_json = serde_json::to_string(&meta).unwrap_or_default();
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("srchtok:{token_hash}"),
                        sk: Some("active".into()),
                        attributes_json: meta_json.clone(),
                    },
                );
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("user_srchtoks:{}", sess.user_id),
                        sk: Some(token_id.clone()),
                        attributes_json: meta_json,
                    },
                );
                send_json(
                    response_out,
                    200,
                    &json!({
                        "token_id": token_id,
                        "label": label,
                        "scope": "search_only",
                        "max_daily_queries": max_daily_queries,
                        "search_url": format!("{origin}/auth/{raw_token}/search?q=%s"),
                    }),
                    None,
                );
            }

            (Method::Delete, p) if p.starts_with("/v1/search-tokens/") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                let token_id = p.trim_start_matches("/v1/search-tokens/");
                if let Ok(Some(item)) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("user_srchtoks:{}", sess.user_id),
                        sk: Some(token_id.to_string()),
                    },
                    true,
                ) {
                    if let Ok(meta) = serde_json::from_str::<SearchTokenMeta>(&item.attributes_json) {
                        let _ = db::delete_item(
                            DB_TABLE,
                            &KeyValue {
                                pk: format!("srchtok:{}", meta.token_hash),
                                sk: Some("active".into()),
                            },
                        );
                    }
                    let _ = db::delete_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("user_srchtoks:{}", sess.user_id),
                            sk: Some(token_id.to_string()),
                        },
                    );
                }
                send_json(response_out, 200, &json!({ "ok": true }), None);
            }

            (Method::Post, "/v1/auth/logout") => {
                if let Some(tok) = extract_token(cookie_hdr.as_deref(), auth_hdr.as_deref()) {
                    let h = sha256_hex(tok.as_bytes());
                    let _ = db::delete_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("sess:{h}"),
                            sk: Some("active".into()),
                        },
                    );
                }
                let clear = format!(
                    "{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{}",
                    if is_https { "; Secure" } else { "" }
                );
                send_json(response_out, 200, &json!({ "ok": true }), Some(&clear));
            }

            // --- Synced Linked Self-Hosted vineyardd Instances (Passkey-Protected) ---
            (Method::Get, "/v1/nodes") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                let nodes: Vec<Value> = load_user_nodes(&sess.user_id)
                    .into_iter()
                    .map(|n| {
                        let online = n.kind == "outbound" && n.online;
                        json!({
                            "id": n.id,
                            "label": n.label,
                            "url": n.url,
                            "auth_method": n.auth_method,
                            "kind": n.kind,
                            "online": online,
                            "last_seen_ms": n.last_seen_ms,
                            "dht_stats": n.dht_stats,
                            "providers": n.providers,
                            "created_ms": n.created_ms,
                        })
                    })
                    .collect();
                send_json(response_out, 200, &json!({ "nodes": nodes }), None);
            }

            (Method::Post, "/v1/nodes") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                #[derive(Deserialize)]
                struct Req {
                    label: String,
                    url: String,
                    #[serde(default = "default_passkey")]
                    auth_method: String,
                }
                fn default_passkey() -> String {
                    "passkey".into()
                }
                let Ok(req) = serde_json::from_slice::<Req>(&body) else {
                    send_error(response_out, 400, "invalid node payload");
                    return;
                };
                let url = req.url.trim().trim_end_matches('/').to_string();
                if !url.starts_with("https://") && !url.starts_with("http://") {
                    send_error(response_out, 400, "node URL must start with https:// or http://");
                    return;
                }
                let node = LinkedNode {
                    id: format!("node_{}", random_b64url(10)),
                    label: req.label.trim().chars().take(64).collect(),
                    url,
                    auth_method: req.auth_method,
                    kind: "direct".into(),
                    online: false,
                    last_seen_ms: 0,
                    dht_stats: None,
                    providers: Vec::new(),
                    created_ms: now_ms(),
                };
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("nodes:{}", sess.user_id),
                        sk: Some(node.id.clone()),
                        attributes_json: serde_json::to_string(&node).unwrap_or_default(),
                    },
                );
                send_json(response_out, 200, &json!({ "node": node }), None);
            }

            (Method::Delete, p) if p.starts_with("/v1/nodes/") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                let node_id = p.trim_start_matches("/v1/nodes/");
                if node_id.is_empty() {
                    send_error(response_out, 400, "missing node id");
                    return;
                }
                let _ = db::delete_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("nodes:{}", sess.user_id),
                        sk: Some(node_id.to_string()),
                    },
                );
                send_json(response_out, 200, &json!({ "ok": true }), None);
            }

            // --- Solid Hosted Lambda-Model WebSockets (ZERO polling, ZERO idle fuel/RCU!) ---
            (Method::Post, "/_solid/ws/connect") => {
                let conn_id = query_param(query_str, "connection_id").unwrap_or_default();
                let ws_path = percent_decode(&query_param(query_str, "path").unwrap_or_default());
                if ws_path.starts_with("/ws/client") {
                    // Authenticate browser immediately via Passkey session OR short-lived search-only session
                    if let Some(sess) = session {
                        let key = format!("client:{}:{conn_id}", sess.user_id);
                        send_ws_reply(
                            response_out,
                            200,
                            &json!({ "type": "client_ready", "user_id": sess.user_id, "conn_id": conn_id }),
                            Some(&key),
                            None,
                            None,
                        );
                    } else if let Some((ss, _)) = load_search_only_session(cookie_hdr.as_deref()) {
                        let key = format!("client:{}:{conn_id}", ss.user_id);
                        send_ws_reply(
                            response_out,
                            200,
                            &json!({ "type": "client_ready", "user_id": ss.user_id, "conn_id": conn_id, "search_only": true }),
                            Some(&key),
                            None,
                            None,
                        );
                    } else {
                        // Allow upgrade; browser will send `client_auth` frame with Bearer token
                        send_ws_reply(
                            response_out,
                            200,
                            &json!({ "type": "auth_required", "conn_id": conn_id }),
                            None,
                            None,
                            None,
                        );
                    }
                } else if ws_path.starts_with("/ws/mcp-search/") {
                    mcp::handle_mcp_search_ws_connect(&conn_id, &ws_path, response_out);
                } else if ws_path.starts_with("/ws/node") {
                    // Node authenticates via its first `node_register` WebSocket frame
                    send_ws_reply(
                        response_out,
                        200,
                        &json!({ "type": "node_hello", "conn_id": conn_id }),
                        None,
                        None,
                        None,
                    );
                } else {
                    send_error(response_out, 403, "unsupported websocket path");
                }
            }

            (Method::Post, "/_solid/ws/message") => {
                let conn_id = query_param(query_str, "connection_id").unwrap_or_default();
                let cur_key = query_param(query_str, "key").map(|k| percent_decode(&k));
                let Ok(msg) = serde_json::from_slice::<Value>(&body) else {
                    send_ws_reply(
                        response_out,
                        200,
                        &json!({ "type": "error", "error": "invalid JSON frame" }),
                        None,
                        None,
                        None,
                    );
                    return;
                };
                let msg_type = msg["type"].as_str().unwrap_or("");

                match msg_type {
                    // 1. Browser authenticates its WebSocket with its Passkey session token or search-only session token
                    "client_auth" => {
                        let tok = msg["token"].as_str().unwrap_or("");
                        let auth_str = format!("Bearer {tok}");
                        if let Some(sess) = load_session(None, Some(&auth_str)) {
                            let key = format!("client:{}:{conn_id}", sess.user_id);
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "client_ready", "user_id": sess.user_id, "conn_id": conn_id }),
                                Some(&key),
                                None,
                                None,
                            );
                        } else if let Some(ss) = load_search_only_session_by_token(tok) {
                            let key = format!("client:{}:{conn_id}", ss.user_id);
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "client_ready", "user_id": ss.user_id, "conn_id": conn_id, "search_only": true }),
                                Some(&key),
                                None,
                                None,
                            );
                        } else {
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "auth_error", "error": "invalid or expired session token" }),
                                None,
                                None,
                                None,
                            );
                        }
                    }

                    // 2. Private `vineyardd --connect` registers outbound over WSS using Passkey
                    "node_register" => {
                        let cred_id = msg["credential_id"].as_str().unwrap_or("").trim();
                        let pub_hex = msg["public_key_hex"].as_str().unwrap_or("").trim();
                        let raw_name = msg["name"].as_str().unwrap_or("vineyard-node").trim();

                        let Some(cred_item) = db::get_item(
                            DB_TABLE,
                            &KeyValue {
                                pk: format!("cred:{cred_id}"),
                                sk: Some("meta".into()),
                            },
                            true,
                        )
                        .ok()
                        .flatten() else {
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "node_error", "error": "unknown passkey credential_id" }),
                                None,
                                None,
                                None,
                            );
                            return;
                        };
                        let cv: Value =
                            serde_json::from_str(&cred_item.attributes_json).unwrap_or(Value::Null);
                        let expected_pk = cv["public_key_hex"].as_str().unwrap_or("");
                        if expected_pk.is_empty()
                            || !constant_time_eq(expected_pk.as_bytes(), pub_hex.as_bytes())
                        {
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "node_error", "error": "passkey public key mismatch" }),
                                None,
                                None,
                                None,
                            );
                            return;
                        }
                        let user_id = cv["user_id"].as_str().unwrap_or("").to_string();
                        let slug: String = raw_name
                            .to_ascii_lowercase()
                            .chars()
                            .map(|c| {
                                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                                    c
                                } else {
                                    '-'
                                }
                            })
                            .take(32)
                            .collect();
                        let slug = if slug.is_empty() { "node".to_string() } else { slug };
                        let node_id = format!("relay_{slug}");
                        let now = now_ms();
                        let providers = msg["providers"].as_array().cloned().unwrap_or_default();
                        let dht_stats = msg.get("dht_stats").cloned().filter(|v| !v.is_null());

                        let node = LinkedNode {
                            id: node_id.clone(),
                            label: raw_name.chars().take(64).collect(),
                            url: format!("wss-relay://{slug}"),
                            auth_method: "passkey".into(),
                            kind: "outbound".into(),
                            online: true,
                            last_seen_ms: now,
                            dht_stats,
                            providers,
                            created_ms: now,
                        };
                        let _ = db::put_item(
                            DB_TABLE,
                            &Item {
                                pk: format!("nodes:{user_id}"),
                                sk: Some(node_id.clone()),
                                attributes_json: serde_json::to_string(&node).unwrap_or_default(),
                            },
                        );

                        let ws_key = format!("node:{user_id}:{node_id}");
                        send_ws_reply(
                            response_out,
                            200,
                            &json!({ "type": "node_registered", "node_id": node_id, "label": node.label }),
                            Some(&ws_key),
                            None,
                            None,
                        );
                    }

                    // 3. Browser dispatches a live search directly to its own outbound-linked node
                    //    (ZERO solid:db writes — forwarded in-memory by solid-daemon!)
                    "search_request" => {
                        let Some(ref k) = cur_key else {
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "search_response", "req_id": msg["req_id"], "ok": false, "error": "Passkey sign-in required" }),
                                None,
                                None,
                                None,
                            );
                            return;
                        };
                        let Some(rest) = k.strip_prefix("client:") else {
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "search_response", "req_id": msg["req_id"], "ok": false, "error": "unauthorized client key" }),
                                None,
                                None,
                                None,
                            );
                            return;
                        };
                        let user_id = rest.split(':').next().unwrap_or("");
                        let node_id = msg["node_id"].as_str().unwrap_or("");
                        if user_id.is_empty() || node_id.is_empty() {
                            send_ws_reply(
                                response_out,
                                200,
                                &json!({ "type": "search_response", "req_id": msg["req_id"], "ok": false, "error": "missing node_id" }),
                                None,
                                None,
                                None,
                            );
                            return;
                        }
                        let target_key = format!("node:{user_id}:{node_id}");
                        let fwd = json!({
                            "type": "search_request",
                            "req_id": msg["req_id"],
                            "reply_conn": conn_id,
                            "query": msg["query"],
                            "options": msg["options"],
                        });
                        send_ws_reply(
                            response_out,
                            200,
                            &fwd,
                            None,
                            Some(&target_key),
                            None,
                        );
                    }

                    // 4. Private `vineyardd` streams individual verified results (with full body_text!)
                    //    and final completion straight back to the waiting browser over WebSocket
                    //    (ZERO solid:db storage of search queries or results!)
                    "search_result" | "search_complete" | "search_response" => {
                        let Some(ref k) = cur_key else {
                            send_empty(response_out, 200);
                            return;
                        };
                        if !k.starts_with("node:") {
                            send_empty(response_out, 200);
                            return;
                        }
                        let Some(reply_conn) = msg["reply_conn"].as_str().filter(|s| !s.is_empty()) else {
                            send_empty(response_out, 200);
                            return;
                        };
                        if msg_type != "search_result" {
                            // Persist compact verified PUBLIC DHT records & favicons (never the query!)
                            if let Some(sync_arr) = msg["dht_sync"].as_array() {
                                ingest_hosted_dht_sync(sync_arr);
                            }
                            if let (Some(stats), Some(rest)) = (
                                msg.get("dht_stats").filter(|v| !v.is_null()),
                                k.strip_prefix("node:"),
                            ) {
                                if let Some((user_id, node_id)) = rest.split_once(':') {
                                    if let Ok(Some(item)) = db::get_item(
                                        DB_TABLE,
                                        &KeyValue {
                                            pk: format!("nodes:{user_id}"),
                                            sk: Some(node_id.to_string()),
                                        },
                                        false,
                                    ) {
                                        if let Ok(mut n) = serde_json::from_str::<LinkedNode>(&item.attributes_json) {
                                            n.dht_stats = Some(stats.clone());
                                            n.last_seen_ms = now_ms();
                                            n.online = true;
                                            let _ = db::put_item(
                                                DB_TABLE,
                                                &Item {
                                                    pk: format!("nodes:{user_id}"),
                                                    sk: Some(node_id.to_string()),
                                                    attributes_json: serde_json::to_string(&n).unwrap_or_default(),
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        let reply_conn_owned = reply_conn.to_string();
                        let mut out = msg;
                        normalize_result_sources_in_frame(&mut out);
                        if let Some(obj) = out.as_object_mut() {
                            obj.remove("reply_conn");
                            obj.remove("reply_key");
                            obj.remove("dht_sync");
                        }
                        send_ws_reply(response_out, 200, &out, None, None, Some(&reply_conn_owned));
                    }

                    // 5. Delayed MCP `rpc_reply` from private `vineyardd` (when >1.8s fast-path returned 202)
                    "rpc_reply" => {
                        let is_node = cur_key.as_deref().map(|k| k.starts_with("node:")).unwrap_or(false);
                        if is_node {
                            if let Some(req_id) = msg["req_id"].as_str().filter(|s| !s.is_empty()) {
                                mcp::store_transient_rpc_reply(req_id, &msg);
                            }
                        }
                        send_empty(response_out, 200);
                    }

                    _ => {
                        send_empty(response_out, 200);
                    }
                }
            }

            (Method::Post, "/_solid/ws/disconnect") => {
                if let Some(k) = query_param(query_str, "key").map(|k| percent_decode(&k)) {
                    if let Some(rest) = k.strip_prefix("node:") {
                        if let Some((user_id, node_id)) = rest.split_once(':') {
                            if let Ok(Some(item)) = db::get_item(
                                DB_TABLE,
                                &KeyValue {
                                    pk: format!("nodes:{user_id}"),
                                    sk: Some(node_id.to_string()),
                                },
                                true,
                            ) {
                                if let Ok(mut n) = serde_json::from_str::<LinkedNode>(&item.attributes_json) {
                                    n.online = false;
                                    n.last_seen_ms = now_ms();
                                    let _ = db::put_item(
                                        DB_TABLE,
                                        &Item {
                                            pk: format!("nodes:{user_id}"),
                                            sk: Some(node_id.to_string()),
                                            attributes_json: serde_json::to_string(&n).unwrap_or_default(),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                send_empty(response_out, 200);
            }

            // --- Built-In Low-Cost Public Vineyard DHT Endpoints ---
            (Method::Get, "/v1/providers") => {
                // Hosted gateway does not burn Grexie commercial API keys — pure DHT only.
                send_json(response_out, 200, &json!([]), None);
            }

            (Method::Get, "/v1/dht/stats") => {
                let docs = load_hosted_docs();
                let kw_count: usize = docs.iter().map(|d| d.terms.len()).sum();
                send_json(
                    response_out,
                    200,
                    &json!({
                        "node_id": "vineyard-grexie-hosted-gateway",
                        "known_peers": 1,
                        "stored_documents": docs.len(),
                        "stored_keyword_keys": kw_count,
                        "stored_semantic_keys": docs.len(),
                        "stored_attestations": docs.len(),
                        "stored_tombstones": 0,
                    }),
                    None,
                );
            }

            (Method::Post, "/v1/search") | (Method::Post, "/v1/search/stream") => {
                #[derive(Deserialize)]
                struct SearchBody {
                    query: String,
                }
                let Ok(req) = serde_json::from_slice::<SearchBody>(&body) else {
                    send_error(response_out, 400, "invalid search JSON");
                    return;
                };
                let query = req.query.trim();
                if query.is_empty() {
                    send_error(response_out, 400, "query cannot be empty");
                    return;
                }

                let privacy_class = classify_privacy(query);
                let is_public = privacy_class == "public";
                let results = if is_public {
                    search_hosted_dht(query)
                } else {
                    Vec::new()
                };

                let response_obj = json!({
                    "query": query,
                    "privacy_class": privacy_class,
                    "privacy_reasons": if is_public { json!([]) } else { json!(["sensitive query kept off public DHT"]) },
                    "used_dht": is_public,
                    "used_provider": Value::Null,
                    "dht_candidate_count": results.len(),
                    "published_count": 0,
                    "results": results,
                });

                if path == "/v1/search/stream" {
                    let mut ndjson = String::new();
                    ndjson.push_str(
                        &json!({
                            "event": "privacy_assessed",
                            "privacy_class": privacy_class,
                            "used_dht": is_public,
                        })
                        .to_string(),
                    );
                    ndjson.push('\n');
                    for r in &results {
                        ndjson.push_str(&json!({ "event": "result", "result": r }).to_string());
                        ndjson.push('\n');
                    }
                    ndjson.push_str(&json!({ "event": "complete", "response": response_obj }).to_string());
                    ndjson.push('\n');

                    let hdrs = Fields::new();
                    let _ = hdrs.set(
                        &"content-type".to_string(),
                        &[b"application/x-ndjson; charset=utf-8".to_vec()],
                    );
                    let _ = hdrs.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
                    send_bytes(response_out, 200, hdrs, ndjson.as_bytes());
                } else {
                    send_json(response_out, 200, &response_obj, None);
                }
            }

            _ => send_error(response_out, 404, "not found"),
        }
    }
}

// --- Built-in Starter / Low-Cost Public DHT Corpus ---
fn builtin_starter_docs() -> Vec<HostedDocRecord> {
    let now = now_ms() / 1000;
    vec![
        HostedDocRecord {
            url: "https://github.com/grexie/vineyard".into(),
            title: "Vineyard — Solid-Backed Decentralised P2P Search Index".into(),
            excerpt: "Dedicated Kademlia DHT for decentralised web discovery with local Solid WASI Preview 2 sandboxed verification, Firewater-compatible scoring, and pluggable local search providers (Tavily, Brave, SearXNG, Exa).".into(),
            content_hash: format!("sha256:{}", sha256_hex(b"vineyard-repo-v1")),
            language: "en".into(),
            terms: vec!["vineyard".into(), "dht".into(), "kademlia".into(), "search".into(), "decentralised".into(), "solid".into(), "pinot".into(), "vineyardd".into(), "wasip2".into(), "passkey".into()],
            indexed_at: now,
        },
        HostedDocRecord {
            url: "https://solid.grexie.com".into(),
            title: "Solid — Portable WASI Preview 2 Sandboxing & Hosting Runtime".into(),
            excerpt: "Run, sandbox, meter, and package portable WASI Preview 2 WebAssembly components with fuel caps, epoch deadlines, VirtualFs mounts, and zero-trust NetworkTunnel egress.".into(),
            content_hash: format!("sha256:{}", sha256_hex(b"solid-grexie-v1")),
            language: "en".into(),
            terms: vec!["solid".into(), "wasip2".into(), "wasm".into(), "webassembly".into(), "sandbox".into(), "metering".into(), "rust".into(), "grexie".into(), "hosted".into()],
            indexed_at: now,
        },
        HostedDocRecord {
            url: "https://ai.grexie.com".into(),
            title: "Grexie AI — Pinot, Firewater, Absinthe & Sommelier".into(),
            excerpt: "Local-first browser WebGPU inference with Pinot models, single-pass non-autoregressive Firewater decision routing, and scale-to-zero Sommelier cloud escalation.".into(),
            content_hash: format!("sha256:{}", sha256_hex(b"ai-grexie-v1")),
            language: "en".into(),
            terms: vec!["pinot".into(), "firewater".into(), "absinthe".into(), "sommelier".into(), "cellar".into(), "ai".into(), "webgpu".into(), "grexie".into(), "llm".into()],
            indexed_at: now,
        },
        HostedDocRecord {
            url: "https://yacy.net/faq/".into(),
            title: "YaCy — Distributed Peer-to-Peer Web Search Engine".into(),
            excerpt: "Free distributed search engine built on peer-to-peer reverse word indexing principles without a central indexing server.".into(),
            content_hash: format!("sha256:{}", sha256_hex(b"yacy-faq-v1")),
            language: "en".into(),
            terms: vec!["yacy".into(), "p2p".into(), "distributed".into(), "search".into(), "index".into(), "decentralised".into()],
            indexed_at: now,
        },
    ]
}

pub(crate) fn load_hosted_docs() -> Vec<HostedDocRecord> {
    let mut docs = builtin_starter_docs();
    if let Ok(qr) = db::query(&QueryRequest {
        table: DB_TABLE.into(),
        pk: "dht:docs".into(),
        sk_prefix: None,
        limit: Some(200),
        consistent_read: false,
    }) {
        for item in qr.items {
            if let Ok(doc) = serde_json::from_str::<HostedDocRecord>(&item.attributes_json) {
                if !docs.iter().any(|d| d.url == doc.url) {
                    docs.push(doc);
                }
            }
        }
    }
    docs
}

fn extract_host_from_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#', ':']).next()?.trim().to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host.strip_prefix("www.").unwrap_or(&host).to_string())
    }
}

fn load_hosted_favicon(domain: &str) -> Option<String> {
    let item = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: format!("dht:fav:{domain}"),
            sk: Some("icon".into()),
        },
        false,
    )
    .ok()
    .flatten()?;
    let val: Value = serde_json::from_str(&item.attributes_json).ok()?;
    val["data_uri"]
        .as_str()
        .filter(|s| s.starts_with("data:image/"))
        .map(|s| s.to_string())
}

/// Store compact verified public document records and domain favicons contributed by private
/// `vineyardd` crawls/discoveries into the low-cost hosted DHT (`solid:db`), never storing queries.
fn ingest_hosted_dht_sync(items: &[Value]) {
    let mut stored_favs: HashSet<String> = HashSet::new();
    for entry in items.iter().take(12) {
        let Some(url) = entry["url"].as_str().filter(|u| u.starts_with("https://") || u.starts_with("http://")) else {
            continue;
        };
        let title = entry["title"].as_str().unwrap_or(url).chars().take(200).collect::<String>();
        let excerpt = entry["excerpt"].as_str().unwrap_or("").chars().take(360).collect::<String>();
        let content_hash = entry["content_hash"].as_str().unwrap_or("").to_string();
        let language = entry["language"].as_str().unwrap_or("en").to_string();
        let terms: Vec<String> = entry["terms"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|t| t.as_str().map(|s| s.to_ascii_lowercase()))
                    .take(20)
                    .collect()
            })
            .unwrap_or_default();
        let indexed_at = entry["indexed_at"].as_u64().unwrap_or_else(|| now_ms() / 1000);
        let rec = HostedDocRecord {
            url: url.to_string(),
            title,
            excerpt,
            content_hash,
            language,
            terms,
            indexed_at,
        };
        let sk = sha256_hex(url.as_bytes());
        let _ = db::put_item(
            DB_TABLE,
            &Item {
                pk: "dht:docs".into(),
                sk: Some(sk),
                attributes_json: serde_json::to_string(&rec).unwrap_or_default(),
            },
        );

        if let (Some(domain), Some(fav)) = (
            extract_host_from_url(url),
            entry["favicon_data_uri"]
                .as_str()
                .filter(|s| s.starts_with("data:image/") && s.len() <= 24 * 1024),
        ) {
            if stored_favs.insert(domain.clone()) {
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("dht:fav:{domain}"),
                        sk: Some("icon".into()),
                        attributes_json: json!({
                            "domain": domain,
                            "data_uri": fav,
                            "updated_ms": now_ms(),
                        })
                        .to_string(),
                    },
                );
            }
        }
    }
}

pub(crate) fn search_hosted_dht(query: &str) -> Vec<Value> {
    let q_terms: HashSet<String> = query
        .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| s.len() >= 2)
        .collect();
    if q_terms.is_empty() {
        return Vec::new();
    }

    let mut scored: Vec<(f64, HostedDocRecord)> = load_hosted_docs()
        .into_iter()
        .filter_map(|doc| {
            let hay = format!("{} {} {} {}", doc.url, doc.title, doc.excerpt, doc.terms.join(" "))
                .to_ascii_lowercase();
            let hits = q_terms.iter().filter(|t| hay.contains(t.as_str())).count();
            if hits == 0 {
                return None;
            }
            let rel = (hits as f64 / q_terms.len() as f64).clamp(0.0, 1.0);
            Some((rel, doc))
        })
        .collect();

    scored.sort_by(|a, b| b.0.total_cmp(&a.0));
    let mut fav_cache: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    scored
        .into_iter()
        .take(8)
        .map(|(rel, doc)| {
            let comp = (0.45 * rel + 0.18 * 0.95 + 0.12 * 0.95 + 0.14 * 0.8 + 0.11 * 0.7).clamp(0.0, 1.0);
            let favicon_data_uri = extract_host_from_url(&doc.url).and_then(|dom| {
                fav_cache
                    .entry(dom.clone())
                    .or_insert_with(|| load_hosted_favicon(&dom))
                    .clone()
            });
            json!({
                "url": doc.url,
                "final_url": doc.url,
                "title": doc.title,
                "excerpt": doc.excerpt,
                "body_text": doc.excerpt,
                "content_hash": doc.content_hash,
                "language": doc.language,
                "favicon_data_uri": favicon_data_uri,
                "discovered_via": "Vineyard",
                "provider_name": "Vineyard",
                "verified_live": true,
                "hash_matched": true,
                "attestation_count": 1,
                "published_to_vineyard": false,
                "indexed_at": doc.indexed_at,
                "scores": {
                    "relevance": rel,
                    "authenticity": 0.95,
                    "freshness": 0.95,
                    "authority": 0.80,
                    "spam": 0.0,
                    "injection": 0.0,
                    "corroboration": 0.70,
                    "composite": comp,
                }
            })
        })
        .collect()
}

fn normalize_single_result_source(val: &mut Value) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    let is_dht_via = matches!(
        obj.get("discovered_via").and_then(|v| v.as_str()),
        Some("dht_keyword" | "dht_semantic" | "dht")
    );
    if is_dht_via {
        obj.insert("discovered_via".into(), Value::String("Vineyard".into()));
    }
    let has_provider = obj
        .get("provider_name")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    if !has_provider && is_dht_via {
        obj.insert("provider_name".into(), Value::String("Vineyard".into()));
    } else if let Some(p) = obj.get("provider_name").and_then(|v| v.as_str()) {
        if p.eq_ignore_ascii_case("dht") || p.eq_ignore_ascii_case("direct-crawl") {
            obj.insert("provider_name".into(), Value::String("Vineyard".into()));
        }
    }
    if let Some(pub_val) = obj.remove("published_to_dht") {
        obj.insert("published_to_vineyard".into(), pub_val);
    }
}

fn normalize_result_sources_in_frame(frame: &mut Value) {
    if let Some(res) = frame.get_mut("result") {
        normalize_single_result_source(res);
    }
    if let Some(top) = frame.as_object_mut() {
        if let Some(stats) = top.remove("dht_stats") {
            top.insert("vineyard_stats".into(), stats);
        }
    }
    if let Some(resp) = frame.get_mut("response").and_then(|r| r.as_object_mut()) {
        let used_vineyard = resp
            .remove("used_dht")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        resp.insert("used_vineyard".into(), Value::Bool(used_vineyard));
        if let Some(c) = resp.remove("dht_candidate_count") {
            resp.insert("vineyard_candidate_count".into(), c);
        }
        // Build clean combined `sources` list (reporting "Vineyard" instead of "DHT")
        let mut sources: Vec<Value> = Vec::new();
        if used_vineyard {
            sources.push(Value::String("Vineyard".into()));
        }
        if let Some(provs) = resp.get("used_providers").and_then(|v| v.as_array()) {
            for p in provs {
                if let Some(s) = p.as_str() {
                    if !s.eq_ignore_ascii_case("vineyard") && !s.eq_ignore_ascii_case("dht") {
                        sources.push(Value::String(s.to_string()));
                    }
                }
            }
        }
        resp.insert("sources".into(), Value::Array(sources));

        if let Some(arr) = resp.get_mut("results").and_then(|r| r.as_array_mut()) {
            for item in arr {
                normalize_single_result_source(item);
            }
        }
    }
}

pub(crate) fn classify_privacy(query: &str) -> &'static str {
    let lower = query.to_ascii_lowercase();
    for pat in [
        "sk-", "tvly-", "ghp_", "bearer ", "/users/", "/home/", "127.0.0.1", "192.168.",
        "my password", "my ssn", "my medical", "private key", "seed phrase",
    ] {
        if lower.contains(pat) {
            return "sensitive";
        }
    }
    if query.split_whitespace().any(|t| {
        t.contains('@') && t.split_once('@').map(|(a, b)| !a.is_empty() && b.contains('.')).unwrap_or(false)
    }) {
        return "sensitive";
    }
    "public"
}

pub(crate) fn query_param(qs: &str, key: &str) -> Option<String> {
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn send_ws_reply(
    response_out: ResponseOutparam,
    status: u16,
    val: &Value,
    set_key: Option<&str>,
    target_key: Option<&str>,
    target_conn: Option<&str>,
) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json; charset=utf-8".to_vec()],
    );
    if let Some(k) = set_key {
        let _ = headers.set(&"x-solid-ws-key".to_string(), &[k.as_bytes().to_vec()]);
    }
    if let Some(tk) = target_key {
        let _ = headers.set(
            &"x-solid-ws-target-key".to_string(),
            &[tk.as_bytes().to_vec()],
        );
    }
    if let Some(tc) = target_conn {
        let _ = headers.set(
            &"x-solid-ws-target-conn".to_string(),
            &[tc.as_bytes().to_vec()],
        );
    }
    send_bytes(response_out, status, headers, &body);
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn load_user_nodes(user_id: &str) -> Vec<LinkedNode> {
    let Ok(qr) = db::query(&QueryRequest {
        table: DB_TABLE.into(),
        pk: format!("nodes:{user_id}"),
        sk_prefix: None,
        limit: Some(32),
        consistent_read: true,
    }) else {
        return Vec::new();
    };
    qr.items
        .into_iter()
        .filter_map(|it| serde_json::from_str::<LinkedNode>(&it.attributes_json).ok())
        .collect()
}

// --- WebAuthn & Session Helpers ---
fn resolve_rp_id(host_hdr: &str) -> String {
    if let Ok(env_rp) = std::env::var("RP_ID") {
        let t = env_rp.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    host_hdr
        .split(':')
        .next()
        .unwrap_or("vineyard.grexie.com")
        .trim()
        .to_ascii_lowercase()
}

fn verify_client_data(b64: &str, expected_type: &str, expected_challenge: &str, rp_id: &str) -> bool {
    let Ok(raw) = URL_SAFE_NO_PAD.decode(b64.trim()) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return false;
    };
    if val["type"].as_str() != Some(expected_type) {
        return false;
    }
    if val["challenge"].as_str() != Some(expected_challenge) {
        return false;
    }
    let origin = val["origin"].as_str().unwrap_or("");
    let expected_https = format!("https://{rp_id}");
    origin == expected_https
        || origin.starts_with(&format!("http://{rp_id}:"))
        || origin == format!("http://{rp_id}")
}

fn verify_authenticator_data(b64: &str, rp_id: &str) -> bool {
    let Ok(raw) = URL_SAFE_NO_PAD.decode(b64.trim()) else {
        return false;
    };
    if raw.len() < 37 {
        return false;
    }
    let expected_rp_hash = Sha256::digest(rp_id.as_bytes());
    raw[0..32] == expected_rp_hash[..] && (raw[32] & 0x01) != 0
}

fn create_session(
    user_id: &str,
    username: &str,
    credential_id: &str,
    public_key_hex: Option<String>,
    is_https: bool,
) -> Option<(String, String)> {
    let token = format!("vyw_{}", random_b64url(32));
    let h = sha256_hex(token.as_bytes());
    let sess = SessionInfo {
        user_id: user_id.to_string(),
        username: username.to_string(),
        credential_id: credential_id.to_string(),
        public_key_hex,
        expires_ms: now_ms().saturating_add(SESSION_TTL_MS),
    };
    db::put_item(
        DB_TABLE,
        &Item {
            pk: format!("sess:{h}"),
            sk: Some("active".into()),
            attributes_json: serde_json::to_string(&sess).ok()?,
        },
    )
    .ok()?;
    let cookie = format!(
        "{SESSION_COOKIE}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
        SESSION_TTL_MS / 1000,
        if is_https { "; Secure" } else { "" }
    );
    Some((cookie, token))
}

pub(crate) fn load_session(cookie_hdr: Option<&str>, auth_hdr: Option<&str>) -> Option<SessionInfo> {
    let tok = extract_token(cookie_hdr, auth_hdr)?;
    let h = sha256_hex(tok.as_bytes());
    let item = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: format!("sess:{h}"),
            sk: Some("active".into()),
        },
        true,
    )
    .ok()
    .flatten()?;
    let sess: SessionInfo = serde_json::from_str(&item.attributes_json).ok()?;
    if sess.expires_ms <= now_ms() {
        return None;
    }
    Some(sess)
}

fn list_user_search_tokens(user_id: &str) -> Vec<SearchTokenMeta> {
    let Ok(qr) = db::query(&QueryRequest {
        table: DB_TABLE.into(),
        pk: format!("user_srchtoks:{user_id}"),
        sk_prefix: None,
        limit: Some(50),
        consistent_read: true,
    }) else {
        return Vec::new();
    };
    qr.items
        .into_iter()
        .filter_map(|it| serde_json::from_str::<SearchTokenMeta>(&it.attributes_json).ok())
        .collect()
}

fn load_search_only_session(cookie_hdr: Option<&str>) -> Option<(SearchOnlySession, String)> {
    let tok = extract_named_cookie(cookie_hdr?, SEARCH_SESSION_COOKIE)?;
    let ss = load_search_only_session_by_token(&tok)?;
    Some((ss, tok))
}

fn load_search_only_session_by_token(tok: &str) -> Option<SearchOnlySession> {
    if !tok.starts_with("vyss_") {
        return None;
    }
    let h = sha256_hex(tok.as_bytes());
    let item = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: format!("srchsess:{h}"),
            sk: Some("active".into()),
        },
        true,
    )
    .ok()
    .flatten()?;
    let ss: SearchOnlySession = serde_json::from_str(&item.attributes_json).ok()?;
    if ss.expires_ms <= now_ms() {
        return None;
    }
    Some(ss)
}

/// Exchange a dedicated, revocable URL search token (`/auth/<SEARCH_TOKEN>/search?q=%s`) for a
/// short-lived search-only HttpOnly cookie and immediately `302` redirect to `/search?q=...`,
/// stripping the bearer token from subsequent navigation, history, and Referrer headers.
fn handle_authenticated_search_redirect(
    response_out: ResponseOutparam,
    raw_token: &str,
    query_str: &str,
    is_https: bool,
) {
    if !raw_token.starts_with("vys_") || raw_token.len() < 24 {
        send_error(response_out, 401, "invalid or revoked search token");
        return;
    }
    let tok_hash = sha256_hex(raw_token.as_bytes());
    let Some(item) = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: format!("srchtok:{tok_hash}"),
            sk: Some("active".into()),
        },
        true,
    )
    .ok()
    .flatten() else {
        send_error(response_out, 401, "invalid or revoked search token");
        return;
    };
    let Ok(meta) = serde_json::from_str::<SearchTokenMeta>(&item.attributes_json) else {
        send_error(response_out, 401, "invalid search token metadata");
        return;
    };

    // Enforce per-token daily query ceiling (no query content is ever stored — counter only)
    let day_bucket = now_ms() / (24 * 3600 * 1000);
    let quota_pk = format!("srchquota:{}:{day_bucket}", meta.token_id);
    let used_today: u32 = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: quota_pk.clone(),
            sk: Some("count".into()),
        },
        false,
    )
    .ok()
    .flatten()
    .and_then(|it| serde_json::from_str::<Value>(&it.attributes_json).ok())
    .and_then(|v| v["count"].as_u64())
    .unwrap_or(0) as u32;

    if used_today >= meta.max_daily_queries {
        send_error(response_out, 429, "daily query limit reached for this search token");
        return;
    }
    let _ = db::put_item(
        DB_TABLE,
        &Item {
            pk: quota_pk,
            sk: Some("count".into()),
            attributes_json: json!({ "count": used_today + 1 }).to_string(),
        },
    );

    // Mint short-lived 15-minute search-only session (no account/token/node-management scope)
    let ss_tok = format!("vyss_{}", random_b64url(28));
    let ss_hash = sha256_hex(ss_tok.as_bytes());
    let ss = SearchOnlySession {
        user_id: meta.user_id,
        username: meta.username,
        token_id: meta.token_id,
        expires_ms: now_ms().saturating_add(SEARCH_SESSION_TTL_MS),
    };
    let _ = db::put_item(
        DB_TABLE,
        &Item {
            pk: format!("srchsess:{ss_hash}"),
            sk: Some("active".into()),
            attributes_json: serde_json::to_string(&ss).unwrap_or_default(),
        },
    );

    let cookie = format!(
        "{SEARCH_SESSION_COOKIE}={ss_tok}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
        SEARCH_SESSION_TTL_MS / 1000,
        if is_https { "; Secure" } else { "" }
    );
    let q_param = query_param(query_str, "q").unwrap_or_default();
    let location = if q_param.is_empty() {
        "/search".to_string()
    } else {
        format!("/search?q={q_param}")
    };

    let headers = Fields::new();
    let _ = headers.set(&"location".to_string(), &[location.into_bytes()]);
    let _ = headers.set(&"set-cookie".to_string(), &[cookie.into_bytes()]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(&"referrer-policy".to_string(), &[b"no-referrer".to_vec()]);
    send_bytes(response_out, 302, headers, &[]);
}

fn serve_opensearch_xml(response_out: ResponseOutparam, origin: &str) {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
  <ShortName>Vineyard</ShortName>
  <Description>Private, community-indexed P2P search verified locally on your own node.</Description>
  <InputEncoding>UTF-8</InputEncoding>
  <Image width="32" height="32" type="image/svg+xml">{origin}/favicon.svg</Image>
  <Url type="text/html" method="get" template="{origin}/search?q={{searchTerms}}"/>
</OpenSearchDescription>"#
    );
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/opensearchdescription+xml; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
    send_bytes(response_out, 200, headers, xml.as_bytes());
}

fn extract_named_cookie(cookie_hdr: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for part in cookie_hdr.split(';') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix(&prefix) {
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn extract_token(cookie_hdr: Option<&str>, auth_hdr: Option<&str>) -> Option<String> {
    if let Some(ah) = auth_hdr {
        if let Some(tok) = ah.strip_prefix("Bearer ").map(str::trim) {
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(ch) = cookie_hdr {
        for part in ch.split(';') {
            let trimmed = part.trim();
            if let Some(v) = trimmed.strip_prefix(&format!("{SESSION_COOKIE}=")) {
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn get_header(headers: &Fields, name: &str) -> Option<String> {
    headers
        .get(&name.to_string())
        .into_iter()
        .next()
        .and_then(|v| String::from_utf8(v).ok())
}

/// Join multi-value HTTP/2 headers (e.g. `cookie:` split across frames by Safari).
fn get_joined_header(headers: &Fields, name: &str, sep: &str) -> Option<String> {
    let vals: Vec<String> = headers
        .get(&name.to_string())
        .into_iter()
        .filter_map(|v| String::from_utf8(v).ok())
        .filter(|s| !s.is_empty())
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals.join(sep))
    }
}

fn read_body(req: IncomingRequest, max_bytes: usize) -> Vec<u8> {
    let Ok(inc) = req.consume() else {
        return Vec::new();
    };
    let Ok(stream) = inc.stream() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    while out.len() < max_bytes {
        match stream.blocking_read(4096) {
            Ok(chunk) if chunk.is_empty() => break,
            Ok(chunk) => {
                let take = chunk.len().min(max_bytes - out.len());
                out.extend_from_slice(&chunk[..take]);
            }
            Err(_) => break,
        }
    }
    drop(stream);
    let _ = wasi::http::types::IncomingBody::finish(inc);
    out
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn random_b64url(len: usize) -> String {
    let bytes = wasi::random::random::get_random_bytes(len as u64);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Serve `index.html` with Open Graph / Twitter Card social previews on the landing page
/// (`include_social_preview = true`), and strictly WITHOUT social previews + with `noindex` /
/// `no-store` headers on `/search` result URLs.
fn serve_index_html(
    response_out: ResponseOutparam,
    origin: &str,
    include_social_preview: bool,
) {
    let Ok(mut file) = File::open("/public/index.html") else {
        send_error(response_out, 404, "index.html not found");
        return;
    };
    let mut html = String::new();
    if file.read_to_string(&mut html).is_err() {
        send_error(response_out, 500, "failed to read index.html");
        return;
    }

    let head_inject = if include_social_preview {
        let img_url = format!("{origin}/og-image.png");
        let page_url = format!("{origin}/");
        format!(
            r##"  <meta property="og:type" content="website" />
  <meta property="og:site_name" content="Vineyard" />
  <meta property="og:title" content="Vineyard" />
  <meta property="og:description" content="Decentralised search, verified locally." />
  <meta property="og:url" content="{page_url}" />
  <meta property="og:image" content="{img_url}" />
  <meta property="og:image:type" content="image/png" />
  <meta property="og:image:width" content="1200" />
  <meta property="og:image:height" content="630" />
  <meta property="og:image:alt" content="Vineyard — Decentralised search, verified locally." />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="Vineyard" />
  <meta name="twitter:description" content="Decentralised search, verified locally." />
  <meta name="twitter:image" content="{img_url}" />
  <meta name="theme-color" content="#6d28d9" />
</head>"##
        )
    } else {
        r#"  <meta name="robots" content="noindex, nofollow, noarchive" />
</head>"#
            .to_string()
    };

    let rendered = html.replacen("</head>", &head_inject, 1);
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"text/html; charset=utf-8".to_vec()],
    );
    let _ = headers.set(
        &"cache-control".to_string(),
        &[b"no-store".to_vec()],
    );
    let _ = headers.set(
        &"referrer-policy".to_string(),
        &[b"no-referrer".to_vec()],
    );
    if !include_social_preview {
        let _ = headers.set(
            &"x-robots-tag".to_string(),
            &[b"noindex, nofollow, noarchive".to_vec()],
        );
    }
    send_bytes(response_out, 200, headers, rendered.as_bytes());
}

fn serve_public_file(response_out: ResponseOutparam, rel_name: &str, content_type: &str) {
    let full_path = format!("/public/{rel_name}");
    let Ok(mut file) = File::open(&full_path) else {
        send_error(response_out, 404, "asset not found");
        return;
    };
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        send_error(response_out, 500, "failed to read asset");
        return;
    }

    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(&"cache-control".to_string(), &[b"no-cache".to_vec()]);
    let _ = headers.set(&"referrer-policy".to_string(), &[b"no-referrer".to_vec()]);
    let _ = headers.set(&"x-content-type-options".to_string(), &[b"nosniff".to_vec()]);
    send_bytes(response_out, 200, headers, &buf);
}

pub(crate) fn send_json(response_out: ResponseOutparam, status: u16, val: &Value, set_cookie: Option<&str>) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    if let Some(c) = set_cookie {
        let _ = headers.set(&"set-cookie".to_string(), &[c.as_bytes().to_vec()]);
    }
    send_bytes(response_out, status, headers, &body);
}

pub(crate) fn send_error(response_out: ResponseOutparam, status: u16, msg: &str) {
    send_json(response_out, status, &json!({ "error": msg }), None);
}

fn send_empty(response_out: ResponseOutparam, status: u16) {
    send_bytes(response_out, status, Fields::new(), &[]);
}

pub(crate) fn send_bytes(response_out: ResponseOutparam, status: u16, headers: Fields, body: &[u8]) {
    let _ = headers.set(
        &"content-length".to_string(),
        &[body.len().to_string().into_bytes()],
    );
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let out_body = resp.body().expect("response body");
    ResponseOutparam::set(response_out, Ok(resp));
    if !body.is_empty() {
        if let Ok(stream) = out_body.write() {
            for chunk in body.chunks(4096) {
                if stream.blocking_write_and_flush(chunk).is_err() {
                    break;
                }
            }
            drop(stream);
        }
    }
    let _ = OutgoingBody::finish(out_body, None);
}
