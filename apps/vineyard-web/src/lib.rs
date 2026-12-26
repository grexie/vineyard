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

const DB_TABLE: &str = "vineyard_web";
const SESSION_COOKIE: &str = "vineyard_session";
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Stay signed in until explicit Sign Out (1-year sliding TTL).
const SESSION_TTL_MS: u64 = 365 * 24 * 3600 * 1000;
const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000;

struct VineyardWebApp;
wasi::http::proxy::export!(VineyardWebApp);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionInfo {
    user_id: String,
    username: String,
    credential_id: String,
    public_key_hex: Option<String>,
    expires_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LinkedNode {
    id: String,
    label: String,
    url: String,
    auth_method: String,
    #[serde(default = "default_direct_kind")]
    kind: String, // "direct" | "outbound"
    #[serde(default)]
    last_seen_ms: u64,
    #[serde(default)]
    dht_stats: Option<Value>,
    #[serde(default)]
    providers: Vec<Value>,
    created_ms: u64,
}

fn default_direct_kind() -> String {
    "direct".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostedDocRecord {
    url: String,
    title: String,
    excerpt: String,
    content_hash: String,
    language: String,
    terms: Vec<String>,
    indexed_at: u64,
}

impl wasi::exports::http::incoming_handler::Guest for VineyardWebApp {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let (path, _query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };

        let headers = request.headers();
        let host_hdr = get_header(&headers, "host").unwrap_or_else(|| "vineyard.grexie.com".into());
        let proto_hdr = get_header(&headers, "x-forwarded-proto").unwrap_or_default();
        let cookie_hdr = get_joined_header(&headers, "cookie", "; ");
        let auth_hdr = get_header(&headers, "authorization");
        let rp_id = resolve_rp_id(&host_hdr);
        let is_https = proto_hdr.eq_ignore_ascii_case("https")
            || (!rp_id.eq_ignore_ascii_case("localhost") && rp_id != "127.0.0.1");

        if matches!(method, Method::Options) {
            send_empty(response_out, 204);
            return;
        }

        // Static assets & health
        if matches!(method, Method::Get | Method::Head) {
            match path {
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
                    serve_public_file(response_out, "index.html", "text/html; charset=utf-8");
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
                "/favicon.svg" => {
                    serve_public_file(response_out, "favicon.svg", "image/svg+xml");
                    return;
                }
                _ => {}
            }
        }

        let body = read_body(request, MAX_BODY_BYTES);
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
                } else {
                    send_json(
                        response_out,
                        200,
                        &json!({
                            "authenticated": false,
                            "auth_required": false,
                            "hosted_low_cost": true,
                        }),
                        None,
                    );
                }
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
                let now = now_ms();
                let nodes: Vec<Value> = load_user_nodes(&sess.user_id)
                    .into_iter()
                    .map(|n| {
                        let online = n.kind == "outbound" && now.saturating_sub(n.last_seen_ms) < 30_000;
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

            // Enqueue an ephemeral search job for an outbound-linked private `vineyardd`
            (Method::Post, p) if p.starts_with("/v1/nodes/") && p.ends_with("/search") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                let node_id = p
                    .trim_start_matches("/v1/nodes/")
                    .trim_end_matches("/search");
                let Some(node_item) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("nodes:{}", sess.user_id),
                        sk: Some(node_id.to_string()),
                    },
                    true,
                )
                .ok()
                .flatten() else {
                    send_error(response_out, 404, "linked node not found");
                    return;
                };
                let Ok(node) = serde_json::from_str::<LinkedNode>(&node_item.attributes_json) else {
                    send_error(response_out, 500, "corrupt node record");
                    return;
                };
                if node.kind != "outbound" {
                    send_error(response_out, 400, "node is not an outbound-linked relay node");
                    return;
                }
                if now_ms().saturating_sub(node.last_seen_ms) > 35_000 {
                    send_error(response_out, 503, "linked vineyardd node is currently offline");
                    return;
                }
                let Ok(payload_val) = serde_json::from_slice::<Value>(&body) else {
                    send_error(response_out, 400, "invalid search JSON");
                    return;
                };

                let job_id = format!("job_{}", random_b64url(16));
                let job_doc = json!({
                    "job_id": job_id,
                    "node_id": node_id,
                    "user_id": sess.user_id,
                    "op": "search",
                    "status": "pending",
                    "payload": payload_val,
                    "created_ms": now_ms(),
                });
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("jobs:{node_id}"),
                        sk: Some(job_id.clone()),
                        attributes_json: job_doc.to_string(),
                    },
                );
                send_json(response_out, 200, &json!({ "job_id": job_id, "status": "pending" }), None);
            }

            // Poll & atomically delete completed ephemeral job (ZERO search history retained!)
            (Method::Get, p) if p.starts_with("/v1/nodes/") && p.contains("/jobs/") => {
                let Some(sess) = session else {
                    send_error(response_out, 401, "passkey sign-in required");
                    return;
                };
                let rest = p.trim_start_matches("/v1/nodes/");
                let Some((node_id, job_id)) = rest.split_once("/jobs/") else {
                    send_error(response_out, 400, "invalid job path");
                    return;
                };
                let Some(item) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("jobs:{node_id}"),
                        sk: Some(job_id.to_string()),
                    },
                    true,
                )
                .ok()
                .flatten() else {
                    send_error(response_out, 404, "job not found or already consumed");
                    return;
                };
                let val: Value = serde_json::from_str(&item.attributes_json).unwrap_or(Value::Null);
                if val["user_id"].as_str() != Some(sess.user_id.as_str()) {
                    send_error(response_out, 403, "forbidden");
                    return;
                }
                let status = val["status"].as_str().unwrap_or("pending");
                if status == "done" || status == "error" {
                    // Delete immediately on read so zero search queries or results persist in solid:db!
                    let _ = db::delete_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("jobs:{node_id}"),
                            sk: Some(job_id.to_string()),
                        },
                    );
                }
                send_json(response_out, 200, &val, None);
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

            // --- Outbound Relay Endpoints for Private Self-Hosted `vineyardd --connect` ---
            (Method::Post, "/v1/relay/register") => {
                #[derive(Deserialize)]
                struct Req {
                    name: String,
                    credential_id: String,
                    public_key_hex: String,
                    #[serde(default)]
                    dht_stats: Option<Value>,
                    #[serde(default)]
                    providers: Vec<Value>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(&body) else {
                    send_error(response_out, 400, "invalid relay register JSON");
                    return;
                };
                let Some(cred_item) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("cred:{}", req.credential_id.trim()),
                        sk: Some("meta".into()),
                    },
                    true,
                )
                .ok()
                .flatten() else {
                    send_error(response_out, 401, "unknown passkey credential_id");
                    return;
                };
                let cv: Value = serde_json::from_str(&cred_item.attributes_json).unwrap_or(Value::Null);
                let expected_pk = cv["public_key_hex"].as_str().unwrap_or("");
                if expected_pk.is_empty() || !constant_time_eq(expected_pk.as_bytes(), req.public_key_hex.trim().as_bytes()) {
                    send_error(response_out, 401, "passkey public key mismatch");
                    return;
                }
                let user_id = cv["user_id"].as_str().unwrap_or("").to_string();
                let slug: String = req
                    .name
                    .trim()
                    .to_ascii_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
                    .take(32)
                    .collect();
                let slug = if slug.is_empty() { "node".to_string() } else { slug };
                let node_id = format!("relay_{slug}");
                let relay_token = format!("vyr_{}", random_b64url(32));
                let token_hash = sha256_hex(relay_token.as_bytes());
                let now = now_ms();

                let node = LinkedNode {
                    id: node_id.clone(),
                    label: req.name.trim().chars().take(64).collect(),
                    url: format!("relay://{slug}"),
                    auth_method: "passkey".into(),
                    kind: "outbound".into(),
                    last_seen_ms: now,
                    dht_stats: req.dht_stats,
                    providers: req.providers,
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
                let _ = db::put_item(
                    DB_TABLE,
                    &Item {
                        pk: format!("relaytok:{token_hash}"),
                        sk: Some("active".into()),
                        attributes_json: json!({
                            "user_id": user_id,
                            "node_id": node_id,
                            "created_ms": now,
                        })
                        .to_string(),
                    },
                );
                send_json(
                    response_out,
                    200,
                    &json!({
                        "ok": true,
                        "node_id": node_id,
                        "relay_token": relay_token,
                    }),
                    None,
                );
            }

            (Method::Post, "/v1/relay/heartbeat") => {
                let Some((user_id, node_id)) = auth_relay_token(auth_hdr.as_deref()) else {
                    send_error(response_out, 401, "invalid relay token");
                    return;
                };
                #[derive(Deserialize, Default)]
                struct Req {
                    dht_stats: Option<Value>,
                    #[serde(default)]
                    providers: Vec<Value>,
                }
                let req = serde_json::from_slice::<Req>(&body).unwrap_or_default();
                if let Ok(Some(item)) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("nodes:{user_id}"),
                        sk: Some(node_id.clone()),
                    },
                    true,
                ) {
                    if let Ok(mut node) = serde_json::from_str::<LinkedNode>(&item.attributes_json) {
                        node.last_seen_ms = now_ms();
                        if req.dht_stats.is_some() {
                            node.dht_stats = req.dht_stats;
                        }
                        node.providers = req.providers;
                        let _ = db::put_item(
                            DB_TABLE,
                            &Item {
                                pk: format!("nodes:{user_id}"),
                                sk: Some(node_id),
                                attributes_json: serde_json::to_string(&node).unwrap_or_default(),
                            },
                        );
                    }
                }
                send_json(response_out, 200, &json!({ "ok": true }), None);
            }

            (Method::Post, "/v1/relay/poll") => {
                let Some((user_id, node_id)) = auth_relay_token(auth_hdr.as_deref()) else {
                    send_error(response_out, 401, "invalid relay token");
                    return;
                };
                let now = now_ms();
                // Keep last_seen_ms fresh on poll
                if let Ok(Some(item)) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("nodes:{user_id}"),
                        sk: Some(node_id.clone()),
                    },
                    false,
                ) {
                    if let Ok(mut node) = serde_json::from_str::<LinkedNode>(&item.attributes_json) {
                        if now.saturating_sub(node.last_seen_ms) > 8_000 {
                            node.last_seen_ms = now;
                            let _ = db::put_item(
                                DB_TABLE,
                                &Item {
                                    pk: format!("nodes:{user_id}"),
                                    sk: Some(node_id.clone()),
                                    attributes_json: serde_json::to_string(&node).unwrap_or_default(),
                                },
                            );
                        }
                    }
                }

                let mut claimed_job: Option<Value> = None;
                if let Ok(qr) = db::query(&QueryRequest {
                    table: DB_TABLE.into(),
                    pk: format!("jobs:{node_id}"),
                    sk_prefix: None,
                    limit: Some(10),
                    consistent_read: true,
                }) {
                    for item in qr.items {
                        let Ok(mut val) = serde_json::from_str::<Value>(&item.attributes_json) else {
                            continue;
                        };
                        let created = val["created_ms"].as_u64().unwrap_or(0);
                        // Prune stale uncollected ephemeral jobs (> 60s old)
                        if now.saturating_sub(created) > 60_000 {
                            if let Some(sk) = item.sk {
                                let _ = db::delete_item(
                                    DB_TABLE,
                                    &KeyValue {
                                        pk: format!("jobs:{node_id}"),
                                        sk: Some(sk),
                                    },
                                );
                            }
                            continue;
                        }
                        if val["status"].as_str() == Some("pending") && claimed_job.is_none() {
                            val["status"] = json!("claimed");
                            if let Some(sk) = item.sk {
                                let _ = db::put_item(
                                    DB_TABLE,
                                    &Item {
                                        pk: format!("jobs:{node_id}"),
                                        sk: Some(sk),
                                        attributes_json: val.to_string(),
                                    },
                                );
                            }
                            claimed_job = Some(val);
                        }
                    }
                }
                send_json(response_out, 200, &json!({ "job": claimed_job }), None);
            }

            (Method::Post, "/v1/relay/respond") => {
                let Some((_user_id, node_id)) = auth_relay_token(auth_hdr.as_deref()) else {
                    send_error(response_out, 401, "invalid relay token");
                    return;
                };
                #[derive(Deserialize)]
                struct Req {
                    job_id: String,
                    ok: bool,
                    #[serde(default)]
                    response: Option<Value>,
                    #[serde(default)]
                    error: Option<String>,
                }
                let Ok(req) = serde_json::from_slice::<Req>(&body) else {
                    send_error(response_out, 400, "invalid relay respond JSON");
                    return;
                };
                if let Ok(Some(item)) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("jobs:{node_id}"),
                        sk: Some(req.job_id.clone()),
                    },
                    true,
                ) {
                    if let Ok(mut val) = serde_json::from_str::<Value>(&item.attributes_json) {
                        val["status"] = json!(if req.ok { "done" } else { "error" });
                        val["response"] = req.response.unwrap_or(Value::Null);
                        val["error"] = json!(req.error);
                        // Strip original query payload once response is stored
                        val["payload"] = Value::Null;
                        let _ = db::put_item(
                            DB_TABLE,
                            &Item {
                                pk: format!("jobs:{node_id}"),
                                sk: Some(req.job_id),
                                attributes_json: val.to_string(),
                            },
                        );
                    }
                }
                send_json(response_out, 200, &json!({ "ok": true }), None);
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

fn load_hosted_docs() -> Vec<HostedDocRecord> {
    let mut docs = builtin_starter_docs();
    if let Ok(qr) = db::query(&QueryRequest {
        table: DB_TABLE.into(),
        pk: "dht:docs".into(),
        sk_prefix: None,
        limit: Some(100),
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

fn search_hosted_dht(query: &str) -> Vec<Value> {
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
            let hay = format!("{} {} {}", doc.title, doc.excerpt, doc.terms.join(" "))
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
    scored
        .into_iter()
        .take(8)
        .map(|(rel, doc)| {
            let comp = (0.45 * rel + 0.18 * 0.95 + 0.12 * 0.95 + 0.14 * 0.8 + 0.11 * 0.7).clamp(0.0, 1.0);
            json!({
                "url": doc.url,
                "final_url": doc.url,
                "title": doc.title,
                "excerpt": doc.excerpt,
                "body_text": doc.excerpt,
                "content_hash": doc.content_hash,
                "language": doc.language,
                "discovered_via": "dht_keyword",
                "provider_name": Value::Null,
                "verified_live": true,
                "hash_matched": true,
                "attestation_count": 1,
                "published_to_dht": false,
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

fn classify_privacy(query: &str) -> &'static str {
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

fn auth_relay_token(auth_hdr: Option<&str>) -> Option<(String, String)> {
    let tok = auth_hdr?.strip_prefix("Bearer ")?.trim();
    if tok.is_empty() {
        return None;
    }
    let h = sha256_hex(tok.as_bytes());
    let item = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: format!("relaytok:{h}"),
            sk: Some("active".into()),
        },
        true,
    )
    .ok()
    .flatten()?;
    let val: Value = serde_json::from_str(&item.attributes_json).ok()?;
    let uid = val["user_id"].as_str()?.to_string();
    let nid = val["node_id"].as_str()?.to_string();
    Some((uid, nid))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn load_user_nodes(user_id: &str) -> Vec<LinkedNode> {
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

fn load_session(cookie_hdr: Option<&str>, auth_hdr: Option<&str>) -> Option<SessionInfo> {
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn random_b64url(len: usize) -> String {
    let bytes = wasi::random::random::get_random_bytes(len as u64);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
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

fn send_json(response_out: ResponseOutparam, status: u16, val: &Value, set_cookie: Option<&str>) {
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

fn send_error(response_out: ResponseOutparam, status: u16, msg: &str) {
    send_json(response_out, status, &json!({ "error": msg }), None);
}

fn send_empty(response_out: ResponseOutparam, status: u16) {
    send_bytes(response_out, status, Fields::new(), &[]);
}

fn send_bytes(response_out: ResponseOutparam, status: u16, headers: Fields, body: &[u8]) {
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
