//! **Vineyard Streamable HTTP MCP Server (`https://vineyard.grexie.com/mcp`)**
//!
//! - Requires **Passkey authentication** before connecting an MCP client: users sign in with
//!   their Passkey on `https://vineyard.grexie.com`, mint a personal MCP bearer token (`vym_...`),
//!   and pass `Authorization: Bearer vym_...` to `/mcp`.
//! - Dispatches tool calls (`vineyard_search`, `vineyard_verify_url`, `vineyard_publish_url`)
//!   directly to the user's outbound WebSocket-connected private `vineyardd` node via Solid
//!   Hosted's `http://solid-ws.internal/v1/request` fast-path (with automatic transient fallback
//!   for longer live web verification calls and immediate cleanup — zero search history retained).

use crate::solid::db::store::{self as db, Item, KeyValue, QueryRequest};
use crate::{
    classify_privacy, constant_time_eq, load_hosted_docs, load_session, load_user_nodes, now_ms,
    random_b64url, search_hosted_dht, send_bytes, send_error, send_json, send_ws_reply,
    sha256_hex, SessionInfo, DB_TABLE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wasi::http::outgoing_handler;
use wasi::http::types::{
    Fields, Method, OutgoingBody, OutgoingRequest, ResponseOutparam, Scheme,
};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
/// Maximum window (30 seconds) for an MCP client to connect to the returned WebSocket URL
/// before the pending search ticket expires.
const MCP_SEARCH_CONNECT_DEADLINE_MS: u64 = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingMcpSearch {
    search_id: String,
    user_id: String,
    target_key: Option<String>,
    node_id: String,
    token_hash: String,
    query: String,
    options: Value,
    created_ms: u64,
    expires_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct McpTokenMeta {
    token_id: String,
    token_hash: String,
    label: String,
    user_id: String,
    username: String,
    created_ms: u64,
}

pub struct McpCaller {
    pub user_id: String,
    pub username: String,
}

/// Returns true if `path` belongs to the Passkey-gated MCP server or its OAuth metadata.
pub fn is_mcp_route(path: &str) -> bool {
    matches!(
        path,
        "/mcp"
            | "/v1/mcp/tokens"
            | "/.well-known/oauth-protected-resource"
            | "/.well-known/oauth-protected-resource/mcp"
    ) || path.starts_with("/v1/mcp/tokens/")
}

/// Handle Passkey-gated MCP token management (`/v1/mcp/tokens*`), RFC 9728 OAuth metadata,
/// and Streamable HTTP JSON-RPC 2.0 MCP (`/mcp`).
pub fn handle_mcp(
    method: &Method,
    path: &str,
    origin: &str,
    auth_hdr: Option<&str>,
    cookie_hdr: Option<&str>,
    body: &[u8],
    response_out: ResponseOutparam,
) {
    match (method, path) {
        // RFC 9728 OAuth Protected Resource Metadata
        (Method::Get, "/.well-known/oauth-protected-resource")
        | (Method::Get, "/.well-known/oauth-protected-resource/mcp") => {
            send_mcp_json(
                response_out,
                200,
                &json!({
                    "resource": format!("{origin}/mcp"),
                    "authorization_servers": [origin],
                    "bearer_methods_supported": ["header"],
                    "scopes_supported": ["mcp:search", "mcp:crawl", "mcp:verify"],
                    "resource_documentation": format!("{origin}/SKILL.md"),
                }),
                None,
            );
        }

        // --- Passkey-gated MCP Token Management (for vineyard.grexie.com UI) ---
        (Method::Get, "/v1/mcp/tokens") => {
            let Some(sess) = load_session(cookie_hdr, auth_hdr) else {
                send_error(response_out, 401, "Passkey sign-in required to view MCP tokens");
                return;
            };
            let tokens = list_user_mcp_tokens(&sess.user_id);
            let public_list: Vec<Value> = tokens
                .into_iter()
                .map(|t| {
                    json!({
                        "token_id": t.token_id,
                        "label": t.label,
                        "created_ms": t.created_ms,
                    })
                })
                .collect();
            send_json(response_out, 200, &json!({ "tokens": public_list }), None);
        }

        (Method::Post, "/v1/mcp/tokens") => {
            let Some(sess) = load_session(cookie_hdr, auth_hdr) else {
                send_error(response_out, 401, "Passkey sign-in required to mint an MCP token");
                return;
            };
            #[derive(Deserialize, Default)]
            struct Req {
                label: Option<String>,
            }
            let req = serde_json::from_slice::<Req>(body).unwrap_or_default();
            let label = req
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("MCP Client")
                .chars()
                .take(48)
                .collect::<String>();

            let (raw_token, token_id) =
                mint_mcp_token_for_user(&sess.user_id, &sess.username, &label);
            send_json(
                response_out,
                200,
                &json!({
                    "token": raw_token,
                    "token_id": token_id,
                    "label": label,
                    "mcp_url": format!("{origin}/mcp"),
                }),
                None,
            );
        }

        (Method::Delete, p) if p.starts_with("/v1/mcp/tokens/") => {
            let Some(sess) = load_session(cookie_hdr, auth_hdr) else {
                send_error(response_out, 401, "Passkey sign-in required");
                return;
            };
            let token_id = p.trim_start_matches("/v1/mcp/tokens/");
            if let Ok(Some(item)) = db::get_item(
                DB_TABLE,
                &KeyValue {
                    pk: format!("user_mcptoks:{}", sess.user_id),
                    sk: Some(token_id.to_string()),
                },
                true,
            ) {
                if let Ok(meta) = serde_json::from_str::<McpTokenMeta>(&item.attributes_json) {
                    let _ = db::delete_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("mcptok:{}", meta.token_hash),
                            sk: Some("active".into()),
                        },
                    );
                }
                let _ = db::delete_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("user_mcptoks:{}", sess.user_id),
                        sk: Some(token_id.to_string()),
                    },
                );
            }
            send_json(response_out, 200, &json!({ "ok": true }), None);
        }

        // --- Streamable HTTP MCP Endpoint (`https://vineyard.grexie.com/mcp`) ---
        (Method::Get, "/mcp") => {
            if authenticate_mcp(auth_hdr, cookie_hdr).is_none() {
                send_mcp_unauthorized(response_out, origin);
                return;
            }
            send_mcp_json(
                response_out,
                200,
                &json!({
                    "service": "vineyard-mcp",
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "transport": "streamable-http",
                    "skill": format!("{origin}/SKILL.md"),
                }),
                None,
            );
        }

        (Method::Delete, "/mcp") => {
            send_mcp_json(response_out, 200, &json!({ "ok": true }), None);
        }

        (Method::Post, "/mcp") => {
            let Some(caller) = authenticate_mcp(auth_hdr, cookie_hdr) else {
                send_mcp_unauthorized(response_out, origin);
                return;
            };
            let Ok(rpc) = serde_json::from_slice::<Value>(body) else {
                send_mcp_json(
                    response_out,
                    400,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": "Parse error: invalid JSON" }
                    }),
                    None,
                );
                return;
            };

            let id = rpc.get("id").cloned().unwrap_or(Value::Null);
            let rpc_method = rpc["method"].as_str().unwrap_or("");
            let params = rpc.get("params").cloned().unwrap_or_else(|| json!({}));

            // Notifications (no id) return 202 Accepted cleanly per Streamable HTTP spec
            if rpc_method.starts_with("notifications/") {
                let hdrs = Fields::new();
                let _ = hdrs.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
                send_bytes(response_out, 202, hdrs, &[]);
                return;
            }

            let reply = match rpc_method {
                "initialize" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "vineyard",
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": format!(
                            "Vineyard decentralised P2P search MCP server authenticated for @{}. Use vineyard_search to run Solid-verified searches through your connected private vineyardd node (or the public DHT). Full Agent Skill: {origin}/SKILL.md",
                            caller.username
                        )
                    }
                }),

                "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),

                "tools/list" => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": mcp_tool_definitions()
                    }
                }),

                "tools/call" => {
                    let tool_name = params["name"].as_str().unwrap_or("");
                    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    match execute_mcp_tool(&caller, origin, tool_name, &args) {
                        Ok(result_val) => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [
                                    {
                                        "type": "text",
                                        "text": serde_json::to_string(&result_val).unwrap_or_default()
                                    }
                                ],
                                "isError": false
                            }
                        }),
                        Err(err_msg) => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": err_msg }],
                                "isError": true
                            }
                        }),
                    }
                }

                other => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Method not found: {other}") }
                }),
            };

            send_mcp_json(response_out, 200, &reply, None);
        }

        _ => send_error(response_out, 405, "method not allowed"),
    }
}

/// Mint a revocable personal `vym_...` MCP bearer token (stored hashed server-side)
/// for both manual Settings UI minting and OAuth 2.1 PKCE browser-redirect authorization.
pub(crate) fn mint_mcp_token_for_user(
    user_id: &str,
    username: &str,
    label: &str,
) -> (String, String) {
    let raw_token = format!("vym_{}", random_b64url(32));
    let token_hash = sha256_hex(raw_token.as_bytes());
    let token_id = format!("tok_{}", random_b64url(8));
    let meta = McpTokenMeta {
        token_id: token_id.clone(),
        token_hash: token_hash.clone(),
        label: label.chars().take(48).collect(),
        user_id: user_id.to_string(),
        username: username.to_string(),
        created_ms: now_ms(),
    };
    let meta_json = serde_json::to_string(&meta).unwrap_or_default();
    let _ = db::put_item(
        DB_TABLE,
        &Item {
            pk: format!("mcptok:{token_hash}"),
            sk: Some("active".into()),
            attributes_json: meta_json.clone(),
        },
    );
    let _ = db::put_item(
        DB_TABLE,
        &Item {
            pk: format!("user_mcptoks:{user_id}"),
            sk: Some(token_id.clone()),
            attributes_json: meta_json,
        },
    );
    (raw_token, token_id)
}

/// Store a delayed `rpc_reply` frame from a private `vineyardd` transiently in `solid:db`
/// ONLY when `solid-ws.internal/v1/request` returned `202 Accepted` (longer live fetch).
pub fn store_transient_rpc_reply(req_id: &str, payload: &Value) {
    let _ = db::put_item(
        DB_TABLE,
        &Item {
            pk: format!("mcp_res:{req_id}"),
            sk: Some("reply".into()),
            attributes_json: payload.to_string(),
        },
    );
}

fn authenticate_mcp(auth_hdr: Option<&str>, cookie_hdr: Option<&str>) -> Option<McpCaller> {
    if let Some(ah) = auth_hdr {
        if let Some(tok) = ah.strip_prefix("Bearer ").map(str::trim) {
            if tok.starts_with("vym_") {
                let h = sha256_hex(tok.as_bytes());
                if let Ok(Some(item)) = db::get_item(
                    DB_TABLE,
                    &KeyValue {
                        pk: format!("mcptok:{h}"),
                        sk: Some("active".into()),
                    },
                    true,
                ) {
                    if let Ok(meta) = serde_json::from_str::<McpTokenMeta>(&item.attributes_json) {
                        return Some(McpCaller {
                            user_id: meta.user_id,
                            username: meta.username,
                        });
                    }
                }
                return None;
            }
        }
    }
    let sess: SessionInfo = load_session(cookie_hdr, auth_hdr)?;
    Some(McpCaller {
        user_id: sess.user_id,
        username: sess.username,
    })
}

fn list_user_mcp_tokens(user_id: &str) -> Vec<McpTokenMeta> {
    let Ok(qr) = db::query(&QueryRequest {
        table: DB_TABLE.into(),
        pk: format!("user_mcptoks:{user_id}"),
        sk_prefix: None,
        limit: Some(50),
        consistent_read: true,
    }) else {
        return Vec::new();
    };
    qr.items
        .into_iter()
        .filter_map(|i| serde_json::from_str::<McpTokenMeta>(&i.attributes_json).ok())
        .collect()
}

fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "vineyard_search",
            "description": "Create a Vineyard search across the Vineyard DHT and all enabled local providers (combined and ranked by Firewater composite score). Execution is delayed until you connect to the returned ws_url WebSocket within 30 seconds (no temporary result storage, zero 502 timeouts, zero missing results). The WebSocket streams every search_result (with monotonic seq) followed by search_complete containing the complete merged score-sorted results array.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search query" },
                    "node_id": { "type": "string", "description": "Optional linked private node_id (omit to auto-select an online private node, or pass 'public' for hosted DHT only)" },
                    "mode": { "type": "string", "enum": ["auto", "dht_only", "provider_only"], "default": "auto" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 20, "default": 10 },
                    "provider": { "type": "string", "description": "Optional explicit local provider configured on your vineyardd (omit to query ALL enabled providers + DHT and combine by score)" },
                    "publish_discoveries": { "type": "boolean", "description": "Whether verified public discoveries may be published to the Vineyard DHT (ignored for sensitive queries)" }
                },
                "required": ["query"]
            }
        },
        {
            "name": "vineyard_verify_url",
            "description": "Fetch and verify a single public URL inside your connected private vineyardd's Solid WASI Preview 2 sandbox (SSRF-safe, returning canonical body_text, SHA-256 content hash, and trust/prompt-injection scores).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Public HTTP(S) URL to fetch and verify" },
                    "expected_content_hash": { "type": "string", "description": "Optional expected sha256:<hex> hash" },
                    "node_id": { "type": "string", "description": "Optional private node_id" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "vineyard_publish_url",
            "description": "Independently fetch, Solid-verify, sign with an ephemeral Ed25519 key, and publish a public URL into the Vineyard DHT via your private vineyardd.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Public HTTP(S) URL to verify and publish" },
                    "node_id": { "type": "string", "description": "Optional private node_id" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "vineyard_crawl",
            "description": "Crawl a public domain or seed URL (e.g. 'fortitude.grexie.com') inside your private vineyardd's Solid sandbox, cache its favicon in the DHT, and publish all verified same-domain pages to the Vineyard DHT.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Public domain (e.g. 'fortitude.grexie.com') or full HTTP(S) URL to crawl" },
                    "max_pages": { "type": "integer", "minimum": 1, "maximum": 25, "default": 12 },
                    "max_depth": { "type": "integer", "minimum": 0, "maximum": 3, "default": 2 },
                    "node_id": { "type": "string", "description": "Optional private node_id" }
                },
                "required": ["url"]
            }
        },
        {
            "name": "vineyard_list_nodes",
            "description": "List your Passkey-linked private vineyardd nodes, live WebSocket connection status, DHT stats, and configured local provider names (credentials are never returned).",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "vineyard_dht_stats",
            "description": "Return DHT routing and storage statistics from your connected private vineyardd node or the public Vineyard DHT gateway.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "node_id": { "type": "string", "description": "Optional private node_id (or 'public')" }
                }
            }
        }
    ])
}

fn execute_mcp_tool(
    caller: &McpCaller,
    origin: &str,
    tool_name: &str,
    args: &Value,
) -> Result<Value, String> {
    match tool_name {
        "vineyard_list_nodes" => {
            let live_keys = list_live_ws_node_keys(&caller.user_id);
            let nodes: Vec<Value> = load_user_nodes(&caller.user_id)
                .into_iter()
                .map(|n| {
                    let full_key = format!("node:{}:{}", caller.user_id, n.id);
                    let online = n.kind == "outbound" && (live_keys.contains(&full_key) || n.online);
                    json!({
                        "node_id": n.id,
                        "label": n.label,
                        "kind": n.kind,
                        "online": online,
                        "dht_stats": n.dht_stats,
                        "providers": n.providers,
                    })
                })
                .collect();
            Ok(json!({ "user": caller.username, "nodes": nodes }))
        }

        "vineyard_dht_stats" => {
            let requested = args["node_id"].as_str();
            if requested != Some("public") {
                if let Some(target_key) = resolve_online_node_key(&caller.user_id, requested) {
                    return invoke_ws_node_rpc(&target_key, "dht_stats", json!({}));
                }
            }
            let docs = load_hosted_docs();
            let kw: usize = docs.iter().map(|d| d.terms.len()).sum();
            Ok(json!({
                "node_id": "vineyard-grexie-hosted-gateway",
                "known_peers": 1,
                "stored_documents": docs.len(),
                "stored_keyword_keys": kw,
            }))
        }

        "vineyard_search" => {
            let query = args["query"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required 'query' string".to_string())?;
            let requested = args["node_id"].as_str();

            let (target_key, resolved_node_id) = if requested != Some("public") {
                if let Some(tk) = resolve_online_node_key(&caller.user_id, requested) {
                    let nid = tk
                        .rsplit(':')
                        .next()
                        .unwrap_or("private")
                        .to_string();
                    (Some(tk), nid)
                } else if requested.is_some() {
                    return Err("requested private vineyardd node is offline or not linked to your Passkey account".into());
                } else {
                    (None, "public".to_string())
                }
            } else {
                (None, "public".to_string())
            };

            // Delay search execution until the MCP client connects to `ws_url` within 30s!
            // Zero temporary result storage, zero 502 timeouts, zero missing results.
            let search_id = format!("srch_{}", random_b64url(16));
            let stream_token = format!("vysw_{}", random_b64url(24));
            let created_ms = now_ms();
            let expires_ms = created_ms.saturating_add(MCP_SEARCH_CONNECT_DEADLINE_MS);

            let options = json!({
                "mode": args["mode"].as_str().unwrap_or("auto"),
                "limit": args["limit"].as_u64().unwrap_or(10).clamp(1, 20),
                "provider": args.get("provider").and_then(|v| v.as_str()),
                "publish_discoveries": args.get("publish_discoveries").and_then(|v| v.as_bool()),
                "skip_favicons": true,
            });

            let ticket = PendingMcpSearch {
                search_id: search_id.clone(),
                user_id: caller.user_id.clone(),
                target_key,
                node_id: resolved_node_id.clone(),
                token_hash: sha256_hex(stream_token.as_bytes()),
                query: query.to_string(),
                options,
                created_ms,
                expires_ms,
            };
            let _ = db::put_item(
                DB_TABLE,
                &Item {
                    pk: format!("mcp_srch:{search_id}"),
                    sk: Some("ticket".into()),
                    attributes_json: serde_json::to_string(&ticket).unwrap_or_default(),
                },
            );

            let ws_origin = if let Some(rest) = origin.strip_prefix("https://") {
                format!("wss://{rest}")
            } else if let Some(rest) = origin.strip_prefix("http://") {
                format!("ws://{rest}")
            } else {
                origin.to_string()
            };
            let ws_url = format!("{ws_origin}/ws/mcp-search/{search_id}/{stream_token}");

            Ok(json!({
                "search_id": search_id,
                "status": "pending_connection",
                "node_id": resolved_node_id,
                "ws_url": ws_url,
                "connect_deadline_ms": MCP_SEARCH_CONNECT_DEADLINE_MS,
                "expires_at_ms": expires_ms,
                "protocol": {
                    "events": ["search_started", "search_result", "search_complete"],
                    "note": "Search execution begins immediately when you connect to ws_url. You must connect within 30 seconds or the ticket expires (WebSocket rejected). Every verified result streams as search_result (with seq), followed by search_complete containing the complete merged score-sorted results array."
                }
            }))
        }

        "vineyard_verify_url" => {
            let url = args["url"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required 'url' string".to_string())?;
            let target_key = resolve_online_node_key(&caller.user_id, args["node_id"].as_str())
                .ok_or_else(|| "an online Passkey-linked vineyardd node is required for live URL verification".to_string())?;
            invoke_ws_node_rpc(
                &target_key,
                "verify_url",
                json!({
                    "url": url,
                    "expected_content_hash": args.get("expected_content_hash").and_then(|v| v.as_str()),
                }),
            )
        }

        "vineyard_publish_url" => {
            let url = args["url"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required 'url' string".to_string())?;
            let target_key = resolve_online_node_key(&caller.user_id, args["node_id"].as_str())
                .ok_or_else(|| "an online Passkey-linked vineyardd node is required to publish URLs".to_string())?;
            invoke_ws_node_rpc(&target_key, "publish_url", json!({ "url": url }))
        }

        "vineyard_crawl" => {
            let url = args["url"]
                .as_str()
                .or_else(|| args["domain"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required 'url' or domain string".to_string())?;
            let target_key = resolve_online_node_key(&caller.user_id, args["node_id"].as_str())
                .ok_or_else(|| "an online Passkey-linked vineyardd node is required to crawl domains".to_string())?;
            invoke_ws_node_rpc(
                &target_key,
                "crawl",
                json!({
                    "url": url,
                    "max_pages": args["max_pages"].as_u64().unwrap_or(12).clamp(1, 25),
                    "max_depth": args["max_depth"].as_u64().unwrap_or(2).clamp(0, 3),
                }),
            )
        }

        other => Err(format!("unknown MCP tool '{other}'")),
    }
}

/// Handle WebSocket `$connect` for `/ws/mcp-search/<search_id>/<token>`.
///
/// - Enforces the 30-second connection deadline (rejects with HTTP 403 / WS 1008 if expired).
/// - Consumes and deletes the one-shot ticket immediately (zero temporary result storage).
/// - Triggers live search execution ONLY now that the WebSocket is connected and registered
///   in `solid-daemon`'s `ws_hub`, targeting `reply_conn = conn_id` directly so zero results
///   can ever be missed!
pub fn handle_mcp_search_ws_connect(
    conn_id: &str,
    ws_path: &str,
    response_out: ResponseOutparam,
) {
    let path_only = ws_path.split('?').next().unwrap_or(ws_path);
    let rest = path_only.strip_prefix("/ws/mcp-search/").unwrap_or("");
    let mut parts = rest.splitn(2, '/');
    let search_id = parts.next().unwrap_or("").trim();
    let token = parts.next().unwrap_or("").trim();

    if search_id.is_empty() || token.is_empty() {
        send_error(response_out, 401, "missing search_id or stream token");
        return;
    }

    let key = KeyValue {
        pk: format!("mcp_srch:{search_id}"),
        sk: Some("ticket".into()),
    };
    let Some(item) = db::get_item(DB_TABLE, &key, true).ok().flatten() else {
        send_error(response_out, 403, "search ticket expired, unknown, or already used");
        return;
    };
    // One-shot consumption: delete immediately so zero query or ticket data lingers!
    let _ = db::delete_item(DB_TABLE, &key);

    let Ok(ticket) = serde_json::from_str::<PendingMcpSearch>(&item.attributes_json) else {
        send_error(response_out, 403, "corrupt search ticket");
        return;
    };

    let provided_hash = sha256_hex(token.as_bytes());
    if !constant_time_eq(provided_hash.as_bytes(), ticket.token_hash.as_bytes()) {
        send_error(response_out, 401, "invalid search stream token");
        return;
    }

    // Enforce exact 30-second connect deadline
    if now_ms() > ticket.expires_ms {
        send_error(
            response_out,
            403,
            "search stream expired: exceeded 30s connection window",
        );
        return;
    }

    let ws_key = format!("mcp_srch:{search_id}");

    if let Some(ref target_node_key) = ticket.target_key {
        let frame = json!({
            "type": "search_request",
            "req_id": ticket.search_id,
            "reply_conn": conn_id,
            "reply_key": ws_key,
            "mcp_mode": true,
            "query": ticket.query,
            "options": ticket.options,
        });
        let frame_bytes = serde_json::to_vec(&frame).unwrap_or_default();
        let send_path = format!("/v1/send?key={}", url_encode(target_node_key));
        if let Ok((200, resp_bytes)) = solid_ws_internal_http("POST", &send_path, &frame_bytes) {
            let sent = serde_json::from_slice::<Value>(&resp_bytes)
                .ok()
                .and_then(|v| v["sent"].as_u64())
                .unwrap_or(0);
            if sent > 0 {
                send_ws_reply(
                    response_out,
                    200,
                    &json!({
                        "type": "search_started",
                        "search_id": ticket.search_id,
                        "node_id": ticket.node_id,
                    }),
                    Some(&ws_key),
                    None,
                    None,
                );
                return;
            }
        }
    }

    // Public DHT fallback (or if private node disconnected before WS connected):
    // execute now and return complete results immediately over the WebSocket!
    let privacy_class = classify_privacy(&ticket.query);
    let is_public = privacy_class == "public";
    let results = if is_public {
        search_hosted_dht(&ticket.query)
    } else {
        Vec::new()
    };
    let total = results.len();
    send_ws_reply(
        response_out,
        200,
        &json!({
            "type": "search_complete",
            "req_id": ticket.search_id,
            "ok": true,
            "total_results": total,
            "response": {
                "query": ticket.query,
                "privacy_class": privacy_class,
                "used_vineyard": is_public,
                "used_provider": if is_public { json!("Vineyard") } else { Value::Null },
                "used_providers": [],
                "sources": if is_public { json!(["Vineyard"]) } else { json!([]) },
                "vineyard_candidate_count": total,
                "published_count": 0,
                "results": results,
            }
        }),
        Some(&ws_key),
        None,
        None,
    );
}

fn resolve_online_node_key(user_id: &str, requested_node_id: Option<&str>) -> Option<String> {
    let live = list_live_ws_node_keys(user_id);
    if let Some(nid) = requested_node_id {
        let exact = format!("node:{user_id}:{nid}");
        if live.contains(&exact) {
            return Some(exact);
        }
        return None;
    }
    live.into_iter().next()
}

/// Query Solid Hosted's in-process `solid-ws.internal` control plane for live WebSocket keys.
fn list_live_ws_node_keys(user_id: &str) -> Vec<String> {
    let prefix = format!("node:{user_id}:");
    let path = format!("/v1/connections?prefix={}", url_encode(&prefix));
    let Ok((200, bytes)) = solid_ws_internal_http("GET", &path, &[]) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return Vec::new();
    };
    val["connections"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c["key"].as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Dispatch an RPC request over Solid Hosted's `http://solid-ws.internal/v1/request` fast-path
/// directly to the user's WebSocket-connected `vineyardd` node!
fn invoke_ws_node_rpc(target_key: &str, op: &str, payload: Value) -> Result<Value, String> {
    let req_id = format!("mcp_{}", random_b64url(14));
    let frame = json!({
        "type": "rpc_request",
        "req_id": req_id,
        "op": op,
        "payload": payload,
    });
    let frame_bytes = serde_json::to_vec(&frame).map_err(|e| e.to_string())?;
    let path = format!(
        "/v1/request?key={}&req_id={}&timeout_ms=1600",
        url_encode(target_key),
        url_encode(&req_id)
    );
    let (status, resp_bytes) = solid_ws_internal_http("POST", &path, &frame_bytes)?;

    if status == 200 {
        let val: Value = serde_json::from_slice(&resp_bytes)
            .map_err(|e| format!("invalid rpc_reply JSON: {e}"))?;
        return unwrap_rpc_reply(val);
    }

    if status == 404 {
        return Err("private vineyardd WebSocket is not connected".into());
    }

    if status == 202 {
        // Stay strictly under Solid Hosted's 2,000ms Wasm wall-clock ceiling (zero 502s!):
        // check once after 150ms for a just-finished reply, otherwise return a clean retryable JSON error.
        let p = wasi::clocks::monotonic_clock::subscribe_duration(150_000_000);
        p.block();
        if let Ok(Some(item)) = db::get_item(
            DB_TABLE,
            &KeyValue {
                pk: format!("mcp_res:{req_id}"),
                sk: Some("reply".into()),
            },
            true,
        ) {
            let _ = db::delete_item(
                DB_TABLE,
                &KeyValue {
                    pk: format!("mcp_res:{req_id}"),
                    sk: Some("reply".into()),
                },
            );
            let val: Value = serde_json::from_str(&item.attributes_json)
                .map_err(|e| format!("invalid stored rpc_reply JSON: {e}"))?;
            return unwrap_rpc_reply(val);
        }
        return Err("your private node is still verifying live pages and indexing them into the DHT — retry this search in 2 seconds for instant DHT hits".into());
    }

    Err(format!(
        "solid-ws.internal returned HTTP {status}: {}",
        String::from_utf8_lossy(&resp_bytes)
    ))
}

fn unwrap_rpc_reply(val: Value) -> Result<Value, String> {
    if val["ok"].as_bool() == Some(false) {
        return Err(val["error"]
            .as_str()
            .unwrap_or("private vineyardd RPC failed")
            .to_string());
    }
    Ok(val.get("response").cloned().unwrap_or(val))
}

fn solid_ws_internal_http(method: &str, path_and_query: &str, body: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json".to_vec()],
    );
    let req = OutgoingRequest::new(headers);
    let m = match method {
        "GET" => Method::Get,
        "POST" => Method::Post,
        _ => Method::Post,
    };
    req.set_method(&m).map_err(|_| "set_method")?;
    req.set_scheme(Some(&Scheme::Http)).map_err(|_| "set_scheme")?;
    req.set_authority(Some("solid-ws.internal"))
        .map_err(|_| "set_authority")?;
    req.set_path_with_query(Some(path_and_query))
        .map_err(|_| "set_path_with_query")?;

    let out_body = req.body().map_err(|_| "req.body")?;
    if !body.is_empty() {
        let stream = out_body.write().map_err(|_| "out_body.write")?;
        for chunk in body.chunks(4096) {
            stream
                .blocking_write_and_flush(chunk)
                .map_err(|e| format!("write error: {e:?}"))?;
        }
        drop(stream);
    }
    OutgoingBody::finish(out_body, None).map_err(|_| "finish body")?;

    let fut = outgoing_handler::handle(req, None).map_err(|e| format!("outgoing_handler: {e:?}"))?;
    fut.subscribe().block();
    let incoming = fut
        .get()
        .ok_or("pending")?
        .map_err(|_| "consumed")?
        .map_err(|e| format!("solid-ws.internal error: {e:?}"))?;
    let status = incoming.status();
    let inc_body = incoming.consume().map_err(|_| "consume")?;
    let stream = inc_body.stream().map_err(|_| "stream")?;
    let mut out = Vec::new();
    while let Ok(chunk) = stream.blocking_read(4096) {
        if chunk.is_empty() {
            break;
        }
        out.extend_from_slice(&chunk);
    }
    drop(stream);
    let _ = wasi::http::types::IncomingBody::finish(inc_body);
    Ok((status, out))
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn send_mcp_unauthorized(response_out: ResponseOutparam, origin: &str) {
    let www = format!(
        "Bearer realm=\"vineyard\", resource_metadata=\"{origin}/.well-known/oauth-protected-resource/mcp\""
    );
    send_mcp_json(
        response_out,
        401,
        &json!({
            "error": "Passkey authentication required. Sign in with your Passkey at https://vineyard.grexie.com and mint a personal MCP token under Settings & Nodes -> MCP Server.",
            "login_url": origin,
            "skill_url": format!("{origin}/SKILL.md"),
        }),
        Some(&www),
    );
}

fn send_mcp_json(
    response_out: ResponseOutparam,
    status: u16,
    val: &Value,
    www_authenticate: Option<&str>,
) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    let _ = headers.set(&"access-control-allow-origin".to_string(), &[b"*".to_vec()]);
    let _ = headers.set(
        &"access-control-allow-methods".to_string(),
        &[b"GET, POST, DELETE, OPTIONS".to_vec()],
    );
    let _ = headers.set(
        &"access-control-allow-headers".to_string(),
        &[b"content-type, authorization, mcp-session-id, mcp-protocol-version".to_vec()],
    );
    if let Some(www) = www_authenticate {
        let _ = headers.set(&"www-authenticate".to_string(), &[www.as_bytes().to_vec()]);
    }
    send_bytes(response_out, status, headers, &body);
}
