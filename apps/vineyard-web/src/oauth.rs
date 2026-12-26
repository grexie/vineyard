//! **Vineyard OAuth 2.1 + PKCE + Dynamic Client Registration for MCP Clients**
//!
//! Enables AI agents and MCP clients (such as GrokBot, Claude, Cursor, etc.) to discover
//! `https://vineyard.grexie.com/mcp`, dynamically register a client (`POST /oauth/register`),
//! redirect the user to a Passkey consent screen (`GET /oauth/authorize`), and exchange the
//! PKCE-verified authorization code (`POST /oauth/token`) for a revocable personal `vym_...`
//! MCP bearer token + `vyr_...` refresh token.

use crate::mcp::mint_mcp_token_for_user;
use crate::solid::db::store::{self as db, Item, KeyValue};
use crate::{
    load_session, now_ms, percent_decode, query_param, random_b64url, send_bytes, send_error,
    send_json, sha256_hex, DB_TABLE,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use wasi::http::types::{Fields, Method, ResponseOutparam};

const OAUTH_CODE_TTL_MS: u64 = 5 * 60 * 1000;
const OAUTH_ACCESS_TTL_SECS: u64 = 30 * 24 * 3600;
const DEFAULT_SCOPE: &str = "mcp:search mcp:crawl mcp:verify";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OAuthClientRecord {
    client_id: String,
    client_name: String,
    redirect_uris: Vec<String>,
    token_endpoint_auth_method: String,
    created_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OAuthCodeRecord {
    user_id: String,
    username: String,
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: String,
    scope: String,
    expires_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OAuthRefreshRecord {
    user_id: String,
    username: String,
    client_id: String,
    client_name: String,
    scope: String,
    created_ms: u64,
}

pub fn is_oauth_route(path: &str) -> bool {
    matches!(
        path,
        "/.well-known/oauth-authorization-server"
            | "/.well-known/openid-configuration"
            | "/oauth/register"
            | "/oauth/authorize"
            | "/oauth/authorize/approve"
            | "/oauth/token"
    )
}

pub fn handle_oauth(
    method: &Method,
    path: &str,
    query_str: &str,
    origin: &str,
    auth_hdr: Option<&str>,
    cookie_hdr: Option<&str>,
    body: &[u8],
    response_out: ResponseOutparam,
) {
    match (method, path) {
        // RFC 8414 OAuth 2.1 Authorization Server Metadata
        (Method::Get, "/.well-known/oauth-authorization-server")
        | (Method::Get, "/.well-known/openid-configuration") => {
            send_oauth_json(
                response_out,
                200,
                &json!({
                    "issuer": origin,
                    "authorization_endpoint": format!("{origin}/oauth/authorize"),
                    "token_endpoint": format!("{origin}/oauth/token"),
                    "registration_endpoint": format!("{origin}/oauth/register"),
                    "response_types_supported": ["code"],
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                    "code_challenge_methods_supported": ["S256"],
                    "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
                    "scopes_supported": ["mcp:search", "mcp:crawl", "mcp:verify"],
                    "service_documentation": format!("{origin}/SKILL.md"),
                }),
            );
        }

        // RFC 7591 Dynamic Client Registration
        (Method::Post, "/oauth/register") => {
            let Ok(req) = serde_json::from_slice::<Value>(body) else {
                send_oauth_error(response_out, 400, "invalid_client_metadata", "invalid JSON");
                return;
            };
            let redirect_uris: Vec<String> = req["redirect_uris"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                        .filter(|u| is_safe_redirect_uri(u))
                        .collect()
                })
                .unwrap_or_default();
            if redirect_uris.is_empty() {
                send_oauth_error(
                    response_out,
                    400,
                    "invalid_redirect_uri",
                    "at least one valid https://, localhost, or app-scheme redirect_uri is required",
                );
                return;
            }
            let client_name = req["client_name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("MCP Client")
                .chars()
                .take(64)
                .collect::<String>();
            let auth_method = req["token_endpoint_auth_method"]
                .as_str()
                .unwrap_or("none")
                .to_string();
            let client_id = format!("vyc_{}", random_b64url(16));
            let now = now_ms();
            let rec = OAuthClientRecord {
                client_id: client_id.clone(),
                client_name: client_name.clone(),
                redirect_uris: redirect_uris.clone(),
                token_endpoint_auth_method: auth_method.clone(),
                created_ms: now,
            };
            let _ = db::put_item(
                DB_TABLE,
                &Item {
                    pk: format!("oauth_client:{client_id}"),
                    sk: Some("meta".into()),
                    attributes_json: serde_json::to_string(&rec).unwrap_or_default(),
                },
            );
            send_oauth_json(
                response_out,
                201,
                &json!({
                    "client_id": client_id,
                    "client_id_issued_at": now / 1000,
                    "client_name": client_name,
                    "redirect_uris": redirect_uris,
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": auth_method,
                }),
            );
        }

        // OAuth 2.1 Passkey Browser Authorization / Consent Screen
        (Method::Get, "/oauth/authorize") => {
            let response_type = query_param(query_str, "response_type")
                .map(|s| percent_decode(&s))
                .unwrap_or_default();
            let client_id = query_param(query_str, "client_id")
                .map(|s| percent_decode(&s))
                .unwrap_or_default();
            let redirect_uri = query_param(query_str, "redirect_uri")
                .map(|s| percent_decode(&s))
                .unwrap_or_default();
            let state = query_param(query_str, "state")
                .map(|s| percent_decode(&s))
                .unwrap_or_default();
            let code_challenge = query_param(query_str, "code_challenge")
                .map(|s| percent_decode(&s))
                .unwrap_or_default();
            let code_challenge_method = query_param(query_str, "code_challenge_method")
                .map(|s| percent_decode(&s))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "S256".into());
            let scope = query_param(query_str, "scope")
                .map(|s| percent_decode(&s))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_SCOPE.into());
            let resource = query_param(query_str, "resource")
                .map(|s| percent_decode(&s))
                .unwrap_or_default();

            if response_type != "code" || client_id.is_empty() || !is_safe_redirect_uri(&redirect_uri)
            {
                send_error(
                    response_out,
                    400,
                    "invalid OAuth authorize request: response_type=code, client_id, and valid redirect_uri are required",
                );
                return;
            }

            let client_name = match load_oauth_client(&client_id) {
                Some(c) => {
                    if !c.redirect_uris.iter().any(|u| u == &redirect_uri) {
                        send_error(response_out, 400, "redirect_uri does not match registered client");
                        return;
                    }
                    c.client_name
                }
                None => derive_client_label(&client_id, &redirect_uri),
            };

            let html = render_consent_html(
                &client_id,
                &client_name,
                &redirect_uri,
                &state,
                &code_challenge,
                &code_challenge_method,
                &scope,
                &resource,
            );
            let headers = Fields::new();
            let _ = headers.set(
                &"content-type".to_string(),
                &[b"text/html; charset=utf-8".to_vec()],
            );
            let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
            let _ = headers.set(&"referrer-policy".to_string(), &[b"no-referrer".to_vec()]);
            send_bytes(response_out, 200, headers, html.as_bytes());
        }

        // Passkey-Authenticated Consent Approval -> Issues Single-Use PKCE Authorization Code
        (Method::Post, "/oauth/authorize/approve") => {
            let Some(sess) = load_session(cookie_hdr, auth_hdr) else {
                send_error(response_out, 401, "Passkey sign-in required to authorize MCP client");
                return;
            };
            #[derive(Deserialize)]
            struct ApproveReq {
                client_id: String,
                #[serde(default)]
                client_name: String,
                redirect_uri: String,
                #[serde(default)]
                state: String,
                #[serde(default)]
                code_challenge: String,
                #[serde(default = "default_s256")]
                code_challenge_method: String,
                #[serde(default)]
                scope: String,
            }
            fn default_s256() -> String {
                "S256".into()
            }
            let Ok(req) = serde_json::from_slice::<ApproveReq>(body) else {
                send_error(response_out, 400, "invalid approval JSON");
                return;
            };
            if req.client_id.trim().is_empty() || !is_safe_redirect_uri(&req.redirect_uri) {
                send_error(response_out, 400, "invalid client_id or redirect_uri");
                return;
            }
            if let Some(c) = load_oauth_client(&req.client_id) {
                if !c.redirect_uris.iter().any(|u| u == &req.redirect_uri) {
                    send_error(response_out, 400, "redirect_uri mismatch");
                    return;
                }
            }

            let raw_code = format!("vycode_{}", random_b64url(32));
            let code_hash = sha256_hex(raw_code.as_bytes());
            let label = if req.client_name.trim().is_empty() {
                derive_client_label(&req.client_id, &req.redirect_uri)
            } else {
                req.client_name.trim().chars().take(48).collect()
            };
            let scope = if req.scope.trim().is_empty() {
                DEFAULT_SCOPE.to_string()
            } else {
                req.scope.trim().to_string()
            };
            let code_rec = OAuthCodeRecord {
                user_id: sess.user_id,
                username: sess.username,
                client_id: req.client_id,
                client_name: label,
                redirect_uri: req.redirect_uri.clone(),
                code_challenge: req.code_challenge,
                code_challenge_method: req.code_challenge_method,
                scope,
                expires_ms: now_ms().saturating_add(OAUTH_CODE_TTL_MS),
            };
            let _ = db::put_item(
                DB_TABLE,
                &Item {
                    pk: format!("oauth_code:{code_hash}"),
                    sk: Some("pending".into()),
                    attributes_json: serde_json::to_string(&code_rec).unwrap_or_default(),
                },
            );

            let sep = if req.redirect_uri.contains('?') { "&" } else { "?" };
            let mut redirect_to = format!("{}{sep}code={}", req.redirect_uri, url_encode(&raw_code));
            if !req.state.is_empty() {
                redirect_to.push_str("&state=");
                redirect_to.push_str(&url_encode(&req.state));
            }
            send_json(response_out, 200, &json!({ "redirect_to": redirect_to }), None);
        }

        // OAuth 2.1 Token Endpoint (supports application/x-www-form-urlencoded AND application/json)
        (Method::Post, "/oauth/token") => {
            let params = parse_token_request_params(body);
            let grant_type = params.get("grant_type").map(String::as_str).unwrap_or("");

            match grant_type {
                "authorization_code" => {
                    let code = params.get("code").map(String::as_str).unwrap_or("");
                    let redirect_uri = params.get("redirect_uri").map(String::as_str).unwrap_or("");
                    let client_id = params.get("client_id").map(String::as_str).unwrap_or("");
                    let code_verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");

                    if code.is_empty() {
                        send_oauth_error(response_out, 400, "invalid_request", "missing code");
                        return;
                    }
                    let code_hash = sha256_hex(code.as_bytes());
                    let Some(item) = db::get_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("oauth_code:{code_hash}"),
                            sk: Some("pending".into()),
                        },
                        true,
                    )
                    .ok()
                    .flatten() else {
                        send_oauth_error(response_out, 400, "invalid_grant", "unknown or already used code");
                        return;
                    };
                    // Single-use code: delete immediately!
                    let _ = db::delete_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("oauth_code:{code_hash}"),
                            sk: Some("pending".into()),
                        },
                    );
                    let Ok(rec) = serde_json::from_str::<OAuthCodeRecord>(&item.attributes_json) else {
                        send_oauth_error(response_out, 400, "invalid_grant", "corrupt code record");
                        return;
                    };
                    if rec.expires_ms <= now_ms() {
                        send_oauth_error(response_out, 400, "invalid_grant", "authorization code expired");
                        return;
                    }
                    if !client_id.is_empty() && client_id != rec.client_id {
                        send_oauth_error(response_out, 400, "invalid_grant", "client_id mismatch");
                        return;
                    }
                    if !redirect_uri.is_empty() && redirect_uri != rec.redirect_uri {
                        send_oauth_error(response_out, 400, "invalid_grant", "redirect_uri mismatch");
                        return;
                    }
                    // Verify PKCE S256 challenge when present
                    if !rec.code_challenge.is_empty() {
                        if code_verifier.is_empty() {
                            send_oauth_error(response_out, 400, "invalid_grant", "missing code_verifier");
                            return;
                        }
                        let computed = if rec.code_challenge_method.eq_ignore_ascii_case("plain") {
                            code_verifier.to_string()
                        } else {
                            URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()))
                        };
                        if computed != rec.code_challenge {
                            send_oauth_error(response_out, 400, "invalid_grant", "PKCE verification failed");
                            return;
                        }
                    }

                    // Mint a real revocable `vym_...` MCP token bound to this user & client name
                    let (access_token, _token_id) =
                        mint_mcp_token_for_user(&rec.user_id, &rec.username, &rec.client_name);
                    let refresh_token = format!("vyr_{}", random_b64url(32));
                    let refresh_hash = sha256_hex(refresh_token.as_bytes());
                    let refresh_rec = OAuthRefreshRecord {
                        user_id: rec.user_id,
                        username: rec.username,
                        client_id: rec.client_id,
                        client_name: rec.client_name,
                        scope: rec.scope.clone(),
                        created_ms: now_ms(),
                    };
                    let _ = db::put_item(
                        DB_TABLE,
                        &Item {
                            pk: format!("oauth_refresh:{refresh_hash}"),
                            sk: Some("active".into()),
                            attributes_json: serde_json::to_string(&refresh_rec).unwrap_or_default(),
                        },
                    );

                    send_oauth_json(
                        response_out,
                        200,
                        &json!({
                            "access_token": access_token,
                            "token_type": "Bearer",
                            "expires_in": OAUTH_ACCESS_TTL_SECS,
                            "refresh_token": refresh_token,
                            "scope": rec.scope,
                        }),
                    );
                }

                "refresh_token" => {
                    let rt = params.get("refresh_token").map(String::as_str).unwrap_or("");
                    if !rt.starts_with("vyr_") {
                        send_oauth_error(response_out, 400, "invalid_grant", "invalid refresh_token");
                        return;
                    }
                    let h = sha256_hex(rt.as_bytes());
                    let Some(item) = db::get_item(
                        DB_TABLE,
                        &KeyValue {
                            pk: format!("oauth_refresh:{h}"),
                            sk: Some("active".into()),
                        },
                        true,
                    )
                    .ok()
                    .flatten() else {
                        send_oauth_error(response_out, 400, "invalid_grant", "unknown refresh_token");
                        return;
                    };
                    let Ok(rec) = serde_json::from_str::<OAuthRefreshRecord>(&item.attributes_json) else {
                        send_oauth_error(response_out, 400, "invalid_grant", "invalid refresh record");
                        return;
                    };
                    let (access_token, _) =
                        mint_mcp_token_for_user(&rec.user_id, &rec.username, &rec.client_name);
                    send_oauth_json(
                        response_out,
                        200,
                        &json!({
                            "access_token": access_token,
                            "token_type": "Bearer",
                            "expires_in": OAUTH_ACCESS_TTL_SECS,
                            "refresh_token": rt,
                            "scope": rec.scope,
                        }),
                    );
                }

                _ => send_oauth_error(
                    response_out,
                    400,
                    "unsupported_grant_type",
                    "supported grant_types: authorization_code, refresh_token",
                ),
            }
        }

        _ => send_error(response_out, 405, "method not allowed"),
    }
}

fn load_oauth_client(client_id: &str) -> Option<OAuthClientRecord> {
    let item = db::get_item(
        DB_TABLE,
        &KeyValue {
            pk: format!("oauth_client:{client_id}"),
            sk: Some("meta".into()),
        },
        true,
    )
    .ok()
    .flatten()?;
    serde_json::from_str::<OAuthClientRecord>(&item.attributes_json).ok()
}

fn is_safe_redirect_uri(uri: &str) -> bool {
    let u = uri.trim();
    if u.is_empty() || u.len() > 1024 || u.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = u.to_ascii_lowercase();
    if lower.starts_with("javascript:") || lower.starts_with("data:") || lower.starts_with("vbscript:") {
        return false;
    }
    if lower.starts_with("https://")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://localhost/")
        || lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://127.0.0.1/")
        || lower.starts_with("http://[::1]:")
    {
        return true;
    }
    // Allow native app custom URL schemes (e.g. grokbot://callback, cursor://...)
    if let Some((scheme, rest)) = u.split_once("://") {
        return !scheme.is_empty()
            && !rest.is_empty()
            && scheme != "http"
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    }
    false
}

fn derive_client_label(client_id: &str, redirect_uri: &str) -> String {
    if let Some(rest) = redirect_uri.strip_prefix("https://").or_else(|| redirect_uri.strip_prefix("http://")) {
        if let Some(host) = rest.split(['/', ':']).next().filter(|h| !h.is_empty()) {
            return host.chars().take(48).collect();
        }
    }
    if let Some((scheme, _)) = redirect_uri.split_once("://") {
        if !scheme.is_empty() && scheme != "http" && scheme != "https" {
            return scheme.chars().take(48).collect();
        }
    }
    client_id.chars().take(32).collect()
}

fn parse_token_request_params(body: &[u8]) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    let trimmed = std::str::from_utf8(body).unwrap_or("").trim();
    if trimmed.starts_with('{') {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    map.insert(k, s.to_string());
                }
            }
            return map;
        }
    }
    for pair in trimmed.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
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

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn send_oauth_json(response_out: ResponseOutparam, status: u16, val: &Value) {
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
        &[b"GET, POST, OPTIONS".to_vec()],
    );
    let _ = headers.set(
        &"access-control-allow-headers".to_string(),
        &[b"content-type, authorization".to_vec()],
    );
    send_bytes(response_out, status, headers, &body);
}

fn send_oauth_error(response_out: ResponseOutparam, status: u16, code: &str, desc: &str) {
    send_oauth_json(
        response_out,
        status,
        &json!({
            "error": code,
            "error_description": desc,
        }),
    );
}

#[allow(clippy::too_many_arguments)]
fn render_consent_html(
    client_id: &str,
    client_name: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    scope: &str,
    resource: &str,
) -> String {
    let redirect_host = derive_client_label(client_id, redirect_uri);
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize {cname} — Vineyard</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg?v=11" />
  <meta name="referrer" content="no-referrer" />
  <link rel="stylesheet" href="/styles.css?v=11" />
</head>
<body class="mode-home">
  <main
    class="home-stage"
    id="oauth-app"
    data-client-id="{cid}"
    data-client-name="{cname}"
    data-redirect-uri="{ruri}"
    data-state="{st}"
    data-code-challenge="{cc}"
    data-code-challenge-method="{ccm}"
    data-scope="{sc}"
    data-resource="{res}"
  >
    <div class="modal" style="max-width:460px; text-align:left;">
      <div class="modal-header">
        <div style="display:flex; align-items:center; gap:0.65rem;">
          <img src="/favicon.svg?v=11" alt="" width="30" height="30" />
          <div>
            <h2 style="margin:0;">Connect {cname}</h2>
            <p class="modal-sub">MCP access to your Vineyard search node</p>
          </div>
        </div>
      </div>
      <div class="modal-body">
        <p style="margin:0; font-size:0.92rem;">
          <strong>{cname}</strong> wants to connect to <code>vineyard.grexie.com/mcp</code> on your behalf.
        </p>
        <div class="code-box" style="padding:0.75rem 0.9rem; font-size:0.83rem;">
          <div style="font-weight:600; margin-bottom:0.35rem;">Permissions requested</div>
          <ul style="margin:0; padding-left:1.2rem; color:var(--text-muted);">
            <li>Run locally verified searches &amp; domain crawls via your linked <code>vineyardd</code> node</li>
            <li>Inspect your node status and DHT stats (never sees provider API keys)</li>
            <li>Zero search history is ever stored; revocable anytime in Settings &amp; Nodes</li>
          </ul>
        </div>
        <p id="oauth-signed-as" class="hint hidden" style="margin:0; color:var(--ok); font-weight:500;"></p>
        <div id="oauth-msg" class="results-summary hidden" style="margin:0;"></div>
        <div style="display:flex; flex-direction:column; gap:0.55rem;">
          <button type="button" class="btn btn-primary" id="btn-approve">Sign in with Passkey &amp; Authorize</button>
          <div style="display:flex; gap:0.5rem;">
            <button type="button" class="btn btn-secondary" id="btn-switch-passkey" style="flex:1;">Switch Passkey</button>
            <button type="button" class="btn btn-secondary" id="btn-deny" style="flex:1;">Cancel</button>
          </div>
        </div>
        <p class="hint" style="margin:0; font-size:0.76rem; text-align:center;">
          Redirects back to <code>{rhost}</code> · PKCE S256 protected
        </p>
      </div>
    </div>
  </main>
  <script src="/oauth.js?v=11"></script>
</body>
</html>"#,
        cid = escape_html(client_id),
        cname = escape_html(client_name),
        ruri = escape_html(redirect_uri),
        rhost = escape_html(&redirect_host),
        st = escape_html(state),
        cc = escape_html(code_challenge),
        ccm = escape_html(code_challenge_method),
        sc = escape_html(scope),
        res = escape_html(resource),
    )
}
