//! **vineyard.grexie.com** — Solid WASI Preview 2 (`wasi:http/incoming-handler`) web frontend.
//!
//! Designed to consume minimal Grexie-owned compute:
//! - Serves static UI assets directly from Solid's zero-extraction read-only `EmbeddedFs` (`/public`).
//! - Exposes `/healthz` and `/config.json` (which advertises an optional low-cost hosted
//!   `VINEYARDD_PUBLIC_URL` gateway).
//! - Users link their own self-hosted `vineyardd` instance(s) directly from the browser using
//!   WebAuthn Passkeys (`ES256` / `Ed25519`), so searches, verification, and local provider keys
//!   execute exclusively on the user's own infrastructure without touching Grexie servers.

use serde_json::json;
use std::fs::File;
use std::io::Read;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

struct VineyardWebApp;
wasi::http::proxy::export!(VineyardWebApp);

impl wasi::exports::http::incoming_handler::Guest for VineyardWebApp {
    fn handle(request: IncomingRequest, response_out: ResponseOutparam) {
        let method = request.method();
        let raw_path = request.path_with_query().unwrap_or_else(|| "/".to_string());
        let (path, _query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (raw_path.as_str(), ""),
        };

        if matches!(method, Method::Options) {
            send_empty(response_out, 204);
            return;
        }

        if !matches!(method, Method::Get | Method::Head) {
            send_json(response_out, 405, &json!({ "error": "method not allowed" }));
            return;
        }

        match path {
            "/healthz" => {
                send_json(
                    response_out,
                    200,
                    &json!({
                        "status": "ok",
                        "service": "vineyard.grexie.com",
                        "runtime": "solid-wasip2",
                        "storage_policy": "zero-search-history",
                    }),
                );
            }
            "/config.json" => {
                let public_gateway = std::env::var("VINEYARDD_PUBLIC_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty());
                send_json(
                    response_out,
                    200,
                    &json!({
                        "public_gateway_url": public_gateway,
                        "default_local_url": "http://127.0.0.1:7432",
                        "supports_passkey_link": true,
                    }),
                );
            }
            "/" | "/index.html" => serve_public_file(response_out, "index.html", "text/html; charset=utf-8"),
            "/styles.css" => serve_public_file(response_out, "styles.css", "text/css; charset=utf-8"),
            "/app.js" => serve_public_file(response_out, "app.js", "application/javascript; charset=utf-8"),
            "/favicon.svg" => serve_public_file(response_out, "favicon.svg", "image/svg+xml"),
            _ => send_json(response_out, 404, &json!({ "error": "not found" })),
        }
    }
}

fn serve_public_file(response_out: ResponseOutparam, rel_name: &str, content_type: &str) {
    let full_path = format!("/public/{rel_name}");
    let Ok(mut file) = File::open(&full_path) else {
        send_json(response_out, 404, &json!({ "error": "asset not found" }));
        return;
    };
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        send_json(response_out, 500, &json!({ "error": "failed to read asset" }));
        return;
    }

    let headers = Fields::new();
    let _ = headers.set(&"content-type".to_string(), &[content_type.as_bytes().to_vec()]);
    let _ = headers.set(
        &"cache-control".to_string(),
        &[b"public, max-age=300".to_vec()],
    );
    let _ = headers.set(
        &"referrer-policy".to_string(),
        &[b"no-referrer".to_vec()],
    );
    let _ = headers.set(
        &"x-content-type-options".to_string(),
        &[b"nosniff".to_vec()],
    );

    send_bytes(response_out, 200, headers, &buf);
}

fn send_json(response_out: ResponseOutparam, status: u16, val: &serde_json::Value) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let headers = Fields::new();
    let _ = headers.set(
        &"content-type".to_string(),
        &[b"application/json; charset=utf-8".to_vec()],
    );
    let _ = headers.set(&"cache-control".to_string(), &[b"no-store".to_vec()]);
    send_bytes(response_out, status, headers, &body);
}

fn send_empty(response_out: ResponseOutparam, status: u16) {
    let headers = Fields::new();
    send_bytes(response_out, status, headers, &[]);
}

fn send_bytes(response_out: ResponseOutparam, status: u16, headers: Fields, body: &[u8]) {
    let resp = OutgoingResponse::new(headers);
    let _ = resp.set_status_code(status);
    let out_body = resp.body().expect("response body");
    ResponseOutparam::set(response_out, Ok(resp));
    if !body.is_empty() {
        let stream = out_body.write().expect("write stream");
        let mut offset = 0usize;
        while offset < body.len() {
            let chunk = &body[offset..(offset + 16_384).min(body.len())];
            if stream.blocking_write_and_flush(chunk).is_err() {
                break;
            }
            offset += chunk.len();
        }
        drop(stream);
    }
    let _ = OutgoingBody::finish(out_body, None);
}
