# Vineyard (`github.com/grexie/vineyard`)

**Solid-backed decentralised P2P search index, `vineyardd` daemon, and `pinotd` client library.**

> Discovery is provided by the community DHT. Verification, privacy, trust, and ranking happen locally on your own node.

---

## Architecture

| Crate | Purpose |
| :--- | :--- |
| `vineyard-core` | Signed Ed25519 DHT records, anti-Sybil PoW, URL normalization (strips tracking params), coarse semantic centroid routing, pre-flight local query privacy classifier, and 7-dimension Firewater-compatible `Scorer` trait + prompt-injection detector. |
| `vineyard-dht` | Dedicated Kademlia-style DHT (separate from Cellar) across 6 namespaces (`Keyword`, `Semantic`, `Document`, `Domain`, `Attestation`, `Temporal`) + deletion tombstones, per-domain/per-publisher anti-Sybil caps, query splitting, and decoy key lookups. |
| `vineyard-providers` | Pluggable local `SearchProvider` trait + `ProviderRegistry` (`TavilyProvider`, `BraveProvider`, `SearxngProvider`, `ExaProvider`, `CustomHttpProvider`, `MockSearchProvider`). Credentials stay strictly local and are redacted in logs. |
| `vineyard-extractor-wasm` | Real `wasm32-wasip2` guest component compiled to `.wasm` / `.solid` that parses untrusted HTML/text inside `solid-core` under `CapabilityCeiling::sandboxed()`, `NetPolicy::Deny`, isolated `MemFs`, fuel cap, memory cap, and wall-clock timeout. |
| `vineyard` + `vineyardd` | Top-level Solid-backed facade (`VineyardNode`, `SolidVerifier` with pinned-IP SSRF protection + optional `NetworkTunnel` privacy relay), `VineyardClient` for `pinotd` -> `vineyardd` lookups, Passkey/WebAuthn auth, `solid:vineyard/search@0.1.0` native plugin, and the `vineyardd` daemon. |

---

## Privacy & Trust Guarantees

1. **No local search-result caching** — individual search results and user query histories are never cached locally; discovery is strictly a function of the Vineyard DHT.
2. **Pre-flight local privacy gate** — queries containing PII, emails, API keys/tokens, file paths, loopback/private IPs, or personal phrasing stay off the public DHT and never publish discoveries.
3. **Ephemeral publishing identities** — by default (`ephemeral_publish_identity: true`), every public document published to the DHT is signed with a fresh Ed25519 key so peers cannot correlate unrelated URLs to a single user.
4. **DHT query splitting + decoys** — raw search queries never leave the host; individual hashed keyword/centroid keys are routed to distinct closest peers alongside configurable decoy lookups.
5. **Zero-tracking SSRF-safe Solid verification** — every candidate URL is normalized (stripping `utm_*`, `fbclid`, `gclid`, etc.), resolved and IP-pinned against `solid_core::net::is_blocked_ssrf_ip`, fetched with zero cookies/Referer (or over a custom `solid_core::NetworkTunnel`), and parsed inside a metered Solid `wasip2` sandbox. Pages declaring `noindex`, `noai`, or `Cache-Control: private/no-store` are never published.

---

## Connecting `pinotd` to `vineyardd`

`pinotd` ingests the `vineyard` crate and calls `vineyardd` via the unified `VineyardSearchClient` trait:

```rust
use vineyard::{SearchMode, SearchOptions, VineyardClient, VineyardSearchClient};

let client = VineyardClient::new("http://127.0.0.1:7432")
    .with_bearer_token(std::env::var("VINEYARD_API_TOKEN")?);

let response = client
    .search(
        "WASI Preview 2 component model",
        SearchOptions {
            mode: SearchMode::Auto,
            limit: 8,
            provider: None, // uses user's local pluggable provider(s) on DHT miss
            publish_discoveries: None,
            min_quality_threshold: None,
        },
    )
    .await?;
```

Because both `VineyardClient` and `VineyardNode` implement `VineyardSearchClient`, `pinotd` can also embed `VineyardNode` in-process and plug in `solid-firewater` via the `vineyard::core::Scorer` trait.

---

## Running `vineyardd`

### Self-hosted personal node (for `pinotd` + Passkey-authenticated `vineyard.grexie.com`)
```bash
TAVILY_API_KEY="tvly-..." \
BRAVE_API_KEY="BSA..." \
SEARXNG_URL="http://127.0.0.1:8888" \
VINEYARD_API_TOKEN="your-local-pinotd-secret" \
cargo run --bin vineyardd -- \
  --bind 127.0.0.1:7432 \
  --passkey "cred-1:<64-hex-ed25519-pubkey>" \
  --allow-origin https://vineyard.grexie.com \
  --allow-origin https://pinot.grexie.com
```

### Low-resource hosted gateway mode (`vineyard.grexie.com`)
```bash
cargo run --bin vineyardd -- \
  --bind 0.0.0.0:7432 \
  --hosted-low-cost \
  --rate-limit 30 \
  --bootstrap https://seed1.vineyard.grexie.com
```

---

## Building the Solid `wasip2` Extractor

```bash
./scripts/build-extractor.sh
cargo test --workspace
```
