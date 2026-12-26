//! **Vineyard** — Solid-backed decentralised search index library for Grexie (`github.com/grexie/vineyard`).
//!
//! Designed so:
//! - **`vineyardd`** runs a self-hosted Vineyard DHT node + Solid WASI Preview 2 verifier +
//!   pluggable local search providers (Tavily, Brave, SearXNG, Exa, custom) with Passkey/bearer auth,
//!   or runs in low-resource hosted mode for `vineyard.grexie.com`.
//! - **`pinotd`** ingests this crate and connects to `vineyardd` via [`VineyardClient`] (or embeds
//!   [`VineyardNode`] directly in-process) through the unified [`VineyardSearchClient`] trait.
//! - **Privacy by architecture**:
//!   - Individual search results are **never cached locally** — discovery is a function of the DHT.
//!   - Sensitive / personal queries are gated locally before any DHT lookup or publication.
//!   - Local provider API keys remain strictly on the owner's machine.
//!   - Untrusted web pages are fetched with pinned-IP SSRF defense and parsed inside a metered
//!     Solid `wasip2` sandbox (`CapabilityCeiling::sandboxed()`, `NetPolicy::Deny`).

pub mod auth;
pub mod client;
pub mod crawler;
#[cfg(feature = "native-plugin")]
pub mod native_plugin;
pub mod node;
pub mod policy;
pub mod verifier;

pub use auth::{
    AuthChallenge, AuthConfig, AuthManager, AuthSession, PasskeyCredential, RateLimiter,
    VerifyPasskeyRequest,
};
pub use client::{VineyardClient, VineyardSearchClient};
pub use crawler::{
    AutonomousCrawler, CrawlLease, CrawlTickOutcome, CrawlerConfig, CrawlerStats, RevisitPolicy,
    RobotsRules, DEFAULT_CRAWL_BANDWIDTH_BPS, DEFAULT_CRAWL_MONTHLY_BYTES,
};
#[cfg(feature = "native-plugin")]
pub use native_plugin::{
    SolidVineyardPlugin, VineyardNativeConfig, VINEYARD_INTERFACE_ID, VINEYARD_WIT_SOURCE,
};
pub use node::{
    detect_direct_domain_or_url, CrawlOptions, CrawlResponse, SearchEvent, SearchMode,
    SearchOptions, SearchResponse, VineyardConfig, VineyardNode,
};
pub use policy::LocalPolicy;
pub use verifier::{
    InMemoryPageFetcher, PageFetcher, RawFetchedPage, SolidSandboxReport, SolidVerifier,
    SsrfSafeHttpFetcher, TunneledPageFetcher, VerifierConfig,
};

// Re-export core ecosystem crates so `pinotd` only needs a single `vineyard` dependency.
pub use vineyard_core as core;
pub use vineyard_dht as dht;
pub use vineyard_providers as providers;
