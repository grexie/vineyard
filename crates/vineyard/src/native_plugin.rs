//! Standalone native Solid DLL plugin (`cdylib`) for **Vineyard** (`solid:vineyard/search@0.1.0`).
//!
//! Allows any Solid host runtime or `pinotd` guest WASI component to invoke Vineyard lookups
//! through either a remote `vineyardd` endpoint or an embedded `VineyardNode`.

use crate::client::{VineyardClient, VineyardSearchClient};
use crate::node::{SearchMode, SearchOptions, VineyardConfig, VineyardNode};
use serde::{Deserialize, Serialize};
use solid_native_abi::{
    export_solid_native_plugin, HostBridge, InvokeResult, NativePluginManifest, SolidNativePlugin,
    SolidValue, SOLID_LOG_INFO, SOLID_NATIVE_ABI_VERSION,
};
use std::sync::Arc;
use vineyard_core::{DiscoverySource, DocumentRecord, VerifiedResult};
use vineyard_dht::DhtStats;
use vineyard_providers::ProviderInfo;

/// Embedded canonical `wit/vineyard.wit` definition exported in the native plugin manifest.
pub const VINEYARD_WIT_SOURCE: &str = include_str!("../../../wit/vineyard.wit");

/// Canonical WIT interface identifier exposed by `vineyard`.
pub const VINEYARD_INTERFACE_ID: &str = "solid:vineyard/search@0.1.0";

/// JSON configuration passed to `solid_native_init` for `vineyard`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct VineyardNativeConfig {
    /// If set, forward lookups to this `vineyardd` URL (e.g. `"http://127.0.0.1:7432"`).
    /// Otherwise run an embedded `VineyardNode` in-process.
    pub vineyardd_url: Option<String>,
    /// Optional bearer token for authenticating to `vineyardd`.
    pub bearer_token: Option<String>,
    /// Enable low-resource hosted ceilings when running embedded.
    pub low_resource_hosted: bool,
    /// Fuel charged per search invocation.
    pub fuel_per_search: u64,
}

enum Backend {
    Remote(VineyardClient),
    Embedded(Arc<VineyardNode>),
}

pub struct SolidVineyardPlugin {
    host: HostBridge,
    fuel_per_search: u64,
    backend: Backend,
    rt: tokio::runtime::Runtime,
}

impl SolidVineyardPlugin {
    fn client(&self) -> &dyn VineyardSearchClient {
        match &self.backend {
            Backend::Remote(c) => c,
            Backend::Embedded(n) => n.as_ref(),
        }
    }

    fn encode_verified(r: &VerifiedResult) -> SolidValue {
        let source = match r.discovered_via {
            DiscoverySource::DhtKeyword => "dht-keyword",
            DiscoverySource::DhtSemantic => "dht-semantic",
            DiscoverySource::LocalProvider => "local-provider",
        };
        SolidValue::Record(vec![
            ("url".into(), SolidValue::String(r.url.clone())),
            ("final-url".into(), SolidValue::String(r.final_url.clone())),
            ("title".into(), SolidValue::String(r.title.clone())),
            ("excerpt".into(), SolidValue::String(r.excerpt.clone())),
            (
                "content-hash".into(),
                SolidValue::String(r.content_hash.clone()),
            ),
            ("language".into(), SolidValue::String(r.language.clone())),
            ("discovered-via".into(), SolidValue::Enum(source.into())),
            (
                "provider-name".into(),
                match &r.provider_name {
                    Some(p) => SolidValue::some(SolidValue::String(p.clone())),
                    None => SolidValue::none(),
                },
            ),
            ("verified-live".into(), SolidValue::Bool(r.verified_live)),
            ("hash-matched".into(), SolidValue::Bool(r.hash_matched)),
            (
                "attestation-count".into(),
                SolidValue::U32(r.attestation_count),
            ),
            (
                "published-to-dht".into(),
                SolidValue::Bool(r.published_to_dht),
            ),
            (
                "scores".into(),
                SolidValue::Record(vec![
                    ("relevance".into(), SolidValue::F64(r.scores.relevance)),
                    ("authenticity".into(), SolidValue::F64(r.scores.authenticity)),
                    ("freshness".into(), SolidValue::F64(r.scores.freshness)),
                    ("authority".into(), SolidValue::F64(r.scores.authority)),
                    ("spam".into(), SolidValue::F64(r.scores.spam)),
                    ("injection".into(), SolidValue::F64(r.scores.injection)),
                    (
                        "corroboration".into(),
                        SolidValue::F64(r.scores.corroboration),
                    ),
                    ("composite".into(), SolidValue::F64(r.scores.composite)),
                ]),
            ),
        ])
    }

    fn encode_doc_record(d: &DocumentRecord) -> SolidValue {
        SolidValue::Record(vec![
            ("version".into(), SolidValue::U32(d.version)),
            ("url".into(), SolidValue::String(d.url.clone())),
            (
                "content-hash".into(),
                SolidValue::String(d.content_hash.clone()),
            ),
            ("title".into(), SolidValue::String(d.title.clone())),
            ("language".into(), SolidValue::String(d.language.clone())),
            ("indexed-at".into(), SolidValue::U64(d.indexed_at)),
            ("expires-at".into(), SolidValue::U64(d.expires_at)),
            (
                "terms".into(),
                SolidValue::List(d.terms.iter().cloned().map(SolidValue::String).collect()),
            ),
            (
                "embedding-ref".into(),
                match &d.embedding_ref {
                    Some(e) => SolidValue::some(SolidValue::String(e.clone())),
                    None => SolidValue::none(),
                },
            ),
            ("publisher".into(), SolidValue::String(d.publisher.clone())),
            ("signature".into(), SolidValue::String(d.signature.clone())),
        ])
    }

    fn encode_provider(p: &ProviderInfo) -> SolidValue {
        SolidValue::Record(vec![
            ("name".into(), SolidValue::String(p.name.clone())),
            ("kind".into(), SolidValue::String(p.kind.clone())),
            ("configured".into(), SolidValue::Bool(p.configured)),
            (
                "supports-seeding".into(),
                SolidValue::Bool(p.supports_seeding),
            ),
        ])
    }

    fn encode_stats(s: &DhtStats) -> SolidValue {
        SolidValue::Record(vec![
            ("node-id".into(), SolidValue::String(s.node_id.clone())),
            ("known-peers".into(), SolidValue::U32(s.known_peers)),
            (
                "stored-documents".into(),
                SolidValue::U32(s.stored_documents),
            ),
            (
                "stored-keyword-keys".into(),
                SolidValue::U32(s.stored_keyword_keys),
            ),
            (
                "stored-semantic-keys".into(),
                SolidValue::U32(s.stored_semantic_keys),
            ),
            (
                "stored-attestations".into(),
                SolidValue::U32(s.stored_attestations),
            ),
            (
                "stored-tombstones".into(),
                SolidValue::U32(s.stored_tombstones),
            ),
        ])
    }
}

impl SolidNativePlugin for SolidVineyardPlugin {
    fn manifest() -> NativePluginManifest {
        NativePluginManifest {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            name: "solid-vineyard".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            kind: "search".to_string(),
            description: "Vineyard — Solid-backed decentralised P2P search index & vineyardd client (solid:vineyard/search@0.1.0)".to_string(),
            interfaces: vec![VINEYARD_INTERFACE_ID.to_string()],
            wit_source: VINEYARD_WIT_SOURCE.to_string(),
            requires_main_thread: false,
            cli_commands: vec!["vineyard".to_string()],
        }
    }

    fn init(host: HostBridge, config_json: &str) -> Result<Self, String> {
        let cfg: VineyardNativeConfig =
            if config_json.trim().is_empty() || config_json.trim() == "{}" {
                VineyardNativeConfig::default()
            } else {
                serde_json::from_str(config_json)
                    .map_err(|e| format!("invalid vineyard config JSON: {e}"))?
            };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

        let backend = if let Some(ref url) = cfg.vineyardd_url {
            let mut client = VineyardClient::new(url);
            if let Some(ref tok) = cfg.bearer_token {
                client = client.with_bearer_token(tok);
            }
            host.log(
                SOLID_LOG_INFO,
                &format!("solid-vineyard plugin connected to vineyardd at {url}"),
            );
            Backend::Remote(client)
        } else {
            let node_cfg = if cfg.low_resource_hosted {
                VineyardConfig::low_resource_hosted()
            } else {
                VineyardConfig::default()
            };
            let node = VineyardNode::new(node_cfg).map_err(|e| e.to_string())?;
            host.log(
                SOLID_LOG_INFO,
                "solid-vineyard plugin initialized with embedded VineyardNode",
            );
            Backend::Embedded(node)
        };

        Ok(Self {
            host,
            fuel_per_search: if cfg.fuel_per_search == 0 {
                50_000
            } else {
                cfg.fuel_per_search
            },
            backend,
            rt,
        })
    }

    fn invoke(
        &self,
        worker_id: u64,
        interface: &str,
        function: &str,
        args: Vec<SolidValue>,
    ) -> InvokeResult {
        if interface != VINEYARD_INTERFACE_ID {
            return InvokeResult::UnknownFunc(format!("unknown interface '{interface}'"));
        }

        match function {
            "search" => {
                if args.len() < 2 {
                    return InvokeResult::InvalidArgs("search expects (query, options)".into());
                }
                let query = match args[0].as_str() {
                    Ok(q) => q.to_string(),
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let opts_val = &args[1];
                let mode = match opts_val
                    .record_field("mode")
                    .and_then(|v| v.as_enum())
                    .unwrap_or("auto")
                {
                    "dht-only" => SearchMode::DhtOnly,
                    "provider-only" => SearchMode::ProviderOnly,
                    _ => SearchMode::Auto,
                };
                let limit = opts_val
                    .record_field("limit")
                    .and_then(|v| v.as_u32())
                    .unwrap_or(8) as usize;
                let provider = opts_val
                    .record_field("provider")
                    .ok()
                    .and_then(|v| v.as_option().ok())
                    .flatten()
                    .and_then(|v| v.as_str().ok())
                    .map(|s| s.to_string());
                let publish_discoveries = opts_val
                    .record_field("publish-discoveries")
                    .ok()
                    .and_then(|v| v.as_option().ok())
                    .flatten()
                    .and_then(|v| v.as_bool().ok());
                let min_quality_threshold = opts_val
                    .record_field("min-quality-threshold")
                    .ok()
                    .and_then(|v| v.as_option().ok())
                    .flatten()
                    .and_then(|v| v.as_f64().ok());

                if self.host.debit_fuel(worker_id, self.fuel_per_search).is_err() {
                    return InvokeResult::OutOfFuel;
                }

                let options = SearchOptions {
                    mode,
                    limit,
                    provider,
                    publish_discoveries,
                    min_quality_threshold,
                };
                match self.rt.block_on(self.client().search(&query, options)) {
                    Ok(resp) => InvokeResult::ok_one(SolidValue::ok(SolidValue::Record(vec![
                        ("query".into(), SolidValue::String(resp.query)),
                        (
                            "privacy-class".into(),
                            SolidValue::String(resp.privacy_class.as_str().into()),
                        ),
                        ("used-dht".into(), SolidValue::Bool(resp.used_dht)),
                        (
                            "used-provider".into(),
                            match resp.used_provider {
                                Some(p) => SolidValue::some(SolidValue::String(p)),
                                None => SolidValue::none(),
                            },
                        ),
                        (
                            "dht-candidate-count".into(),
                            SolidValue::U32(resp.dht_candidate_count as u32),
                        ),
                        (
                            "published-count".into(),
                            SolidValue::U32(resp.published_count as u32),
                        ),
                        (
                            "results".into(),
                            SolidValue::List(
                                resp.results
                                    .iter()
                                    .map(Self::encode_verified)
                                    .collect(),
                            ),
                        ),
                    ]))),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "verify-url" => {
                if args.is_empty() {
                    return InvokeResult::InvalidArgs(
                        "verify-url expects (url, expected_hash)".into(),
                    );
                }
                let url = match args[0].as_str() {
                    Ok(u) => u.to_string(),
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let expected = args
                    .get(1)
                    .and_then(|v| v.as_option().ok())
                    .flatten()
                    .and_then(|v| v.as_str().ok())
                    .map(|s| s.to_string());
                match self
                    .rt
                    .block_on(self.client().verify_url(&url, expected.as_deref()))
                {
                    Ok(r) => InvokeResult::ok_one(SolidValue::ok(Self::encode_verified(&r))),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "publish-url" => {
                if args.is_empty() {
                    return InvokeResult::InvalidArgs("publish-url expects (url)".into());
                }
                let url = match args[0].as_str() {
                    Ok(u) => u.to_string(),
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                match self.rt.block_on(self.client().publish_url(&url)) {
                    Ok(d) => InvokeResult::ok_one(SolidValue::ok(Self::encode_doc_record(&d))),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "list-providers" => match self.rt.block_on(self.client().list_providers()) {
                Ok(list) => InvokeResult::ok_one(SolidValue::List(
                    list.iter().map(Self::encode_provider).collect(),
                )),
                Err(e) => InvokeResult::Trap(e.to_string()),
            },
            "dht-stats" => match self.rt.block_on(self.client().dht_stats()) {
                Ok(s) => InvokeResult::ok_one(Self::encode_stats(&s)),
                Err(e) => InvokeResult::Trap(e.to_string()),
            },
            other => InvokeResult::UnknownFunc(format!("unknown function '{other}'")),
        }
    }
}

export_solid_native_plugin!(SolidVineyardPlugin);
