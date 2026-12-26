use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Local user trust, privacy, and filtering policy.
///
/// Notice what is intentionally **absent**: there is NO local cache of individual search
/// results or user query history. Discovery is strictly a function of the Vineyard DHT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPolicy {
    /// Domains blocked locally (filtered before fetching or serving to the user).
    pub blocked_domains: HashSet<String>,
    /// Optional per-domain trust priors in `[0.0, 1.0]` used by the local scorer.
    pub domain_trust_priors: HashMap<String, f64>,
    /// Default prior for domains without an explicit override.
    pub default_domain_prior: f64,
    /// When true (recommended for privacy), Vineyard generates an ephemeral Ed25519 signing
    /// key per published document so DHT peers cannot correlate unrelated URLs to one node.
    pub ephemeral_publish_identity: bool,
    /// Allow publishing independently verified public URLs from local provider lookups to the DHT.
    pub allow_dht_publish: bool,
    /// Allow publishing independent signed verification attestations back to the DHT.
    pub allow_dht_attestations: bool,
    /// Maximum prompt-injection probability allowed before rejecting a candidate outright.
    pub max_injection_risk: f64,
}

impl Default for LocalPolicy {
    fn default() -> Self {
        Self {
            blocked_domains: HashSet::new(),
            domain_trust_priors: HashMap::new(),
            default_domain_prior: 0.5,
            ephemeral_publish_identity: true,
            allow_dht_publish: true,
            allow_dht_attestations: true,
            max_injection_risk: 0.75,
        }
    }
}

impl LocalPolicy {
    pub fn block_domain(&mut self, domain: impl Into<String>) {
        self.blocked_domains
            .insert(domain.into().trim().trim_end_matches('.').to_ascii_lowercase());
    }

    pub fn unblock_domain(&mut self, domain: &str) {
        self.blocked_domains
            .remove(&domain.trim().trim_end_matches('.').to_ascii_lowercase());
    }

    pub fn is_domain_blocked(&self, domain: &str) -> bool {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.blocked_domains.contains(&norm) {
            return true;
        }
        // Also match parent domain blocks (blocking "spam.example" blocks "a.spam.example")
        let mut parts = norm.as_str();
        while let Some((_, rest)) = parts.split_once('.') {
            if self.blocked_domains.contains(rest) {
                return true;
            }
            parts = rest;
        }
        false
    }

    pub fn domain_prior(&self, domain: &str) -> f64 {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.domain_trust_priors
            .get(&norm)
            .copied()
            .unwrap_or(self.default_domain_prior)
    }
}
