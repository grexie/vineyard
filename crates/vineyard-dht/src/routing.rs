use crate::key::DhtKey;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Standard Kademlia replication & bucket size parameter.
pub const DEFAULT_K: usize = 20;

/// Reachable Vineyard DHT peer descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node_id: DhtKey,
    pub endpoint: String,
    pub last_seen: u64,
}

/// 256-bucket Kademlia routing table keyed by XOR distance from `local_id`.
#[derive(Debug, Clone)]
pub struct RoutingTable {
    local_id: DhtKey,
    k: usize,
    buckets: Vec<VecDeque<PeerInfo>>,
}

impl RoutingTable {
    pub fn new(local_id: DhtKey, k: usize) -> Self {
        Self {
            local_id,
            k: k.max(1),
            buckets: (0..256).map(|_| VecDeque::new()).collect(),
        }
    }

    pub fn local_id(&self) -> DhtKey {
        self.local_id
    }

    /// Insert or refresh a peer in its appropriate XOR k-bucket (LRU eviction if full).
    pub fn upsert(&mut self, peer: PeerInfo) {
        let Some(idx) = self.local_id.bucket_index(&peer.node_id) else {
            return; // Ignore self
        };
        let bucket = &mut self.buckets[idx];
        if let Some(pos) = bucket.iter().position(|p| p.node_id == peer.node_id) {
            bucket.remove(pos);
            bucket.push_back(peer);
            return;
        }
        if bucket.len() >= self.k {
            bucket.pop_front();
        }
        bucket.push_back(peer);
    }

    pub fn remove(&mut self, node_id: &DhtKey) {
        let Some(idx) = self.local_id.bucket_index(node_id) else {
            return;
        };
        self.buckets[idx].retain(|p| &p.node_id != node_id);
    }

    /// Return up to `count` known peers closest to `target` by XOR distance.
    pub fn closest_peers(&self, target: &DhtKey, count: usize) -> Vec<PeerInfo> {
        let mut all: Vec<PeerInfo> = self
            .buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect();
        all.sort_by(|a, b| {
            let da = a.node_id.xor_distance(target);
            let db = b.node_id.xor_distance(target);
            da.cmp(&db)
        });
        all.truncate(count);
        all
    }

    pub fn all_peers(&self) -> Vec<PeerInfo> {
        self.buckets
            .iter()
            .flat_map(|b| b.iter().cloned())
            .collect()
    }

    pub fn peer_count(&self) -> usize {
        self.buckets.iter().map(|b| b.len()).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vineyard_core::sha256_bytes;

    #[test]
    fn routing_table_sorts_by_xor_distance() {
        let self_id = DhtKey::from_bytes(sha256_bytes(b"node-0"));
        let mut rt = RoutingTable::new(self_id, DEFAULT_K);
        for i in 1..=30u32 {
            rt.upsert(PeerInfo {
                node_id: DhtKey::from_bytes(sha256_bytes(format!("node-{i}").as_bytes())),
                endpoint: format!("mem://node-{i}"),
                last_seen: 1000,
            });
        }
        assert_eq!(rt.peer_count(), 30);
        let target = DhtKey::keyword("rust");
        let closest = rt.closest_peers(&target, 5);
        assert_eq!(closest.len(), 5);
        for w in closest.windows(2) {
            assert!(w[0].node_id.xor_distance(&target) <= w[1].node_id.xor_distance(&target));
        }
    }
}
