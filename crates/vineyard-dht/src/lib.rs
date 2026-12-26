//! Dedicated Kademlia-style DHT for **Vineyard** (separate from Cellar's BitTorrent network).
//!
//! Stores compact signed metadata, posting lists, domain history, independent attestations,
//! temporal feeds, and deletion tombstones with anti-Sybil caps and privacy-preserving lookups.

pub mod key;
pub mod node;
pub mod routing;
pub mod store;
pub mod transport;

pub use key::DhtKey;
pub use node::{DhtNode, DhtNodeConfig, DhtStats, DiscoveryCandidate};
pub use routing::{PeerInfo, RoutingTable, DEFAULT_K};
pub use store::{DhtStore, DhtStoreConfig, StorageRole};
pub use transport::{DhtRpcRequest, DhtRpcResponse, DhtTransport, HttpDhtTransport, InMemoryCluster};
