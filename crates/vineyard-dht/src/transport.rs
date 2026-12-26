use crate::key::DhtKey;
use crate::routing::PeerInfo;
use crate::store::DhtStore;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::net::TcpStream;
use vineyard_core::{
    AttestationRecord, DeletionTombstone, DocumentRecord, FaviconRecord, IndexNamespace,
    PostingEntry, Result, VineyardError,
};

/// Wire RPC request sent between Vineyard DHT peers.
///
/// Notice that **raw search queries are NEVER transmitted**: peers only exchange hashed
/// single-key lookups (`DhtKey`) and signed records/attestations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DhtRpcRequest {
    Ping {
        sender: PeerInfo,
    },
    FindClosestPeers {
        sender: PeerInfo,
        target: DhtKey,
        limit: usize,
    },
    PutDocument {
        sender: PeerInfo,
        record: DocumentRecord,
    },
    PutAttestation {
        sender: PeerInfo,
        attestation: AttestationRecord,
    },
    PutTombstone {
        sender: PeerInfo,
        tombstone: DeletionTombstone,
    },
    PutFavicon {
        sender: PeerInfo,
        favicon: FaviconRecord,
    },
    GetPostings {
        namespace: IndexNamespace,
        key: DhtKey,
    },
    GetDocument {
        key: DhtKey,
    },
    GetAttestations {
        key: DhtKey,
    },
    GetFavicon {
        key: DhtKey,
    },
}

/// Wire RPC response returned by a Vineyard DHT peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DhtRpcResponse {
    Ack {
        node_id: DhtKey,
    },
    Peers {
        peers: Vec<PeerInfo>,
    },
    Postings {
        entries: Vec<PostingEntry>,
    },
    Document {
        record: Option<DocumentRecord>,
    },
    Attestations {
        records: Vec<AttestationRecord>,
    },
    Favicon {
        record: Option<FaviconRecord>,
    },
    Error {
        message: String,
    },
}

/// Pluggable transport layer for Vineyard DHT peer RPCs.
#[async_trait]
pub trait DhtTransport: Send + Sync {
    async fn send_rpc(&self, endpoint: &str, req: DhtRpcRequest) -> Result<DhtRpcResponse>;
}

/// Handler trait implemented by a local DHT node so transports (in-memory or HTTP) can dispatch
/// incoming peer RPCs into it.
pub trait DhtRpcHandler: Send + Sync {
    fn handle_rpc(&self, req: DhtRpcRequest) -> DhtRpcResponse;
}

/// In-memory peer cluster transport for deterministic multi-node tests and local simulation.
#[derive(Default, Clone)]
pub struct InMemoryCluster {
    nodes: Arc<RwLock<HashMap<String, Arc<dyn DhtRpcHandler>>>>,
}

impl InMemoryCluster {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, endpoint: impl Into<String>, handler: Arc<dyn DhtRpcHandler>) {
        self.nodes
            .write()
            .expect("cluster lock")
            .insert(endpoint.into(), handler);
    }

    pub fn unregister(&self, endpoint: &str) {
        self.nodes.write().expect("cluster lock").remove(endpoint);
    }
}

#[async_trait]
impl DhtTransport for InMemoryCluster {
    async fn send_rpc(&self, endpoint: &str, req: DhtRpcRequest) -> Result<DhtRpcResponse> {
        let handler = {
            let guard = self.nodes.read().expect("cluster lock");
            guard.get(endpoint).cloned()
        };
        match handler {
            Some(h) => Ok(h.handle_rpc(req)),
            None => Err(VineyardError::DhtError(format!(
                "peer endpoint unreachable: {endpoint}"
            ))),
        }
    }
}

/// HTTP/1.1 JSON peer transport (`POST <endpoint>/v1/dht/rpc`) for networked `vineyardd` / `pinotd` nodes.
#[derive(Debug, Clone)]
pub struct HttpDhtTransport {
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl Default for HttpDhtTransport {
    fn default() -> Self {
        Self {
            timeout_ms: 4_000,
            max_response_bytes: 2 * 1024 * 1024,
        }
    }
}

#[async_trait]
impl DhtTransport for HttpDhtTransport {
    async fn send_rpc(&self, endpoint: &str, req: DhtRpcRequest) -> Result<DhtRpcResponse> {
        let base = endpoint.trim_end_matches('/');
        let full_url = format!("{base}/v1/dht/rpc");
        let parsed = url::Url::parse(&full_url)
            .map_err(|e| VineyardError::DhtError(format!("invalid peer endpoint {endpoint}: {e}")))?;

        let host = parsed
            .host_str()
            .ok_or_else(|| VineyardError::DhtError("peer endpoint missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let path = parsed.path().to_string();
        let addr = format!("{host}:{port}");
        let body_bytes = serde_json::to_vec(&req)?;

        let fut = async move {
            let stream = TcpStream::connect(&addr)
                .await
                .map_err(|e| VineyardError::DhtError(format!("connect {addr}: {e}")))?;
            let io = TokioIoAdapter(stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| VineyardError::DhtError(format!("http1 handshake {addr}: {e}")))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let http_req = Request::builder()
                .method("POST")
                .uri(path)
                .header("host", format!("{host}:{port}"))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body_bytes)))
                .map_err(|e| VineyardError::DhtError(e.to_string()))?;

            let resp = sender
                .send_request(http_req)
                .await
                .map_err(|e| VineyardError::DhtError(format!("rpc send {addr}: {e}")))?;
            let collected = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| VineyardError::DhtError(format!("rpc body {addr}: {e}")))?
                .to_bytes();
            if collected.len() > self.max_response_bytes {
                return Err(VineyardError::DhtError(
                    "peer RPC response exceeded max_response_bytes".into(),
                ));
            }
            let parsed_resp: DhtRpcResponse = serde_json::from_slice(&collected)?;
            Ok(parsed_resp)
        };

        tokio::time::timeout(std::time::Duration::from_millis(self.timeout_ms), fut)
            .await
            .map_err(|_| VineyardError::DhtError(format!("RPC timeout to {endpoint}")))?
    }
}

/// Minimal `hyper::rt::{Read, Write}` wrapper over `tokio::net::TcpStream`.
struct TokioIoAdapter(TcpStream);

impl hyper::rt::Read for TokioIoAdapter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let mut tmp = [0u8; 8192];
        let max_len = buf.remaining().min(tmp.len());
        let mut read_buf = tokio::io::ReadBuf::new(&mut tmp[..max_len]);
        match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.0), cx, &mut read_buf) {
            std::task::Poll::Ready(Ok(())) => {
                buf.put_slice(read_buf.filled());
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl hyper::rt::Write for TokioIoAdapter {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.0), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.0), cx)
    }
}

/// Helper used by `DhtNode` to execute an incoming RPC directly against its routing table & store.
pub(crate) fn dispatch_rpc_on_store(
    local_id: DhtKey,
    routing: &RwLock<crate::routing::RoutingTable>,
    store: &RwLock<DhtStore>,
    req: DhtRpcRequest,
) -> DhtRpcResponse {
    match req {
        DhtRpcRequest::Ping { sender } => {
            routing.write().expect("rt lock").upsert(sender);
            DhtRpcResponse::Ack { node_id: local_id }
        }
        DhtRpcRequest::FindClosestPeers {
            sender,
            target,
            limit,
        } => {
            let mut rt = routing.write().expect("rt lock");
            rt.upsert(sender);
            let peers = rt.closest_peers(&target, limit.min(32));
            DhtRpcResponse::Peers { peers }
        }
        DhtRpcRequest::PutDocument { sender, record } => {
            routing.write().expect("rt lock").upsert(sender);
            match store.write().expect("store lock").put_document(record) {
                Ok(()) => DhtRpcResponse::Ack { node_id: local_id },
                Err(e) => DhtRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        DhtRpcRequest::PutAttestation {
            sender,
            attestation,
        } => {
            routing.write().expect("rt lock").upsert(sender);
            match store
                .write()
                .expect("store lock")
                .put_attestation(attestation)
            {
                Ok(()) => DhtRpcResponse::Ack { node_id: local_id },
                Err(e) => DhtRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        DhtRpcRequest::PutTombstone { sender, tombstone } => {
            routing.write().expect("rt lock").upsert(sender);
            match store.write().expect("store lock").put_tombstone(tombstone) {
                Ok(()) => DhtRpcResponse::Ack { node_id: local_id },
                Err(e) => DhtRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        DhtRpcRequest::PutFavicon { sender, favicon } => {
            routing.write().expect("rt lock").upsert(sender);
            match store.write().expect("store lock").put_favicon(favicon) {
                Ok(()) => DhtRpcResponse::Ack { node_id: local_id },
                Err(e) => DhtRpcResponse::Error {
                    message: e.to_string(),
                },
            }
        }
        DhtRpcRequest::GetPostings { namespace, key } => {
            let entries = store.read().expect("store lock").get_postings(namespace, &key);
            DhtRpcResponse::Postings { entries }
        }
        DhtRpcRequest::GetDocument { key } => {
            let record = store.read().expect("store lock").get_document(&key);
            DhtRpcResponse::Document { record }
        }
        DhtRpcRequest::GetAttestations { key } => {
            let records = store.read().expect("store lock").get_attestations(&key);
            DhtRpcResponse::Attestations { records }
        }
        DhtRpcRequest::GetFavicon { key } => {
            let record = store.read().expect("store lock").get_favicon(&key);
            DhtRpcResponse::Favicon { record }
        }
    }
}
