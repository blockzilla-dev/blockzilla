//! Compact, cached TPU topology view (`GET /v2/tpu-topology`) for zero-RPC downstream ZillaNodes.
//!
//! One relay instance refreshes topology from either:
//! - a co-located validator JSON-RPC URL (`--tpu-topology-rpc-url`), calling `getEpochInfo` +
//!   `getLeaderSchedule` only at startup and epoch rollovers and `getClusterNodes` on a slow
//!   cadence (default 5 min), stripping all non-scheduled peers; or
//! - a pre-built snapshot JSON file (`--tpu-topology-file`) produced by a gossip/Agave sidecar.
//!
//! Responses are pre-serialized as shared `Bytes` with a SHA-256 `ETag` (`304 Not Modified` on
//! matching `If-None-Match`), allowing thousands of downstream ZillaNodes to route QUIC TPU
//! directly with zero Solana RPC calls.

use crate::{bank_store::BankStore, server::Api};
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_TOPOLOGY_FILE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TpuTopologyValidator {
    pub identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpu_quic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpu_forwards_quic: Option<String>,
}

/// Wire snapshot matching `zillanode-tpu::TpuTopologySnapshot` byte-for-byte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TpuTopologySnapshot {
    pub epoch: u64,
    pub epoch_start_slot: u64,
    pub slots_in_epoch: u64,
    pub validators: Vec<TpuTopologyValidator>,
    /// Index into `validators` for each slot offset in `[0, slots_in_epoch)`, or `65535` if unset.
    pub slot_to_validator: Vec<u16>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClusterNode {
    pubkey: String,
    #[serde(default)]
    tpu_quic: Option<String>,
    #[serde(default)]
    tpu_forwards_quic: Option<String>,
}

#[derive(Default)]
struct CachedTopology {
    snapshot: Option<TpuTopologySnapshot>,
    body: Option<Bytes>,
    etag: Option<String>,
    updated_at_ms: u64,
    last_epoch_refresh: Option<Instant>,
    last_nodes_refresh: Option<Instant>,
}

pub struct TopologyView {
    state: RwLock<CachedTopology>,
}

impl Default for TopologyView {
    fn default() -> Self {
        Self::new()
    }
}

impl TopologyView {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(CachedTopology::default()),
        }
    }

    /// Install a validated snapshot, pre-serializing its JSON bytes and computing a stable ETag.
    pub fn publish(&self, snap: TpuTopologySnapshot) -> Result<String> {
        ensure!(
            snap.slots_in_epoch > 0
                && snap.slots_in_epoch <= 1_000_000
                && snap.slot_to_validator.len() == snap.slots_in_epoch as usize,
            "invalid_tpu_topology_snapshot"
        );
        let raw = serde_json::to_vec(&snap)?;
        let etag = compute_etag(&raw);
        let mut s = self.state.write().unwrap();
        let now = Instant::now();
        s.snapshot = Some(snap);
        s.body = Some(Bytes::from(raw));
        s.etag = Some(etag.clone());
        s.updated_at_ms = now_ms();
        s.last_nodes_refresh = Some(now);
        Ok(etag)
    }

    pub fn cached_etag(&self) -> Option<String> {
        self.state.read().unwrap().etag.clone()
    }

    pub fn current_body_and_etag(&self) -> Option<(Bytes, String)> {
        let s = self.state.read().unwrap();
        Some((s.body.clone()?, s.etag.clone()?))
    }

    /// Load a compact topology JSON file (written by an external gossip/Agave sidecar).
    pub fn refresh_from_file(&self, path: &Path) -> Result<bool> {
        let bytes = crate::source::bounded_file(path, MAX_TOPOLOGY_FILE_BYTES)?;
        let snap: TpuTopologySnapshot =
            serde_json::from_slice(&bytes).context("parse_tpu_topology_file")?;
        let new_raw = serde_json::to_vec(&snap)?;
        let new_etag = compute_etag(&new_raw);
        if self.state.read().unwrap().etag.as_deref() == Some(new_etag.as_str()) {
            return Ok(false);
        }
        self.publish(snap)?;
        Ok(true)
    }

    /// Refresh compact scheduled-leader TPU topology from one co-located validator JSON-RPC URL.
    ///
    /// - Calls `getEpochInfo` + `getLeaderSchedule` ONLY at startup and when `current_slot`
    ///   approaches or crosses `epoch_start_slot + slots_in_epoch`.
    /// - Calls `getClusterNodes` ONLY when `nodes_refresh_interval` elapses (or on epoch change),
    ///   and strips all non-scheduled gossip peers and private/unroutable addresses.
    pub async fn refresh_from_rpc(
        &self,
        http: &Client,
        rpc_url: &str,
        current_slot: u64,
        nodes_refresh_interval: Duration,
    ) -> Result<bool> {
        let now = Instant::now();
        let (need_epoch, need_nodes, existing_snap) = {
            let s = self.state.read().unwrap();
            let empty = s.snapshot.is_none();
            let approaching_or_past_end = s.snapshot.as_ref().is_some_and(|snap| {
                let epoch_end = snap.epoch_start_slot.saturating_add(snap.slots_in_epoch);
                current_slot > 0
                    && current_slot.saturating_add(64) >= epoch_end
                    && s.last_epoch_refresh
                        .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(30))
            });
            let need_epoch = empty || approaching_or_past_end;
            let nodes_stale = s
                .last_nodes_refresh
                .is_none_or(|t| now.duration_since(t) >= nodes_refresh_interval);
            let need_nodes = need_epoch || nodes_stale;
            (need_epoch, need_nodes, s.snapshot.clone())
        };

        if !need_epoch && !need_nodes {
            return Ok(false);
        }

        let mut epoch_meta: Option<(u64, u64, u64)> = None;
        if need_epoch {
            let epoch_info = rpc_call(http, rpc_url, "getEpochInfo", json!([])).await?;
            let epoch = epoch_info["epoch"].as_u64().context("missing_epoch")?;
            let abs_slot = epoch_info["absoluteSlot"]
                .as_u64()
                .context("missing_absolute_slot")?;
            let slot_index = epoch_info["slotIndex"]
                .as_u64()
                .context("missing_slot_index")?;
            let slots_in_epoch = epoch_info["slotsInEpoch"]
                .as_u64()
                .context("missing_slots_in_epoch")?;
            ensure!(
                slots_in_epoch > 0 && slots_in_epoch <= 1_000_000,
                "invalid_slots_in_epoch"
            );
            let epoch_start_slot = abs_slot.saturating_sub(slot_index);
            epoch_meta = Some((epoch, epoch_start_slot, slots_in_epoch));
        }

        let need_schedule = match (epoch_meta, existing_snap.as_ref()) {
            (Some((epoch, _, _)), Some(cur)) => cur.epoch != epoch,
            (Some(_), None) => true,
            (None, None) => true,
            (None, Some(_)) => false,
        };

        let mut node_map: HashMap<String, (Option<String>, Option<String>)> = HashMap::new();
        if need_nodes || need_schedule {
            let nodes_val = rpc_call(http, rpc_url, "getClusterNodes", json!([])).await?;
            let nodes: Vec<ClusterNode> = serde_json::from_value(nodes_val)?;
            node_map.reserve(nodes.len());
            for n in nodes {
                let tpu_quic = n
                    .tpu_quic
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .filter(|&a| is_routable_public_addr(a))
                    .map(|a| a.to_string());
                let tpu_fwd = n
                    .tpu_forwards_quic
                    .as_deref()
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .filter(|&a| is_routable_public_addr(a))
                    .map(|a| a.to_string());
                node_map.insert(n.pubkey, (tpu_quic, tpu_fwd));
            }
        }

        let next_snap = if need_schedule {
            let (epoch, epoch_start_slot, slots_in_epoch) =
                epoch_meta.context("missing_epoch_meta_for_schedule")?;
            let sched_val = rpc_call(http, rpc_url, "getLeaderSchedule", json!([])).await?;
            let sched: HashMap<String, Vec<usize>> = serde_json::from_value(sched_val)?;
            let mut validators = Vec::with_capacity(sched.len());
            let mut slot_to_validator = vec![u16::MAX; slots_in_epoch as usize];
            // Sort by identity so repeated snapshots serialize deterministically (stable ETag!).
            let mut entries: Vec<(String, Vec<usize>)> = sched.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (pubkey, slots) in entries {
                let Some(idx) = u16::try_from(validators.len()).ok() else {
                    break;
                };
                if idx == u16::MAX {
                    break;
                }
                let (tpu_quic, tpu_forwards_quic) =
                    node_map.get(&pubkey).cloned().unwrap_or((None, None));
                validators.push(TpuTopologyValidator {
                    identity: pubkey,
                    tpu_quic,
                    tpu_forwards_quic,
                });
                for offset in slots {
                    if let Some(cell) = slot_to_validator.get_mut(offset) {
                        *cell = idx;
                    }
                }
            }
            TpuTopologySnapshot {
                epoch,
                epoch_start_slot,
                slots_in_epoch,
                validators,
                slot_to_validator,
            }
        } else {
            let mut snap = existing_snap.context("missing_existing_topology")?;
            if let Some((epoch, epoch_start_slot, slots_in_epoch)) = epoch_meta {
                snap.epoch = epoch;
                snap.epoch_start_slot = epoch_start_slot;
                snap.slots_in_epoch = slots_in_epoch;
            }
            if !node_map.is_empty() {
                for v in &mut snap.validators {
                    if let Some((tq, tfq)) = node_map.get(&v.identity) {
                        v.tpu_quic = tq.clone();
                        v.tpu_forwards_quic = tfq.clone();
                    }
                }
            }
            snap
        };

        self.publish(next_snap)?;
        if need_epoch {
            self.state.write().unwrap().last_epoch_refresh = Some(Instant::now());
        }
        Ok(true)
    }
}

/// Background refresh task for `BankRelay` when `--tpu-topology-rpc-url` or `--tpu-topology-file`
/// is configured.
pub async fn run_refresher(
    view: Arc<TopologyView>,
    banks: Arc<BankStore>,
    rpc_url: Option<String>,
    file_path: Option<PathBuf>,
    refresh_interval: Duration,
) {
    let http = rpc_url.as_deref().and_then(|url| {
        let mut b = Client::builder()
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(15));
        if is_loopback_url(url) {
            b = b.no_proxy();
        }
        b.build().ok()
    });
    let poll_interval = refresh_interval.clamp(Duration::from_secs(10), Duration::from_secs(30));

    loop {
        if let Some(path) = &file_path {
            if let Err(err) = view.refresh_from_file(path) {
                eprintln!("tpu topology file refresh failed: {err:#}");
            }
        } else if let (Some(url), Some(client)) = (&rpc_url, &http) {
            let current_slot = banks
                .head()
                .latest_confirmed
                .map(|c| c.bank.slot)
                .unwrap_or(0);
            if let Err(err) = view
                .refresh_from_rpc(client, url, current_slot, refresh_interval)
                .await
            {
                eprintln!("tpu topology rpc refresh failed: {err:#}");
            }
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// `GET /v2/tpu-topology`: serves the pre-encoded compact TPU topology snapshot with `ETag`
/// and `304 Not Modified` support.
pub(crate) async fn get_topology(State(api): State<Api>, headers: HeaderMap) -> Response {
    let Some(view) = api.banks.as_ref().and_then(|b| b.tpu_topology.as_ref()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((body, etag)) = view.current_body_and_etag() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "topology_not_ready"})),
        )
            .into_response();
    };

    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|inm| etag_matches(inm, &etag))
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, &etag)
            .body(Body::empty())
            .unwrap();
    }

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ETAG, &etag)
        .body(Body::from(body))
        .unwrap()
}

fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    if_none_match.split(',').any(|candidate| {
        let trimmed = candidate.trim().trim_start_matches("W/");
        trimmed == etag || trimmed == "*"
    })
}

fn compute_etag(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(18);
    hex.push('"');
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex.push('"');
    hex
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn is_loopback_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    matches!(
        parsed.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    )
}

fn is_routable_public_addr(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_broadcast()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        }
        IpAddr::V6(ip) => !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(),
    }
}

async fn rpc_call(http: &Client, url: &str, method: &str, params: Value) -> Result<Value> {
    let resp = http
        .post(url)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .send()
        .await?
        .error_for_status()?;
    let val: Value = resp.json().await?;
    if let Some(err) = val.get("error") {
        anyhow::bail!("rpc_{method}_error: {err}");
    }
    val.get("result")
        .cloned()
        .with_context(|| format!("missing_rpc_result_{method}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bank_server::BankApi, bank_store::BankStore, server, store::Store};
    use axum::{Router, routing::post};
    use blockzilla_bank_stream_v2 as v2;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::TcpListener;

    #[derive(Clone, Default)]
    struct MockValidatorRpc {
        epoch_calls: Arc<AtomicU64>,
        nodes_calls: Arc<AtomicU64>,
        sched_calls: Arc<AtomicU64>,
    }

    async fn handle_mock_rpc(
        State(mock): State<MockValidatorRpc>,
        Json(body): Json<Value>,
    ) -> (StatusCode, Json<Value>) {
        match body["method"].as_str().unwrap_or("") {
            "getEpochInfo" => {
                mock.epoch_calls.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "epoch": 700,
                            "absoluteSlot": 1005,
                            "slotIndex": 5,
                            "slotsInEpoch": 100
                        }
                    })),
                )
            }
            "getClusterNodes" => {
                mock.nodes_calls.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": [
                            {
                                "pubkey": "ValScheduled1111111111111111111111111111111",
                                "tpuQuic": "1.1.1.1:8004",
                                "tpuForwardsQuic": "1.1.1.1:8005"
                            },
                            {
                                "pubkey": "RpcOnlyUnscheduled1111111111111111111111111",
                                "tpuQuic": "2.2.2.2:8004"
                            },
                            {
                                "pubkey": "ValPrivateIp1111111111111111111111111111111",
                                "tpuQuic": "10.0.0.1:8004"
                            }
                        ]
                    })),
                )
            }
            "getLeaderSchedule" => {
                mock.sched_calls.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "ValScheduled1111111111111111111111111111111": [5, 6, 7],
                            "ValPrivateIp1111111111111111111111111111111": [8]
                        }
                    })),
                )
            }
            _ => (
                StatusCode::BAD_REQUEST,
                Json(json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "unknown"}})),
            ),
        }
    }

    #[tokio::test]
    async fn rpc_refresh_filters_to_scheduled_leaders_and_serves_etag_304() {
        let mock = MockValidatorRpc::default();
        let rpc_app = Router::new()
            .route("/", post(handle_mock_rpc))
            .with_state(mock.clone());
        let rpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        let rpc_srv = tokio::spawn(async move {
            let _ = axum::serve(rpc_listener, rpc_app).await;
        });

        let view = Arc::new(TopologyView::new());
        let http = Client::builder().no_proxy().build().unwrap();
        let rpc_url = format!("http://{rpc_addr}/");

        // First refresh pulls epoch, cluster nodes, and leader schedule once.
        let changed = view
            .refresh_from_rpc(&http, &rpc_url, 1005, Duration::from_secs(300))
            .await
            .unwrap();
        assert!(changed);
        assert_eq!(mock.epoch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.nodes_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.sched_calls.load(Ordering::SeqCst), 1);

        // Second refresh inside same epoch & refresh window does ZERO RPC calls!
        let changed2 = view
            .refresh_from_rpc(&http, &rpc_url, 1006, Duration::from_secs(300))
            .await
            .unwrap();
        assert!(!changed2);
        assert_eq!(mock.epoch_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.nodes_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.sched_calls.load(Ordering::SeqCst), 1);

        // Mount relay router and test public GET /v2/tpu-topology + 304 Not Modified!
        let src = v2::SourceIdentity {
            genesis_hash: bs58::encode([1u8; 32]).into_string(),
            node_identity: bs58::encode([2u8; 32]).into_string(),
            agave_revision: "test".into(),
            session_id: "topo-test".into(),
        };
        let base = v2::cursor(&src.session_id, 0, "-");
        let banks = BankStore::open_memory(src.clone(), base.clone(), v2::MAX_FRAME).unwrap();
        let api = Api {
            store: Store::open(base, v2::MAX_FRAME, None).unwrap(),
            tokens: crate::server::TokenSet::single("k".repeat(32)),
            cors: None,
            requests: Arc::new(tokio::sync::Semaphore::new(16)),
            allow_query_api_key: false,
            public_blockhashes: false,
            public_requests: Arc::new(tokio::sync::Semaphore::new(16)),
            banks: Some(BankApi {
                store: banks,
                origin: false,
                output: None,
                public_views: Some(Default::default()),
                tpu_topology: Some(view.clone()),
                hot_upstream: None,
                direct_beam: false,
                serve_beam: false,
            }),
            bank_only: true,
        };
        let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_listener.local_addr().unwrap();
        let relay_srv = tokio::spawn(async move {
            let _ = axum::serve(relay_listener, server::router(api)).await;
        });

        let url = format!("http://{relay_addr}/v2/tpu-topology");
        let resp1 = http.get(&url).send().await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        let etag = resp1
            .headers()
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let snap: TpuTopologySnapshot = resp1.json().await.unwrap();
        assert_eq!(snap.epoch, 700);
        assert_eq!(snap.epoch_start_slot, 1000);
        assert_eq!(snap.slots_in_epoch, 100);
        // Unscheduled RPC node is stripped! Only the 2 scheduled leaders remain.
        assert_eq!(snap.validators.len(), 2);
        let private_val = snap
            .validators
            .iter()
            .find(|v| v.identity.starts_with("ValPrivateIp"))
            .unwrap();
        assert!(private_val.tpu_quic.is_none());
        let pub_val = snap
            .validators
            .iter()
            .find(|v| v.identity.starts_with("ValScheduled"))
            .unwrap();
        assert_eq!(pub_val.tpu_quic.as_deref(), Some("1.1.1.1:8004"));

        // Second HTTP GET with matching If-None-Match -> 304 Not Modified (0 body bytes)!
        let resp2 = http
            .get(&url)
            .header(header::IF_NONE_MATCH, &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::NOT_MODIFIED);
        assert!(resp2.bytes().await.unwrap().is_empty());

        relay_srv.abort();
        rpc_srv.abort();
    }

    #[test]
    fn file_refresh_loads_and_deduplicates_unchanged_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tpu-topology.json");
        let snap = TpuTopologySnapshot {
            epoch: 702,
            epoch_start_slot: 5000,
            slots_in_epoch: 4,
            validators: vec![TpuTopologyValidator {
                identity: "SidecarVal11111111111111111111111111111111".into(),
                tpu_quic: Some("1.1.1.1:8004".into()),
                tpu_forwards_quic: None,
            }],
            slot_to_validator: vec![0, 0, 0, 0],
        };
        std::fs::write(&path, serde_json::to_vec(&snap).unwrap()).unwrap();

        let view = TopologyView::new();
        assert!(view.refresh_from_file(&path).unwrap());
        assert!(!view.refresh_from_file(&path).unwrap());
        assert!(view.cached_etag().is_some());
    }
}
