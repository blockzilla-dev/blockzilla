//! Minimal JSON-RPC 2.0 client for Agave's local `<ledger>/admin.rpc` Unix socket.
//!
//! Used for:
//! - `blockstorePurge`: triggered only AFTER finalized chunks are verified in
//!   durable storage and registered in the `getBlock` catalog.
//! - `startHistoricalRecovery` / `historicalRecoveryStatus`: drives Agave's
//!   isolated background historical shred recovery on node restart gaps.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoricalRecoveryPhase {
    #[default]
    Idle,
    Running,
    Completed,
    Incomplete,
    Failed,
}

impl HistoricalRecoveryPhase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Incomplete | Self::Failed)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalRecoveryStatus {
    pub phase: HistoricalRecoveryPhase,
    pub recovery_ledger_path: String,
    pub preserved_snapshot_slot: Option<u64>,
    pub requested_start_slot: Option<u64>,
    pub requested_end_slot: Option<u64>,
    pub chain_reached_start: bool,
    pub lowest_recovered_slot: Option<u64>,
    pub recovered_slots: u64,
    pub skipped_slots: u64,
    pub unrecoverable_slot_count: u64,
    pub unrecoverable_slots: Vec<u64>,
    pub received_shreds: u64,
    pub rejected_shreds: u64,
    pub requests_sent: u64,
    pub pings_answered: u64,
    pub last_error: Option<String>,
    pub updated_at_ms: u64,
}

/// Send `blockstorePurge(maximum_purge_slot)` to `<ledger_dir>/admin.rpc`.
pub async fn blockstore_purge(
    ledger_dir: &Path,
    maximum_purge_slot: u64,
    rpc_timeout: Duration,
) -> Result<()> {
    call_admin_rpc(
        ledger_dir,
        "blockstorePurge",
        json!([maximum_purge_slot]),
        rpc_timeout,
    )
    .await?;
    Ok(())
}

/// Send `startHistoricalRecovery(start_slot, end_slot)` to `<ledger_dir>/admin.rpc`.
pub async fn start_historical_recovery(
    ledger_dir: &Path,
    start_slot: u64,
    end_slot: u64,
    rpc_timeout: Duration,
) -> Result<()> {
    call_admin_rpc(
        ledger_dir,
        "startHistoricalRecovery",
        json!([start_slot, end_slot]),
        rpc_timeout,
    )
    .await?;
    Ok(())
}

/// Query `historicalRecoveryStatus()` from `<ledger_dir>/admin.rpc`.
pub async fn historical_recovery_status(
    ledger_dir: &Path,
    rpc_timeout: Duration,
) -> Result<HistoricalRecoveryStatus> {
    let result = call_admin_rpc(ledger_dir, "historicalRecoveryStatus", json!([]), rpc_timeout)
        .await?;
    serde_json::from_value(result).context("parse historicalRecoveryStatus response")
}

async fn call_admin_rpc(
    ledger_dir: &Path,
    method: &str,
    params: Value,
    rpc_timeout: Duration,
) -> Result<Value> {
    let socket_path = ledger_dir.join("admin.rpc");
    timeout(rpc_timeout, async {
        let stream = UnixStream::connect(&socket_path)
            .await
            .with_context(|| format!("connect to Agave admin RPC {}", socket_path.display()))?;
        let (read_half, mut write_half) = stream.into_split();
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut payload = serde_json::to_vec(&request)?;
        payload.push(b'\n');
        write_half
            .write_all(&payload)
            .await
            .with_context(|| format!("write admin.rpc {method} request"))?;
        write_half
            .flush()
            .await
            .with_context(|| format!("flush admin.rpc {method} request"))?;

        let mut reader = BufReader::new(read_half);
        let mut line = Vec::new();
        let mut total = 0usize;
        loop {
            let n = reader
                .read_until(b'\n', &mut line)
                .await
                .context("read admin.rpc response")?;
            if n == 0 {
                break;
            }
            total += n;
            ensure!(
                total <= MAX_RESPONSE_BYTES,
                "admin.rpc response exceeded {MAX_RESPONSE_BYTES} bytes"
            );
            if line.ends_with(b"\n") {
                break;
            }
        }
        ensure!(!line.is_empty(), "admin.rpc closed without a response");
        let reply: Value =
            serde_json::from_slice(&line).context("parse admin.rpc JSON-RPC response")?;
        if let Some(error) = reply.get("error").filter(|v| !v.is_null()) {
            bail!("admin.rpc {method} failed: {error}");
        }
        ensure!(
            reply.get("id") == Some(&json!(1)),
            "admin.rpc returned unexpected JSON-RPC id: {reply}"
        );
        let Some(result) = reply.get("result") else {
            bail!("admin.rpc returned JSON-RPC envelope missing result: {reply}");
        };
        Ok(result.clone())
    })
    .await
    .with_context(|| format!("admin.rpc {method} timed out"))?
}
