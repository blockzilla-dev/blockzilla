//! One RAM-only ledger response. This is not a native stream frame or an R2
//! archive locator, and it contains no stream cursor or native root proof.

use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use blockzilla_archive_v2::ArchiveV2HotBlockIndexRow;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::convert::encode_slot_bundle;
use crate::ledger::{SlotReadFailure, load_slot, open_read_only};
use crate::source::SlotData;

pub(crate) const MAGIC: &[u8; 8] = b"BZLGR01!";
pub(crate) const MAX_METADATA_BYTES: usize = 4096;
pub(crate) const MAX_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_HOT_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_TRANSACTIONS: usize = 65_536;
const READ_DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct HotRow {
    pub block_id: u32,
    pub slot: u64,
    pub compressed_offset: u64,
    pub compressed_len: u32,
    pub uncompressed_len: u32,
    pub tx_count: u32,
    pub first_tx_ordinal: u64,
    pub first_signature_ordinal: u64,
    pub signature_count: u32,
}

impl From<ArchiveV2HotBlockIndexRow> for HotRow {
    fn from(row: ArchiveV2HotBlockIndexRow) -> Self {
        Self {
            block_id: row.block_id,
            slot: row.slot,
            compressed_offset: row.compressed_offset,
            compressed_len: row.compressed_len,
            uncompressed_len: row.uncompressed_len,
            tx_count: row.tx_count,
            first_tx_ordinal: row.first_tx_ordinal,
            first_signature_ordinal: row.first_signature_ordinal,
            signature_count: row.signature_count,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Metadata {
    pub version: u16,
    pub slot: u64,
    pub parent_slot: u64,
    /// Standard Solana Base58 hashes, as in JSON getBlock responses.
    pub blockhash: String,
    pub previous_blockhash: String,
    pub tx_count: u32,
    pub hot: HotRow,
    pub sha256: String,
    pub length: u64,
    pub message_schema: u8,
    pub metadata_schema: u8,
    pub rooted: bool,
    pub metadata_complete: bool,
}

pub(crate) struct Response {
    metadata: Vec<u8>,
    bundle: Vec<u8>,
}

impl Response {
    fn from_slot(block: &SlotData) -> Result<Self> {
        let encoded = encode_slot_bundle(block)?;
        let metadata = Metadata {
            version: 1,
            slot: block.slot,
            parent_slot: block.parent_slot.context("missing parent slot")?,
            blockhash: bs58::encode(block.blockhash).into_string(),
            previous_blockhash: bs58::encode(
                block.previous_blockhash.context("missing parent hash")?,
            )
            .into_string(),
            tx_count: encoded.hot.tx_count,
            hot: encoded.hot.into(),
            sha256: hex::encode(Sha256::digest(&encoded.bytes)),
            length: encoded.bytes.len() as u64,
            message_schema: 0,
            metadata_schema: 0,
            rooted: true,
            metadata_complete: true,
        };
        let metadata = serde_json::to_vec(&metadata).context("encode one-slot metadata")?;
        if metadata.is_empty() || metadata.len() > MAX_METADATA_BYTES {
            bail!("one-slot metadata exceeds its byte limit");
        }
        Ok(Self {
            metadata,
            bundle: encoded.bytes,
        })
    }

    /// Write the four parts directly. Do not copy the complete bundle into a
    /// second frame allocation, and do not write anything before all checks.
    pub(crate) fn write_to(&self, output: &mut impl Write) -> Result<()> {
        let result = (|| {
            output.write_all(MAGIC)?;
            output.write_all(&(self.metadata.len() as u32).to_le_bytes())?;
            output.write_all(&self.metadata)?;
            output.write_all(&self.bundle)?;
            output.flush()
        })();
        result.map_err(|error| {
            anyhow!(CommandFailure {
                exit_code: 7,
                message: format!("write one-slot frame: {error}")
            })
        })
    }
}

#[derive(Debug)]
struct CommandFailure {
    exit_code: i32,
    message: String,
}

impl std::fmt::Display for CommandFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.message.fmt(f)
    }
}
impl std::error::Error for CommandFailure {}

pub(crate) fn exit_code(error: &anyhow::Error) -> Option<i32> {
    error.chain().find_map(|cause| {
        cause
            .downcast_ref::<SlotReadFailure>()
            .map(|failure| failure.exit_code)
            .or_else(|| {
                cause
                    .downcast_ref::<CommandFailure>()
                    .map(|failure| failure.exit_code)
            })
    })
}

/// Each process opens a fresh strict read-only handle. The CLI exits on the
/// deadline, which also stops its read thread; it never returns a partial body.
pub(crate) fn read_with_deadline(ledger: PathBuf, slot: u64) -> Result<Response> {
    if !cfg!(feature = "bounded-ledger-read") {
        return Err(anyhow!(CommandFailure {
            exit_code: 7,
            message: "read-slot-compact requires the checked bounded-ledger-read SDK build".into(),
        }));
    }
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = (|| {
            let block = {
                let blockstore = open_read_only(&ledger)?;
                load_slot(&blockstore, slot)?
            };
            Response::from_slot(&block)
        })();
        let _ = send.send(result);
    });
    match receive.recv_timeout(READ_DEADLINE) {
        Ok(Ok(response)) => Ok(response),
        Ok(Err(error)) => {
            let code = exit_code(&error).unwrap_or(7);
            Err(anyhow!(CommandFailure {
                exit_code: code,
                message: format!("{error:#}")
            }))
        }
        Err(mpsc::RecvTimeoutError::Timeout) => Err(anyhow!(CommandFailure {
            exit_code: 8,
            message: "one-slot ledger read exceeded 10 seconds".into(),
        })),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(anyhow!(CommandFailure {
            exit_code: 7,
            message: "one-slot ledger reader stopped without a result".into(),
        })),
    }
}
