//! Streaming Old Faithful CARv1 repair overlay extractor & applier (`I3`).
//!
//! Extracts two compact sparse overlays from an Old Faithful epoch `.car` file (or stdin `-`):
//! 1. **`commission_bps`** (epochs `1003..=1030`): SIMD-0291 validator commission in basis points
//!    dropped by older V2 builders that predated protobuf `Reward.commission_bps = 6`.
//! 2. **Log whitespace repairs** (all epochs): raw `Vec<String>` log lines ONLY for the ~0.017%
//!    of transactions whose CAR logs contain trailing whitespace, empty lines, or non-canonical
//!    `Program data:` / `Program return:` spacing stripped by the pre-`fa756abec` log parser.
//!
//! Binary overlay format (`BZCARR01`, little-endian):
//! - `[0..8]`   magic `b"BZCARR01"`
//! - `[8..10]`  version `u16 = 1`
//! - `[10..12]` mode_flags `u16` (bit 0 = rewards_bps, bit 1 = logs)
//! - `[12..20]` epoch `u64`
//! - `[20..28]` source_blocks_scanned `u64`
//! - `[28..32]` reward_slot_count `u32`, followed by sorted slot blocks of `CarRewardBpsEntry`
//! - `log_slot_count: u32`, followed by sorted slot blocks of `CarLogRepairEntry`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_LOGS, ARCHIVE_V2_TX_FLAG_HAS_METADATA, ArchiveV2HotBlockBlob,
    decode_archive_v2_historical_source_metadata_owned,
};
use blockzilla_compact::{CompactLogStream, parse_logs_with_compactor, render_logs};
use blockzilla_primitives::{
    CompactPubkey, PubkeyResolver, decode_pubkey_base58, wincode_leb128_config,
};
use blockzilla_registry::RawPubkeyCompactor;
use blockzilla_solana_wire::confirmed_block::{Rewards, TransactionStatusMeta};
use blockzilla_solana_wire::metadata_decoder::{
    TransactionStatusMetaReuse, ZstdReusableDecoder, decode_rewards_from_frame,
    decode_transaction_status_meta_from_frame_reusing,
};
use minicbor::Decoder;
use minicbor::data::Type;
use serde::Serialize;

pub const CAR_REPAIR_MAGIC: &[u8; 8] = b"BZCARR01";
pub const CAR_REPAIR_VERSION: u16 = 1;
pub const CAR_REPAIR_FLAG_REWARDS_BPS: u16 = 1 << 0;
pub const CAR_REPAIR_FLAG_LOGS: u16 = 1 << 1;

const CAR_CID_LEN: usize = 36;
const CAR_IO_BUF_BYTES: usize = 256 << 10;
const MAX_UVARINT_BYTES: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CarRepairMode {
    All,
    RewardsBps,
    Logs,
}

impl CarRepairMode {
    pub fn wants_rewards_bps(self) -> bool {
        matches!(self, Self::All | Self::RewardsBps)
    }

    pub fn wants_logs(self) -> bool {
        matches!(self, Self::All | Self::Logs)
    }

    pub fn flags(self) -> u16 {
        let mut f = 0u16;
        if self.wants_rewards_bps() {
            f |= CAR_REPAIR_FLAG_REWARDS_BPS;
        }
        if self.wants_logs() {
            f |= CAR_REPAIR_FLAG_LOGS;
        }
        f
    }
}

#[derive(Debug, Clone)]
pub struct ExtractCarRepairsOptions {
    pub car_path: PathBuf,
    pub output_path: PathBuf,
    pub epoch: u64,
    pub mode: CarRepairMode,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractCarRepairsReport {
    pub car_path: String,
    pub output_path: String,
    pub epoch: u64,
    pub mode: CarRepairMode,
    pub blocks_scanned: u64,
    pub reward_slots_with_bps: usize,
    pub reward_entries_with_bps: usize,
    pub log_slots_repaired: usize,
    pub log_txs_repaired: usize,
    pub overlay_bytes: u64,
    pub elapsed_secs: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarRewardBpsEntry {
    pub reward_index: u32,
    pub pubkey: [u8; 32],
    pub lamports: i64,
    pub post_balance: u64,
    pub reward_type: i32,
    pub commission_bps: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarLogRepairEntry {
    pub tx_index: u32,
    pub log_messages: Vec<String>,
}

/// Loaded `BZCARR01` sparse CAR repair overlay for one epoch.
#[derive(Debug)]
pub struct CarRepairOverlay {
    pub epoch: u64,
    pub mode_flags: u16,
    pub source_blocks_scanned: u64,
    pub rewards_bps: HashMap<u64, Vec<CarRewardBpsEntry>>,
    pub log_repairs: HashMap<u64, Vec<CarLogRepairEntry>>,
    reward_slots_applied: AtomicUsize,
    log_slots_applied: AtomicUsize,
    reward_entries_applied: AtomicUsize,
    log_txs_applied: AtomicUsize,
}

impl CarRepairOverlay {
    pub fn new(
        epoch: u64,
        mode_flags: u16,
        source_blocks_scanned: u64,
        rewards_bps: HashMap<u64, Vec<CarRewardBpsEntry>>,
        log_repairs: HashMap<u64, Vec<CarLogRepairEntry>>,
    ) -> Self {
        Self {
            epoch,
            mode_flags,
            source_blocks_scanned,
            rewards_bps,
            log_repairs,
            reward_slots_applied: AtomicUsize::new(0),
            log_slots_applied: AtomicUsize::new(0),
            reward_entries_applied: AtomicUsize::new(0),
            log_txs_applied: AtomicUsize::new(0),
        }
    }

    pub fn has_slot(&self, slot: u64) -> bool {
        self.rewards_bps.contains_key(&slot) || self.log_repairs.contains_key(&slot)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let f = File::open(path)
            .with_context(|| format!("open CAR repair overlay {}", path.display()))?;
        let mut r = BufReader::with_capacity(4 << 20, f);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)
            .context("read BZCARR01 overlay magic")?;
        ensure!(
            &magic == CAR_REPAIR_MAGIC,
            "invalid CAR repair overlay magic {:?} (expected BZCARR01)",
            magic
        );
        let version = read_u16_le(&mut r)?;
        ensure!(
            version == CAR_REPAIR_VERSION,
            "unsupported CAR repair overlay version {version}"
        );
        let mode_flags = read_u16_le(&mut r)?;
        ensure!(
            mode_flags & !(CAR_REPAIR_FLAG_REWARDS_BPS | CAR_REPAIR_FLAG_LOGS) == 0,
            "unsupported CAR repair overlay mode flags 0x{mode_flags:04x}"
        );
        let epoch = read_u64_le(&mut r)?;
        let source_blocks_scanned = read_u64_le(&mut r)?;

        let reward_slot_count = read_u32_le(&mut r)? as usize;
        let mut rewards_bps = HashMap::with_capacity(reward_slot_count);
        for _ in 0..reward_slot_count {
            let slot = read_u64_le(&mut r)?;
            let entry_count = read_u32_le(&mut r)? as usize;
            let mut entries = Vec::with_capacity(entry_count);
            for _ in 0..entry_count {
                let reward_index = read_u32_le(&mut r)?;
                let mut pubkey = [0u8; 32];
                r.read_exact(&mut pubkey)?;
                let lamports = read_i64_le(&mut r)?;
                let post_balance = read_u64_le(&mut r)?;
                let reward_type = read_i32_le(&mut r)?;
                let commission_bps = read_u16_le(&mut r)?;
                entries.push(CarRewardBpsEntry {
                    reward_index,
                    pubkey,
                    lamports,
                    post_balance,
                    reward_type,
                    commission_bps,
                });
            }
            ensure!(
                rewards_bps.insert(slot, entries).is_none(),
                "duplicate reward_bps slot {slot} in CAR repair overlay"
            );
        }

        let log_slot_count = read_u32_le(&mut r)? as usize;
        let mut log_repairs = HashMap::with_capacity(log_slot_count);
        for _ in 0..log_slot_count {
            let slot = read_u64_le(&mut r)?;
            let tx_count = read_u32_le(&mut r)? as usize;
            let mut txs = Vec::with_capacity(tx_count);
            for _ in 0..tx_count {
                let tx_index = read_u32_le(&mut r)?;
                let line_count = read_u32_le(&mut r)? as usize;
                let mut log_messages = Vec::with_capacity(line_count);
                for _ in 0..line_count {
                    let byte_len = read_u32_le(&mut r)? as usize;
                    let mut buf = vec![0u8; byte_len];
                    r.read_exact(&mut buf)?;
                    let line = String::from_utf8(buf).with_context(|| {
                        format!("non-UTF-8 repaired log line at slot {slot} tx {tx_index}")
                    })?;
                    log_messages.push(line);
                }
                txs.push(CarLogRepairEntry {
                    tx_index,
                    log_messages,
                });
            }
            ensure!(
                log_repairs.insert(slot, txs).is_none(),
                "duplicate log_repair slot {slot} in CAR repair overlay"
            );
        }

        let mut trailing = [0u8; 1];
        ensure!(
            r.read(&mut trailing)? == 0,
            "unexpected trailing bytes in CAR repair overlay {}",
            path.display()
        );

        Ok(Self::new(
            epoch,
            mode_flags,
            source_blocks_scanned,
            rewards_bps,
            log_repairs,
        ))
    }

    pub fn write(&self, path: &Path) -> Result<u64> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("bzcar.tmp.{}", std::process::id()));
        {
            let f = File::create(&tmp)
                .with_context(|| format!("create CAR repair overlay temp {}", tmp.display()))?;
            let mut w = BufWriter::with_capacity(4 << 20, f);
            w.write_all(CAR_REPAIR_MAGIC)?;
            w.write_all(&CAR_REPAIR_VERSION.to_le_bytes())?;
            w.write_all(&self.mode_flags.to_le_bytes())?;
            w.write_all(&self.epoch.to_le_bytes())?;
            w.write_all(&self.source_blocks_scanned.to_le_bytes())?;

            let sorted_rewards: BTreeMap<u64, &Vec<CarRewardBpsEntry>> =
                self.rewards_bps.iter().map(|(&s, v)| (s, v)).collect();
            w.write_all(&u32::try_from(sorted_rewards.len())?.to_le_bytes())?;
            for (slot, entries) in sorted_rewards {
                w.write_all(&slot.to_le_bytes())?;
                w.write_all(&u32::try_from(entries.len())?.to_le_bytes())?;
                for e in entries {
                    w.write_all(&e.reward_index.to_le_bytes())?;
                    w.write_all(&e.pubkey)?;
                    w.write_all(&e.lamports.to_le_bytes())?;
                    w.write_all(&e.post_balance.to_le_bytes())?;
                    w.write_all(&e.reward_type.to_le_bytes())?;
                    w.write_all(&e.commission_bps.to_le_bytes())?;
                }
            }

            let sorted_logs: BTreeMap<u64, &Vec<CarLogRepairEntry>> =
                self.log_repairs.iter().map(|(&s, v)| (s, v)).collect();
            w.write_all(&u32::try_from(sorted_logs.len())?.to_le_bytes())?;
            for (slot, txs) in sorted_logs {
                w.write_all(&slot.to_le_bytes())?;
                w.write_all(&u32::try_from(txs.len())?.to_le_bytes())?;
                for tx in txs {
                    w.write_all(&tx.tx_index.to_le_bytes())?;
                    w.write_all(&u32::try_from(tx.log_messages.len())?.to_le_bytes())?;
                    for line in &tx.log_messages {
                        w.write_all(&u32::try_from(line.len())?.to_le_bytes())?;
                        w.write_all(line.as_bytes())?;
                    }
                }
            }
            w.flush()?;
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
        Ok(std::fs::metadata(path)?.len())
    }

    pub fn reset_applied_counters(&self) {
        self.reward_slots_applied.store(0, Ordering::Relaxed);
        self.log_slots_applied.store(0, Ordering::Relaxed);
        self.reward_entries_applied.store(0, Ordering::Relaxed);
        self.log_txs_applied.store(0, Ordering::Relaxed);
    }

    /// Fail-closed check after converting an epoch: every slot in the overlay MUST have matched
    /// an actual block in the converted epoch.
    pub fn ensure_all_consumed(&self) -> Result<(usize, usize)> {
        let r_slots = self.reward_slots_applied.load(Ordering::Acquire);
        ensure!(
            r_slots == self.rewards_bps.len(),
            "CAR repair overlay rewards_bps consumption mismatch: applied {r_slots}/{} slots",
            self.rewards_bps.len()
        );
        let l_slots = self.log_slots_applied.load(Ordering::Acquire);
        ensure!(
            l_slots == self.log_repairs.len(),
            "CAR repair overlay log_repairs consumption mismatch: applied {l_slots}/{} slots",
            self.log_repairs.len()
        );
        Ok((
            self.reward_entries_applied.load(Ordering::Acquire),
            self.log_txs_applied.load(Ordering::Acquire),
        ))
    }

    /// Apply fail-closed `commission_bps` and log whitespace repairs to one decoded V2 hot block.
    ///
    /// `resolve_pk` resolves a source `CompactPubkey` (1-based `Id` or `Raw`) to its 32-byte key.
    /// Repaired log streams are encoded with [`RawPubkeyCompactor`] so downstream remap passes
    /// assign target registry IDs automatically.
    pub fn apply_to_hot_block<F>(
        &self,
        slot: u64,
        hot: &mut ArchiveV2HotBlockBlob,
        resolve_pk: F,
    ) -> Result<bool>
    where
        F: Fn(&CompactPubkey) -> Result<[u8; 32]>,
    {
        let mut modified = false;

        if let Some(entries) = self.rewards_bps.get(&slot) {
            let rewards = hot.header.rewards.as_mut().with_context(|| {
                format!(
                    "CAR repair overlay has {} commission_bps entries for slot {slot}, but source block has no rewards",
                    entries.len()
                )
            })?;
            let rewards_len = rewards.decoded.len();
            for entry in entries {
                let idx = entry.reward_index as usize;
                let rw = rewards.decoded.get_mut(idx).with_context(|| {
                    format!(
                        "CAR repair overlay reward_index {idx} out of range (len={rewards_len}) at slot {slot}"
                    )
                })?;
                let actual_pk = resolve_pk(&rw.pubkey)?;
                ensure!(
                    actual_pk == entry.pubkey,
                    "CAR repair overlay reward[{idx}] pubkey mismatch at slot {slot}"
                );
                ensure!(
                    rw.lamports == entry.lamports && rw.post_balance == entry.post_balance,
                    "CAR repair overlay reward[{idx}] balance mismatch at slot {slot}: source=({}, {}) vs car=({}, {})",
                    rw.lamports,
                    rw.post_balance,
                    entry.lamports,
                    entry.post_balance
                );
                ensure!(
                    rw.reward_type == entry.reward_type,
                    "CAR repair overlay reward[{idx}] type mismatch at slot {slot}: source={} vs car={}",
                    rw.reward_type,
                    entry.reward_type
                );
                if let Some(pct) = rw.commission {
                    ensure!(
                        u16::from(pct) * 100 == entry.commission_bps,
                        "CAR repair overlay reward[{idx}] conflicting commission pct={pct} vs bps={} at slot {slot}",
                        entry.commission_bps
                    );
                }
                rw.commission_bps = Some(entry.commission_bps);
                modified = true;
            }
            self.reward_slots_applied.fetch_add(1, Ordering::Relaxed);
            self.reward_entries_applied
                .fetch_add(entries.len(), Ordering::Relaxed);
        }

        if let Some(tx_repairs) = self.log_repairs.get(&slot) {
            struct FnResolver<G>(G);
            impl<G: Fn(&CompactPubkey) -> Result<[u8; 32]>> PubkeyResolver for FnResolver<G> {
                fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
                    (self.0)(&CompactPubkey::Id(id)).ok()
                }
            }
            let resolver = FnResolver(&resolve_pk);

            let mut repairs_by_tx: HashMap<usize, &CarLogRepairEntry> =
                HashMap::with_capacity(tx_repairs.len());
            for r in tx_repairs {
                let idx = r.tx_index as usize;
                ensure!(
                    idx < hot.tx_rows.len(),
                    "CAR repair overlay tx_index {idx} out of range (len={}) at slot {slot}",
                    hot.tx_rows.len()
                );
                ensure!(
                    repairs_by_tx.insert(idx, r).is_none(),
                    "duplicate CAR log repair tx_index {idx} at slot {slot}"
                );
            }

            let old_meta_bytes = std::mem::take(&mut hot.metadata_bytes);
            let mut new_meta_bytes = Vec::with_capacity(old_meta_bytes.len() + 256);
            for (tx_idx, row) in hot.tx_rows.iter_mut().enumerate() {
                let off = row.metadata_offset as usize;
                let len = row.metadata_len as usize;
                let slice = old_meta_bytes.get(off..off + len).with_context(|| {
                    format!(
                        "tx_row[{tx_idx}] metadata slice {off}..{} out of bounds (len={}) at slot {slot}",
                        off + len,
                        old_meta_bytes.len()
                    )
                })?;
                if let Some(repair) = repairs_by_tx.get(&tx_idx) {
                    ensure!(
                        (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) != 0 && !slice.is_empty(),
                        "CAR repair overlay targets slot {slot} tx {tx_idx}, but tx has no metadata"
                    );
                    let (mut meta, _) = decode_archive_v2_historical_source_metadata_owned(slice)
                        .with_context(|| {
                        format!(
                            "decode source metadata for CAR log repair at slot {slot} tx {tx_idx}"
                        )
                    })?;
                    let existing_stream = meta.logs.as_ref().with_context(|| {
                        format!(
                            "CAR repair overlay targets slot {slot} tx {tx_idx}, but tx has no logs"
                        )
                    })?;
                    verify_repaired_logs_match_v2(
                        slot,
                        tx_idx,
                        existing_stream,
                        &repair.log_messages,
                        &resolver,
                    )?;
                    meta.logs = Some(parse_logs_with_compactor(
                        &repair.log_messages,
                        &RawPubkeyCompactor,
                    ));
                    let new_off = new_meta_bytes.len();
                    let encoded = wincode::config::serialize(&meta, wincode_leb128_config())?;
                    new_meta_bytes.extend_from_slice(&encoded);
                    row.metadata_offset = u32::try_from(new_off)?;
                    row.metadata_len = u32::try_from(encoded.len())?;
                    row.flags |= ARCHIVE_V2_TX_FLAG_HAS_LOGS;
                    modified = true;
                } else {
                    let new_off = new_meta_bytes.len();
                    new_meta_bytes.extend_from_slice(slice);
                    row.metadata_offset = u32::try_from(new_off)?;
                }
            }
            hot.metadata_bytes = new_meta_bytes;
            self.log_slots_applied.fetch_add(1, Ordering::Relaxed);
            self.log_txs_applied
                .fetch_add(tx_repairs.len(), Ordering::Relaxed);
        }

        Ok(modified)
    }
}

/// Fail-closed parity check between existing V2 logs and CAR raw repaired logs.
///
/// The pre-`fa756abec` V2 log parser could only lose:
/// 1. Empty lines (dropped completely),
/// 2. Trailing whitespace (`trim_end()`),
/// 3. Extra whitespace between base64 chunks in `Program data:` / `Program return:`.
///
/// Comparing the non-empty lines after whitespace normalization guarantees that every repaired
/// transaction matches the exact same log sequence in V2.
fn verify_repaired_logs_match_v2<R: PubkeyResolver>(
    slot: u64,
    tx_idx: usize,
    v2_stream: &CompactLogStream,
    car_lines: &[String],
    resolver: &R,
) -> Result<()> {
    let v2_lines = render_logs(v2_stream, resolver);
    let non_empty_car: Vec<&str> = car_lines
        .iter()
        .map(String::as_str)
        .filter(|l| !l.trim_end().is_empty())
        .collect();
    // Accept exact line-count match against either all CAR lines or non-empty CAR lines
    // (old parser dropped empty lines, while newer V2 blocks kept them).
    let expected_slice: Vec<&str> = if v2_lines.len() == car_lines.len() {
        car_lines.iter().map(String::as_str).collect()
    } else if v2_lines.len() == non_empty_car.len() {
        non_empty_car
    } else {
        bail!(
            "CAR log repair line count mismatch at slot {slot} tx {tx_idx}: v2={} vs car={} (non-empty={})",
            v2_lines.len(),
            car_lines.len(),
            non_empty_car.len()
        );
    };

    for (line_idx, (v2_l, car_l)) in v2_lines.iter().zip(expected_slice.iter()).enumerate() {
        if v2_l.as_str() == *car_l || v2_l.trim_end() == car_l.trim_end() {
            continue;
        }
        // Check `Program data:` / `Program return:` collapsed-whitespace equivalence.
        let v2_norm: Vec<&str> = v2_l.split_ascii_whitespace().collect();
        let car_norm: Vec<&str> = car_l.split_ascii_whitespace().collect();
        ensure!(
            v2_norm == car_norm,
            "CAR log repair content mismatch at slot {slot} tx {tx_idx} line {line_idx}: v2={v2_l:?} vs car={car_l:?}"
        );
    }
    Ok(())
}

/// Returns `true` if a raw Solana log line could have been altered or dropped by the
/// pre-`fa756abec` V2 log parser (`I3`).
#[inline]
pub fn log_line_needs_car_repair(line: &str) -> bool {
    if line.is_empty() || line.trim_end() != line {
        return true;
    }
    if let Some(rest) = line.strip_prefix("Program data: ")
        && (rest.is_empty() || rest.starts_with(' ') || rest.contains("  ") || rest.contains('\t'))
    {
        return true;
    }
    if let Some(rest) = line.strip_prefix("Program return: ")
        && (rest.is_empty() || rest.starts_with(' ') || rest.contains("  ") || rest.contains('\t'))
    {
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Streaming Old Faithful CARv1 decoder (zero dependency on external tools)
// ---------------------------------------------------------------------------

enum CarStreamInput {
    File(BufReader<File>),
    Stdin(BufReader<io::Stdin>),
}

impl CarStreamInput {
    #[inline]
    fn read_uvarint64(&mut self) -> Result<Option<u64>> {
        match self {
            Self::File(r) => read_uvarint64(r),
            Self::Stdin(r) => read_uvarint64(r),
        }
    }

    #[inline]
    fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        match self {
            Self::File(r) => r.read_exact(buf),
            Self::Stdin(r) => r.read_exact(buf),
        }
    }

    #[inline]
    fn skip_exact(&mut self, mut n: u64, discard_buf: &mut [u8]) -> Result<()> {
        match self {
            Self::File(r) => {
                r.seek_relative(i64::try_from(n).context("CAR skip exceeds i64")?)
                    .context("seek past CAR bytes")?;
                Ok(())
            }
            Self::Stdin(r) => {
                while n > 0 {
                    let want = usize::try_from(n.min(discard_buf.len() as u64)).unwrap();
                    let got = r.read(&mut discard_buf[..want])?;
                    ensure!(got > 0, "unexpected EOF while skipping {n} CAR stdin bytes");
                    n -= got as u64;
                }
                Ok(())
            }
        }
    }
}

#[inline]
fn read_uvarint64<R: Read>(reader: &mut R) -> Result<Option<u64>> {
    let mut val = 0u64;
    let mut shift = 0u32;
    let mut byte = [0u8; 1];
    for i in 0..MAX_UVARINT_BYTES {
        match reader.read(&mut byte) {
            Ok(0) => {
                if i == 0 {
                    return Ok(None);
                }
                bail!("unexpected EOF inside CAR uvarint at byte {i}");
            }
            Ok(1) => {
                let b = byte[0];
                if i == 9 && b > 1 {
                    bail!("CAR uvarint overflows u64");
                }
                val |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    return Ok(Some(val));
                }
                shift += 7;
            }
            Ok(_) => unreachable!(),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    bail!("CAR uvarint exceeded {MAX_UVARINT_BYTES} bytes")
}

#[inline]
fn peek_cbor_node_kind(prefix: &[u8]) -> Result<u64> {
    let mut dec = Decoder::new(prefix);
    let _ = dec
        .array()
        .map_err(|e| anyhow::anyhow!("CBOR array header peek failed: {e}"))?;
    dec.u64()
        .map_err(|e| anyhow::anyhow!("CBOR node kind peek failed: {e}"))
}

enum CborCidValue {
    CarCid([u8; CAR_CID_LEN]),
    InlineRaw(Vec<u8>),
}

fn parse_uvarint_slice(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (index, byte) in bytes.iter().take(10).copied().enumerate() {
        if byte < 0x80 {
            if index == 9 && byte > 1 {
                return None;
            }
            value |= u64::from(byte) << shift;
            return Some((value, index + 1));
        }
        value |= u64::from(byte & 0x7f) << shift;
        shift += 7;
    }
    None
}

fn parse_inline_raw_identity_cid(bytes: &[u8]) -> Option<&[u8]> {
    let (version, version_len) = parse_uvarint_slice(bytes)?;
    if version != 1 {
        return None;
    }
    let (codec, codec_len) = parse_uvarint_slice(&bytes[version_len..])?;
    if codec != 0x55 {
        return None;
    }
    let (mh_code, mh_code_len) = parse_uvarint_slice(&bytes[version_len + codec_len..])?;
    if mh_code != 0 {
        return None;
    }
    let digest_len_start = version_len + codec_len + mh_code_len;
    let (digest_len, digest_len_len) = parse_uvarint_slice(&bytes[digest_len_start..])?;
    let digest_start = digest_len_start + digest_len_len;
    let digest_end = digest_start.checked_add(usize::try_from(digest_len).ok()?)?;
    bytes.get(digest_start..digest_end)
}

fn decode_cbor_cid_value(dec: &mut Decoder<'_>) -> Result<CborCidValue> {
    if dec
        .datatype()
        .map_err(|e| anyhow::anyhow!("CBOR CID datatype error: {e}"))?
        == Type::Tag
    {
        let _ = dec
            .tag()
            .map_err(|e| anyhow::anyhow!("CBOR CID tag error: {e}"))?;
    }
    let raw = dec
        .bytes()
        .map_err(|e| anyhow::anyhow!("CBOR CID bytes error: {e}"))?;
    let norm = match raw {
        [0, rest @ ..] => rest,
        other => other,
    };
    if let Some(inline) = parse_inline_raw_identity_cid(norm) {
        return Ok(CborCidValue::InlineRaw(inline.to_vec()));
    }
    ensure!(
        norm.len() == CAR_CID_LEN,
        "expected 36-byte CAR CID or inline identity CID, got {} bytes",
        norm.len()
    );
    let mut cid = [0u8; CAR_CID_LEN];
    cid.copy_from_slice(norm);
    Ok(CborCidValue::CarCid(cid))
}

fn decode_cbor_car_cid(dec: &mut Decoder<'_>) -> Result<[u8; CAR_CID_LEN]> {
    match decode_cbor_cid_value(dec)? {
        CborCidValue::CarCid(cid) => Ok(cid),
        CborCidValue::InlineRaw(_) => {
            bail!("unexpected inline raw CID where 36-byte CAR CID was required")
        }
    }
}

struct PendingDataFrame {
    data: Vec<u8>,
    next: Vec<CborCidValue>,
}

/// Decode a CBOR `DataFrame`: `[kind=6, hash?, index?, total?, data: bytes, next?: [cid...]]`.
fn decode_dataframe_cbor(dec: &mut Decoder<'_>) -> Result<PendingDataFrame> {
    let len = dec
        .array()
        .map_err(|e| anyhow::anyhow!("DataFrame CBOR array error: {e}"))?
        .context("indefinite DataFrame CBOR array")?;
    ensure!(len >= 5, "DataFrame CBOR array too short ({len})");
    let _kind = dec
        .u64()
        .map_err(|e| anyhow::anyhow!("DataFrame kind error: {e}"))?;
    // Skip hash, index, total (fields 1, 2, 3)
    for _ in 0..3 {
        dec.skip()
            .map_err(|e| anyhow::anyhow!("DataFrame header field skip error: {e}"))?;
    }
    let data = dec
        .bytes()
        .map_err(|e| anyhow::anyhow!("DataFrame data bytes error: {e}"))?
        .to_vec();
    let mut next = Vec::new();
    if len > 5 {
        if dec
            .datatype()
            .map_err(|e| anyhow::anyhow!("DataFrame next datatype error: {e}"))?
            == Type::Null
        {
            dec.null()
                .map_err(|e| anyhow::anyhow!("DataFrame next null error: {e}"))?;
        } else {
            let next_len = dec
                .array()
                .map_err(|e| anyhow::anyhow!("DataFrame next array error: {e}"))?
                .context("indefinite DataFrame next array")?;
            next.reserve(next_len as usize);
            for _ in 0..next_len {
                next.push(decode_cbor_cid_value(dec)?);
            }
        }
    }
    for _ in 6..len {
        dec.skip()
            .map_err(|e| anyhow::anyhow!("DataFrame trailing field skip error: {e}"))?;
    }
    Ok(PendingDataFrame { data, next })
}

fn reassemble_dataframe(
    root: &PendingDataFrame,
    pool: &HashMap<[u8; CAR_CID_LEN], PendingDataFrame>,
    out: &mut Vec<u8>,
) -> Result<()> {
    out.clear();
    out.extend_from_slice(&root.data);
    if root.next.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::new();
    append_dataframe_next(&root.next, pool, out, &mut seen)
}

fn append_dataframe_next(
    refs: &[CborCidValue],
    pool: &HashMap<[u8; CAR_CID_LEN], PendingDataFrame>,
    out: &mut Vec<u8>,
    seen: &mut HashSet<[u8; CAR_CID_LEN]>,
) -> Result<()> {
    for item in refs {
        match item {
            CborCidValue::InlineRaw(bytes) => out.extend_from_slice(bytes),
            CborCidValue::CarCid(cid) => {
                ensure!(
                    seen.insert(*cid),
                    "cycle in CAR DataFrame continuation chain"
                );
                let frame = pool.get(cid).with_context(|| {
                    format!(
                        "missing CAR DataFrame continuation CID {}",
                        hex::encode(cid)
                    )
                })?;
                out.extend_from_slice(&frame.data);
                if !frame.next.is_empty() {
                    append_dataframe_next(&frame.next, pool, out, seen)?;
                }
            }
        }
    }
    Ok(())
}

/// Stream an Old Faithful CARv1 file (or stdin `-`) and emit a compact `BZCARR01` repair overlay.
pub fn extract_car_repairs(options: ExtractCarRepairsOptions) -> Result<ExtractCarRepairsReport> {
    let t0 = Instant::now();
    let mut reader = if options.car_path == Path::new("-") {
        CarStreamInput::Stdin(BufReader::with_capacity(CAR_IO_BUF_BYTES, io::stdin()))
    } else {
        let file = File::open(&options.car_path)
            .with_context(|| format!("open CAR {}", options.car_path.display()))?;
        CarStreamInput::File(BufReader::with_capacity(CAR_IO_BUF_BYTES, file))
    };
    let mut discard_buf = vec![0u8; 64 << 10];

    let header_len = reader
        .read_uvarint64()?
        .context("CAR file is empty (missing header length)")?;
    reader
        .skip_exact(header_len, &mut discard_buf)
        .context("skip CAR header")?;

    let wants_rewards = options.mode.wants_rewards_bps();
    let wants_logs = options.mode.wants_logs();

    let mut dataframes: HashMap<[u8; CAR_CID_LEN], PendingDataFrame> = HashMap::new();
    let mut pending_rewards: HashMap<[u8; CAR_CID_LEN], (u64, PendingDataFrame)> = HashMap::new();
    let mut pending_entries: HashMap<[u8; CAR_CID_LEN], Vec<[u8; CAR_CID_LEN]>> = HashMap::new();
    let mut pending_tx_log_repairs: HashMap<[u8; CAR_CID_LEN], Vec<String>> = HashMap::new();
    let mut pending_tx_deferred_meta: HashMap<[u8; CAR_CID_LEN], (u64, PendingDataFrame)> =
        HashMap::new();

    let mut rewards_bps_out: HashMap<u64, Vec<CarRewardBpsEntry>> = HashMap::new();
    let mut log_repairs_out: HashMap<u64, Vec<CarLogRepairEntry>> = HashMap::new();

    let mut payload_buf: Vec<u8> = Vec::with_capacity(64 << 10);
    let mut frame_reassembled: Vec<u8> = Vec::with_capacity(64 << 10);
    let mut zstd_dec = ZstdReusableDecoder::new();
    let mut reusable_meta = TransactionStatusMeta::default();
    let mut meta_reuse = TransactionStatusMetaReuse::default();
    let mut rewards_proto = Rewards::default();

    let mut cid = [0u8; CAR_CID_LEN];
    let mut prefix = [0u8; 16];
    let mut blocks_scanned = 0u64;
    let mut reward_entries_total = 0usize;
    let mut log_txs_total = 0usize;

    while let Some(entry_len_u64) = reader.read_uvarint64()? {
        let entry_len = usize::try_from(entry_len_u64).context("CAR entry length exceeds usize")?;
        ensure!(
            entry_len >= CAR_CID_LEN,
            "CAR section length {entry_len} < {CAR_CID_LEN}"
        );
        reader
            .read_exact(&mut cid)
            .context("read CAR section CID")?;
        let payload_len = entry_len - CAR_CID_LEN;
        let prefix_len = payload_len.min(prefix.len());
        reader
            .read_exact(&mut prefix[..prefix_len])
            .context("read CAR section CBOR prefix")?;
        let rem = payload_len - prefix_len;

        let kind = peek_cbor_node_kind(&prefix[..prefix_len])?;
        let needed = match kind {
            0 => wants_logs,
            1 => wants_logs,
            2 => true,
            5 => wants_rewards,
            6 => wants_rewards || wants_logs,
            _ => false,
        };
        if !needed {
            if rem > 0 {
                reader
                    .skip_exact(rem as u64, &mut discard_buf)
                    .context("skip unneeded CAR node")?;
            }
            continue;
        }

        payload_buf.clear();
        payload_buf.resize(payload_len, 0);
        payload_buf[..prefix_len].copy_from_slice(&prefix[..prefix_len]);
        if rem > 0 {
            reader
                .read_exact(&mut payload_buf[prefix_len..])
                .context("read CAR section payload")?;
        }

        match kind {
            6 => {
                // Standalone DataFrame continuation node.
                let mut dec = Decoder::new(&payload_buf);
                let df = decode_dataframe_cbor(&mut dec)
                    .context("decode standalone CAR DataFrame node")?;
                dataframes.insert(cid, df);
            }
            0 => {
                // Transaction: [0, data: DataFrame, metadata: DataFrame, slot: u64, index?: u64]
                let mut dec = Decoder::new(&payload_buf);
                let arr_len = dec
                    .array()
                    .map_err(|e| anyhow::anyhow!("Transaction CBOR array error: {e}"))?
                    .context("indefinite Transaction CBOR array")?;
                ensure!(arr_len >= 4, "Transaction CBOR array too short ({arr_len})");
                let _k = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Transaction kind error: {e}"))?;
                // Skip field 1 (`data` raw tx bytes) without allocating!
                dec.skip()
                    .map_err(|e| anyhow::anyhow!("Transaction data skip error: {e}"))?;
                let meta_df = decode_dataframe_cbor(&mut dec)
                    .context("decode Transaction metadata DataFrame")?;
                let slot = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Transaction slot error: {e}"))?;

                if meta_df.next.is_empty() {
                    if !meta_df.data.is_empty() {
                        decode_transaction_status_meta_from_frame_reusing(
                            slot,
                            &meta_df.data,
                            &mut reusable_meta,
                            &mut zstd_dec,
                            &mut meta_reuse,
                        )
                        .with_context(|| format!("decode tx metadata at slot {slot}"))?;
                        if reusable_meta
                            .log_messages
                            .iter()
                            .any(|l| log_line_needs_car_repair(l))
                        {
                            pending_tx_log_repairs.insert(cid, reusable_meta.log_messages.clone());
                        }
                    }
                } else {
                    // Try immediate reassembly if all continuations already appeared;
                    // otherwise defer until Block node.
                    match reassemble_dataframe(&meta_df, &dataframes, &mut frame_reassembled) {
                        Ok(()) => {
                            if !frame_reassembled.is_empty() {
                                decode_transaction_status_meta_from_frame_reusing(
                                    slot,
                                    &frame_reassembled,
                                    &mut reusable_meta,
                                    &mut zstd_dec,
                                    &mut meta_reuse,
                                )
                                .with_context(|| {
                                    format!("decode continued tx metadata at slot {slot}")
                                })?;
                                if reusable_meta
                                    .log_messages
                                    .iter()
                                    .any(|l| log_line_needs_car_repair(l))
                                {
                                    pending_tx_log_repairs
                                        .insert(cid, reusable_meta.log_messages.clone());
                                }
                            }
                        }
                        Err(_) => {
                            pending_tx_deferred_meta.insert(cid, (slot, meta_df));
                        }
                    }
                }
            }
            1 => {
                // Entry: [1, num_hashes, hash, transactions: [cid...]]
                let mut dec = Decoder::new(&payload_buf);
                let arr_len = dec
                    .array()
                    .map_err(|e| anyhow::anyhow!("Entry CBOR array error: {e}"))?
                    .context("indefinite Entry CBOR array")?;
                ensure!(arr_len >= 4, "Entry CBOR array too short ({arr_len})");
                let _k = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Entry kind error: {e}"))?;
                dec.skip()
                    .map_err(|e| anyhow::anyhow!("Entry num_hashes skip error: {e}"))?;
                dec.skip()
                    .map_err(|e| anyhow::anyhow!("Entry hash skip error: {e}"))?;
                let tx_len = dec
                    .array()
                    .map_err(|e| anyhow::anyhow!("Entry transactions array error: {e}"))?
                    .context("indefinite Entry transactions array")?;
                let mut tx_cids = Vec::with_capacity(tx_len as usize);
                for _ in 0..tx_len {
                    tx_cids.push(decode_cbor_car_cid(&mut dec)?);
                }
                pending_entries.insert(cid, tx_cids);
            }
            5 => {
                // Rewards: [5, slot, data: DataFrame]
                let mut dec = Decoder::new(&payload_buf);
                let arr_len = dec
                    .array()
                    .map_err(|e| anyhow::anyhow!("Rewards CBOR array error: {e}"))?
                    .context("indefinite Rewards CBOR array")?;
                ensure!(arr_len >= 3, "Rewards CBOR array too short ({arr_len})");
                let _k = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Rewards kind error: {e}"))?;
                let slot = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Rewards slot error: {e}"))?;
                let df = decode_dataframe_cbor(&mut dec)
                    .with_context(|| format!("decode Rewards DataFrame at slot {slot}"))?;
                pending_rewards.insert(cid, (slot, df));
            }
            2 => {
                // Block: [2, slot, shredding, entries: [cid...], meta, rewards?: cid|inline]
                blocks_scanned += 1;
                let mut dec = Decoder::new(&payload_buf);
                let arr_len = dec
                    .array()
                    .map_err(|e| anyhow::anyhow!("Block CBOR array error: {e}"))?
                    .context("indefinite Block CBOR array")?;
                ensure!(arr_len >= 5, "Block CBOR array too short ({arr_len})");
                let _k = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Block kind error: {e}"))?;
                let slot = dec
                    .u64()
                    .map_err(|e| anyhow::anyhow!("Block slot error: {e}"))?;
                // Skip shredding (field 2)
                dec.skip()
                    .map_err(|e| anyhow::anyhow!("Block shredding skip error: {e}"))?;

                // Entries (field 3)
                if wants_logs {
                    let entry_len = dec
                        .array()
                        .map_err(|e| anyhow::anyhow!("Block entries array error: {e}"))?
                        .context("indefinite Block entries array")?;
                    let mut tx_idx = 0u32;
                    let mut block_log_repairs = Vec::new();
                    for _ in 0..entry_len {
                        let entry_cid = decode_cbor_car_cid(&mut dec)?;
                        let tx_cids = pending_entries.remove(&entry_cid).with_context(|| {
                            format!(
                                "missing Entry CID {} for block slot {slot}",
                                hex::encode(entry_cid)
                            )
                        })?;
                        for tx_cid in tx_cids {
                            if let Some((tx_slot, deferred_df)) =
                                pending_tx_deferred_meta.remove(&tx_cid)
                            {
                                reassemble_dataframe(
                                    &deferred_df,
                                    &dataframes,
                                    &mut frame_reassembled,
                                )?;
                                if !frame_reassembled.is_empty() {
                                    decode_transaction_status_meta_from_frame_reusing(
                                        tx_slot,
                                        &frame_reassembled,
                                        &mut reusable_meta,
                                        &mut zstd_dec,
                                        &mut meta_reuse,
                                    )
                                    .with_context(|| {
                                        format!(
                                            "decode deferred tx metadata at slot {slot} tx {tx_idx}"
                                        )
                                    })?;
                                    if reusable_meta
                                        .log_messages
                                        .iter()
                                        .any(|l| log_line_needs_car_repair(l))
                                    {
                                        block_log_repairs.push(CarLogRepairEntry {
                                            tx_index: tx_idx,
                                            log_messages: reusable_meta.log_messages.clone(),
                                        });
                                    }
                                }
                            } else if let Some(logs) = pending_tx_log_repairs.remove(&tx_cid) {
                                block_log_repairs.push(CarLogRepairEntry {
                                    tx_index: tx_idx,
                                    log_messages: logs,
                                });
                            }
                            tx_idx = tx_idx.checked_add(1).context("block tx_index overflow")?;
                        }
                    }
                    if !block_log_repairs.is_empty() {
                        log_txs_total += block_log_repairs.len();
                        ensure!(
                            log_repairs_out.insert(slot, block_log_repairs).is_none(),
                            "duplicate block slot {slot} in CAR"
                        );
                    }
                } else {
                    dec.skip()
                        .map_err(|e| anyhow::anyhow!("Block entries skip error: {e}"))?;
                }

                // Skip SlotMeta (field 4)
                dec.skip()
                    .map_err(|e| anyhow::anyhow!("Block meta skip error: {e}"))?;

                // Rewards (optional field 5)
                if wants_rewards && arr_len > 5 {
                    if dec
                        .datatype()
                        .map_err(|e| anyhow::anyhow!("Block rewards datatype error: {e}"))?
                        != Type::Null
                    {
                        match decode_cbor_cid_value(&mut dec)? {
                            CborCidValue::InlineRaw(bytes) => {
                                collect_rewards_bps(
                                    slot,
                                    &bytes,
                                    &mut rewards_proto,
                                    &mut zstd_dec,
                                    &mut rewards_bps_out,
                                    &mut reward_entries_total,
                                )?;
                            }
                            CborCidValue::CarCid(rew_cid) => {
                                let (rew_slot, rew_df) =
                                    pending_rewards.remove(&rew_cid).with_context(|| {
                                        format!(
                                            "missing Rewards CID {} referenced by block slot {slot}",
                                            hex::encode(rew_cid)
                                        )
                                    })?;
                                ensure!(
                                    rew_slot == slot,
                                    "Rewards node slot {rew_slot} != Block slot {slot}"
                                );
                                reassemble_dataframe(&rew_df, &dataframes, &mut frame_reassembled)?;
                                collect_rewards_bps(
                                    slot,
                                    &frame_reassembled,
                                    &mut rewards_proto,
                                    &mut zstd_dec,
                                    &mut rewards_bps_out,
                                    &mut reward_entries_total,
                                )?;
                            }
                        }
                    }
                }

                // Clear block-local DataFrame continuations to keep RAM O(1) across the epoch.
                if pending_rewards.is_empty() && pending_tx_deferred_meta.is_empty() {
                    dataframes.clear();
                }
            }
            _ => unreachable!(),
        }
    }

    let overlay = CarRepairOverlay::new(
        options.epoch,
        options.mode.flags(),
        blocks_scanned,
        rewards_bps_out,
        log_repairs_out,
    );
    let overlay_bytes = overlay.write(&options.output_path)?;

    Ok(ExtractCarRepairsReport {
        car_path: options.car_path.display().to_string(),
        output_path: options.output_path.display().to_string(),
        epoch: options.epoch,
        mode: options.mode,
        blocks_scanned,
        reward_slots_with_bps: overlay.rewards_bps.len(),
        reward_entries_with_bps: reward_entries_total,
        log_slots_repaired: overlay.log_repairs.len(),
        log_txs_repaired: log_txs_total,
        overlay_bytes,
        elapsed_secs: t0.elapsed().as_secs_f64(),
    })
}

fn collect_rewards_bps(
    slot: u64,
    frame_bytes: &[u8],
    rewards_proto: &mut Rewards,
    zstd_dec: &mut ZstdReusableDecoder,
    rewards_bps_out: &mut HashMap<u64, Vec<CarRewardBpsEntry>>,
    reward_entries_total: &mut usize,
) -> Result<()> {
    if frame_bytes.is_empty() {
        return Ok(());
    }
    decode_rewards_from_frame(frame_bytes, rewards_proto, zstd_dec)
        .with_context(|| format!("decode CAR rewards frame at slot {slot}"))?;
    let mut entries = Vec::new();
    for (idx, rw) in rewards_proto.rewards.iter().enumerate() {
        if rw.commission_bps.is_empty() {
            continue;
        }
        let bps: u16 = rw.commission_bps.parse().with_context(|| {
            format!(
                "invalid commission_bps {:?} at slot {slot} reward {idx}",
                rw.commission_bps
            )
        })?;
        let pubkey = decode_pubkey_base58(&rw.pubkey).with_context(|| {
            format!(
                "invalid base58 reward pubkey {:?} at slot {slot} reward {idx}",
                rw.pubkey
            )
        })?;
        entries.push(CarRewardBpsEntry {
            reward_index: u32::try_from(idx).context("reward_index exceeds u32")?,
            pubkey,
            lamports: rw.lamports,
            post_balance: rw.post_balance,
            reward_type: rw.reward_type,
            commission_bps: bps,
        });
    }
    if !entries.is_empty() {
        *reward_entries_total += entries.len();
        ensure!(
            rewards_bps_out.insert(slot, entries).is_none(),
            "duplicate rewards_bps slot {slot} in CAR"
        );
    }
    Ok(())
}

#[inline]
fn read_u16_le<R: Read>(r: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}

#[inline]
fn read_u32_le<R: Read>(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

#[inline]
fn read_i32_le<R: Read>(r: &mut R) -> Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

#[inline]
fn read_u64_le<R: Read>(r: &mut R) -> Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

#[inline]
fn read_i64_le<R: Read>(r: &mut R) -> Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_archive_v2::{ArchiveV2HotBlockHeader, ArchiveV2HotTxRow};
    use blockzilla_compact::{CompactMetaV1, CompactReward};
    use blockzilla_primitives::{SYSTEM_PROGRAM_ID, encode_pubkey_base58};
    use blockzilla_solana_wire::confirmed_block::Reward;
    use minicbor::Encoder;
    use prost::Message as _;

    fn write_uvarint(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut b = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                b |= 0x80;
            }
            out.push(b);
            if val == 0 {
                break;
            }
        }
    }

    fn push_car_section(car: &mut Vec<u8>, cid: &[u8; 36], payload: &[u8]) {
        write_uvarint(car, (cid.len() + payload.len()) as u64);
        car.extend_from_slice(cid);
        car.extend_from_slice(payload);
    }

    fn encode_cbor_cid(enc: &mut Encoder<&mut Vec<u8>>, cid: &[u8; 36]) {
        let mut tagged = Vec::with_capacity(37);
        tagged.push(0);
        tagged.extend_from_slice(cid);
        enc.tag(minicbor::data::Tag::new(42)).unwrap();
        enc.bytes(&tagged).unwrap();
    }

    #[test]
    fn log_line_needs_car_repair_predicate_covers_all_whitespace_loss_cases() {
        assert!(!log_line_needs_car_repair(
            "Program 11111111111111111111111111111111 invoke [1]"
        ));
        assert!(!log_line_needs_car_repair("Program data: AQID BAUG"));
        assert!(log_line_needs_car_repair(""));
        assert!(log_line_needs_car_repair("Program log: hello "));
        assert!(log_line_needs_car_repair("Program log: hello\t"));
        assert!(log_line_needs_car_repair("Program data:  AQID"));
        assert!(log_line_needs_car_repair("Program data: AQID  BAUG"));
        assert!(log_line_needs_car_repair("Program data: "));
        assert!(log_line_needs_car_repair("Program return: "));
    }

    #[test]
    fn car_repair_extract_roundtrip_and_fail_closed_apply() {
        let dir = tempfile::tempdir().unwrap();
        let car_path = dir.path().join("epoch-1005.car");
        let overlay_path = dir.path().join("epoch-1005.bzcarr");

        let slot = 434_160_000u64;
        let reward_pk = [7u8; 32];
        let reward_pk_b58 = encode_pubkey_base58(&reward_pk);

        // Build protobuf TransactionStatusMeta for tx 0 (clean) and tx 1 (trailing space + empty line + double space).
        let meta_clean = TransactionStatusMeta {
            fee: 5000,
            log_messages: vec!["Program log: clean".to_owned()],
            ..Default::default()
        };
        let meta_dirty = TransactionStatusMeta {
            fee: 5000,
            log_messages: vec![
                "Program log: trailing   ".to_owned(),
                String::new(),
                "Program data: AQID  BAUG".to_owned(),
            ],
            ..Default::default()
        };
        let meta_clean_bytes = zstd::bulk::compress(&meta_clean.encode_to_vec(), 1).unwrap();
        let meta_dirty_bytes = zstd::bulk::compress(&meta_dirty.encode_to_vec(), 1).unwrap();

        // Split rewards payload across root + continuation DataFrame to exercise continuation reassembly!
        let rewards_proto = Rewards {
            rewards: vec![Reward {
                pubkey: reward_pk_b58,
                lamports: 123_456,
                post_balance: 9_999_999,
                reward_type: 3, // Staking
                commission: String::new(),
                commission_bps: "725".to_owned(),
            }],
            num_partitions: None,
        };
        let rew_bytes = zstd::bulk::compress(&rewards_proto.encode_to_vec(), 1).unwrap();
        let split_at = rew_bytes.len() / 2;

        let mut car = Vec::new();
        // Minimal CARv1 header
        let hdr = b"\xa1fversion\x01";
        write_uvarint(&mut car, hdr.len() as u64);
        car.extend_from_slice(hdr);

        let cid_df_cont = [0x11u8; 36];
        let cid_tx0 = [0x20u8; 36];
        let cid_tx1 = [0x21u8; 36];
        let cid_entry = [0x30u8; 36];
        let cid_rewards = [0x40u8; 36];
        let cid_block = [0x50u8; 36];

        // 1. Continuation DataFrame (kind 6)
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(5).unwrap();
            enc.u64(6).unwrap();
            enc.null().unwrap();
            enc.u64(1).unwrap();
            enc.u64(2).unwrap();
            enc.bytes(&rew_bytes[split_at..]).unwrap();
            push_car_section(&mut car, &cid_df_cont, &p);
        }
        // 2. Clean Transaction (kind 0)
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(4).unwrap();
            enc.u64(0).unwrap();
            // data DF
            enc.array(5).unwrap();
            enc.u64(6).unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.bytes(&[]).unwrap();
            // meta DF
            enc.array(5).unwrap();
            enc.u64(6).unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.bytes(&meta_clean_bytes).unwrap();
            enc.u64(slot).unwrap();
            push_car_section(&mut car, &cid_tx0, &p);
        }
        // 3. Dirty Transaction (kind 0)
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(4).unwrap();
            enc.u64(0).unwrap();
            enc.array(5).unwrap();
            enc.u64(6).unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.bytes(&[]).unwrap();
            enc.array(5).unwrap();
            enc.u64(6).unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.null().unwrap();
            enc.bytes(&meta_dirty_bytes).unwrap();
            enc.u64(slot).unwrap();
            push_car_section(&mut car, &cid_tx1, &p);
        }
        // 4. Entry (kind 1) referencing [tx0, tx1]
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(4).unwrap();
            enc.u64(1).unwrap();
            enc.u64(10).unwrap();
            enc.bytes(&[0xAAu8; 32]).unwrap();
            enc.array(2).unwrap();
            encode_cbor_cid(&mut enc, &cid_tx0);
            encode_cbor_cid(&mut enc, &cid_tx1);
            push_car_section(&mut car, &cid_entry, &p);
        }
        // 5. Rewards (kind 5) with continuation CID
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(3).unwrap();
            enc.u64(5).unwrap();
            enc.u64(slot).unwrap();
            enc.array(6).unwrap();
            enc.u64(6).unwrap();
            enc.null().unwrap();
            enc.u64(0).unwrap();
            enc.u64(2).unwrap();
            enc.bytes(&rew_bytes[..split_at]).unwrap();
            enc.array(1).unwrap();
            encode_cbor_cid(&mut enc, &cid_df_cont);
            push_car_section(&mut car, &cid_rewards, &p);
        }
        // 6. Block (kind 2)
        {
            let mut p = Vec::new();
            let mut enc = Encoder::new(&mut p);
            enc.array(6).unwrap();
            enc.u64(2).unwrap();
            enc.u64(slot).unwrap();
            enc.array(0).unwrap();
            enc.array(1).unwrap();
            encode_cbor_cid(&mut enc, &cid_entry);
            enc.array(0).unwrap(); // SlotMeta placeholder
            encode_cbor_cid(&mut enc, &cid_rewards);
            push_car_section(&mut car, &cid_block, &p);
        }

        std::fs::write(&car_path, &car).unwrap();
        let report = extract_car_repairs(ExtractCarRepairsOptions {
            car_path: car_path.clone(),
            output_path: overlay_path.clone(),
            epoch: 1005,
            mode: CarRepairMode::All,
        })
        .unwrap();
        assert_eq!(report.blocks_scanned, 1);
        assert_eq!(report.reward_slots_with_bps, 1);
        assert_eq!(report.reward_entries_with_bps, 1);
        assert_eq!(report.log_slots_repaired, 1);
        assert_eq!(report.log_txs_repaired, 1);

        let overlay = CarRepairOverlay::load(&overlay_path).unwrap();
        assert_eq!(overlay.epoch, 1005);

        // Build a synthetic V2 hot block exhibiting BOTH pre-fix V2 losses:
        // - reward missing commission_bps
        // - tx1 logs stripped of trailing spaces, empty line, and double space
        let v2_dirty_logs = parse_logs_with_compactor(
            &[
                "Program log: trailing".to_owned(),
                "Program data: AQID BAUG".to_owned(),
            ],
            &RawPubkeyCompactor,
        );
        let tx1_meta_bytes = wincode::config::serialize(
            &CompactMetaV1 {
                err: None,
                fee: 5000,
                pre_balances: Vec::new(),
                post_balances: Vec::new(),
                inner_instructions: None,
                logs: Some(v2_dirty_logs),
                pre_token_balances: Vec::new(),
                post_token_balances: Vec::new(),
                rewards: Vec::new(),
                loaded_writable_addresses: Vec::new(),
                loaded_readonly_addresses: Vec::new(),
                return_data: None,
                compute_units_consumed: None,
                cost_units: None,
            },
            wincode_leb128_config(),
        )
        .unwrap();
        let mut hot = ArchiveV2HotBlockBlob {
            header: ArchiveV2HotBlockHeader {
                slot,
                parent_slot: slot - 1,
                blockhash_id: 1,
                previous_blockhash_id: 0,
                block_time: Some(1_700_000_000),
                block_height: Some(100),
                rewards: Some(blockzilla_archive_v2::ArchiveV2HotRewards {
                    decoded: vec![CompactReward {
                        pubkey: CompactPubkey::Id(1),
                        lamports: 123_456,
                        post_balance: 9_999_999,
                        reward_type: 3,
                        commission: None,
                        commission_bps: None,
                    }],
                    num_partitions: None,
                }),
            },
            tx_count: 2,
            tx_rows: vec![
                ArchiveV2HotTxRow {
                    tx_index: 0,
                    signature_count: 1,
                    flags: 0,
                    message_offset: 0,
                    message_len: 0,
                    metadata_offset: 0,
                    metadata_len: 0,
                    reserved: [0; 3],
                },
                ArchiveV2HotTxRow {
                    tx_index: 1,
                    signature_count: 1,
                    flags: ARCHIVE_V2_TX_FLAG_HAS_METADATA | ARCHIVE_V2_TX_FLAG_HAS_LOGS,
                    message_offset: 0,
                    message_len: 0,
                    metadata_offset: 0,
                    metadata_len: tx1_meta_bytes.len() as u32,
                    reserved: [0; 3],
                },
            ],
            message_bytes: Vec::new(),
            metadata_bytes: tx1_meta_bytes,
            consensus_block_id: None,
            block_markers: Vec::new(),
        };

        let reg = [reward_pk, SYSTEM_PROGRAM_ID];
        let resolve_pk = |pk: &CompactPubkey| -> Result<[u8; 32]> {
            match *pk {
                CompactPubkey::Raw(k) => Ok(k),
                CompactPubkey::Id(id) => Ok(reg[(id - 1) as usize]),
            }
        };

        assert!(
            overlay
                .apply_to_hot_block(slot, &mut hot, resolve_pk)
                .unwrap()
        );
        let (rew_applied, log_applied) = overlay.ensure_all_consumed().unwrap();
        assert_eq!(rew_applied, 1);
        assert_eq!(log_applied, 1);
        assert_eq!(
            hot.header.rewards.as_ref().unwrap().decoded[0].commission_bps,
            Some(725)
        );

        struct SliceResolver<'a>(&'a [[u8; 32]]);
        impl PubkeyResolver for SliceResolver<'_> {
            fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
                self.0.get((id - 1) as usize).copied()
            }
        }
        let tx1_row = &hot.tx_rows[1];
        let (decoded_meta, _) = decode_archive_v2_historical_source_metadata_owned(
            &hot.metadata_bytes[tx1_row.metadata_offset as usize
                ..(tx1_row.metadata_offset + tx1_row.metadata_len) as usize],
        )
        .unwrap();
        let rendered = render_logs(decoded_meta.logs.as_ref().unwrap(), &SliceResolver(&reg));
        assert_eq!(rendered, meta_dirty.log_messages);
    }
}
