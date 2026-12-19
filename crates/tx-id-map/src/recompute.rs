//! Fast `rayon`-parallel `message_hash` recomputation from Compact V2 archives into `BZID01`.

use crate::{
    format::{IdMapMeta, IdMapWriter},
    nas_indexer::{NasIndexOptions, NasOutputMode, run_nas_epoch_indexer},
};
use anyhow::{Context, Result, bail, ensure};
use blockzilla_archive_v2::{WincodeArchiveV2Block, WincodeArchiveV2Payload};
use blockzilla_compact::{
    OwnedCompactMessage, OwnedCompactRecentBlockhash, OwnedCompactTransaction,
};
use blockzilla_compact_v2_reader::signed_message::{
    ResolvedAddressTableLookup, SignedInstruction, SignedMessage, SignedMessageVersion,
    SignedTransactionConfig, serialize_signed_message, verify_ed25519_signatures,
};
use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Read,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};
use tx_index::{MessageHash32, MessageHashAlgo, Signature64};

const MAX_DECODED_SINGLE_BLOCK_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct RecomputeOptions {
    pub verify_all_ed25519: bool,
    pub threads: Option<usize>,
    pub sync: bool,
    pub hash_algo: MessageHashAlgo,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RecomputeStats {
    pub epoch: u64,
    pub blocks: u64,
    pub transactions: u64,
    pub ambiguous_disambiguated: u64,
    pub ed25519_verified: u64,
    pub elapsed_ms: f64,
    pub tx_per_sec: f64,
    pub output_bytes: u64,
}

fn with_optional_pool<T: Send>(
    threads: Option<usize>,
    f: impl FnOnce() -> Result<T> + Send,
) -> Result<T> {
    match threads {
        Some(n) if n > 0 => {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(n).build()?;
            pool.install(f)
        }
        _ => f(),
    }
}

/// Build a `BZID01` dataset from a standalone `.compact-v2.zst` fixture block (inline keys/blockhashes).
pub fn build_id_map_from_single_block_zst(
    zst_path: impl AsRef<Path>,
    epoch: u64,
    out_path: impl AsRef<Path>,
    opts: RecomputeOptions,
) -> Result<(IdMapMeta, RecomputeStats)> {
    let started = Instant::now();
    let compressed = fs::read(zst_path.as_ref())
        .with_context(|| format!("read {}", zst_path.as_ref().display()))?;
    let mut decoded = Vec::new();
    zstd::stream::read::Decoder::new(compressed.as_slice())?
        .take((MAX_DECODED_SINGLE_BLOCK_BYTES + 1) as u64)
        .read_to_end(&mut decoded)?;
    ensure!(
        decoded.len() <= MAX_DECODED_SINGLE_BLOCK_BYTES,
        "decoded single block exceeds limit"
    );

    let block: WincodeArchiveV2Block =
        wincode::config::deserialize_exact(&decoded, wincode_leb128_config())
            .context("decode WincodeArchiveV2Block")?;
    let slot = block.header.compact.slot;

    let ed_verified = AtomicU64::new(0);
    let pairs: Vec<(Signature64, MessageHash32)> = with_optional_pool(opts.threads, || {
        block
            .txs
            .par_iter()
            .map(|row| {
                let WincodeArchiveV2Payload::Decoded { value: tx, .. } = &row.tx else {
                    bail!("undecoded tx row {}", row.tx_index);
                };
                ensure!(
                    !tx.signatures.is_empty(),
                    "tx {} has zero signatures",
                    row.tx_index
                );
                let first_sig: Signature64 = tx.signatures[0]
                    .as_slice()
                    .try_into()
                    .context("invalid signature len")?;
                let (wire_msg, static_keys, sig_slices) = reconstruct_owned_tx_wire(tx)?;
                if opts.verify_all_ed25519 {
                    let required = match &tx.message {
                        OwnedCompactMessage::Legacy(m) => {
                            usize::from(m.header.num_required_signatures)
                        }
                        OwnedCompactMessage::V0(m) => usize::from(m.header.num_required_signatures),
                        OwnedCompactMessage::V1(m) => usize::from(m.header.num_required_signatures),
                    };
                    ensure!(sig_slices.len() == required, "signature count mismatch");
                    verify_ed25519_signatures(&wire_msg, &static_keys[..required], &sig_slices)
                        .map_err(|e| {
                            anyhow::anyhow!("ed25519 verify failed at tx {}: {e}", row.tx_index)
                        })?;
                    ed_verified.fetch_add(1, Ordering::Relaxed);
                }
                Ok((first_sig, opts.hash_algo.hash_message(&wire_msg)))
            })
            .collect::<Result<Vec<_>>>()
    })?;

    let mut writer = IdMapWriter::create_with_algo(out_path, epoch, opts.hash_algo)?;
    writer.push_block(slot, &pairs)?;
    let meta = writer.finish(opts.sync)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;

    Ok((
        meta,
        RecomputeStats {
            epoch,
            blocks: 1,
            transactions: pairs.len() as u64,
            ambiguous_disambiguated: 0,
            ed25519_verified: ed_verified.load(Ordering::Relaxed),
            elapsed_ms,
            tx_per_sec: (pairs.len() as f64) / (elapsed_ms / 1000.0).max(1e-9),
            output_bytes: meta.file_bytes,
        },
    ))
}

fn reconstruct_owned_tx_wire(
    tx: &OwnedCompactTransaction,
) -> Result<(Vec<u8>, Vec<[u8; 32]>, Vec<[u8; 64]>)> {
    let (header, keys, hash, instructions, lookups, config) = match &tx.message {
        OwnedCompactMessage::Legacy(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            None,
        ),
        OwnedCompactMessage::V0(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            Some(&m.address_table_lookups),
            None,
        ),
        OwnedCompactMessage::V1(m) => (
            m.header,
            &m.account_keys,
            &m.recent_blockhash,
            &m.instructions,
            None,
            Some(m.config),
        ),
    };
    let static_keys: Vec<[u8; 32]> = keys
        .iter()
        .map(|k| match k {
            CompactPubkey::Raw(v) => Ok(*v),
            _ => bail!("single-block fixture requires inline pubkeys"),
        })
        .collect::<Result<_>>()?;
    let recent_blockhash = match hash {
        OwnedCompactRecentBlockhash::Nonce(v) => *v,
        OwnedCompactRecentBlockhash::Id(_) => {
            bail!("single-block fixture requires inline blockhash")
        }
    };
    let signed_ix: Vec<SignedInstruction<'_>> = instructions
        .iter()
        .map(|ix| SignedInstruction {
            program_id_index: ix.program_id_index,
            accounts: &ix.accounts,
            data: &ix.data,
        })
        .collect();
    let lookups_vec = lookups
        .map(|ls| {
            ls.iter()
                .map(|l| {
                    let key = match l.account_key {
                        CompactPubkey::Raw(v) => v,
                        _ => bail!("single-block fixture requires inline lookup keys"),
                    };
                    Ok(ResolvedAddressTableLookup {
                        account_key: key,
                        writable_indexes: &l.writable_indexes,
                        readonly_indexes: &l.readonly_indexes,
                    })
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?;
    let version = if let Some(cfg) = config {
        SignedMessageVersion::V1 {
            config: SignedTransactionConfig {
                priority_fee: cfg.priority_fee,
                compute_unit_limit: cfg.compute_unit_limit,
                loaded_accounts_data_size_limit: cfg.loaded_accounts_data_size_limit,
                heap_size: cfg.heap_size,
            },
        }
    } else if let Some(ls) = &lookups_vec {
        SignedMessageVersion::V0 {
            address_table_lookups: ls,
        }
    } else {
        SignedMessageVersion::Legacy
    };

    let wire_msg = serialize_signed_message(&SignedMessage {
        version,
        header,
        static_account_keys: &static_keys,
        recent_blockhash,
        instructions: &signed_ix,
    })?;
    let sigs: Vec<[u8; 64]> = tx
        .signatures
        .iter()
        .map(|s| s.as_slice().try_into().context("sig len"))
        .collect::<Result<_>>()?;
    Ok((wire_msg, static_keys, sigs))
}

/// Build a `BZID01` identity dataset from a pinned Compact V2 epoch directory via the zero-copy
/// NAS indexer engine (`MmapPubkeyRegistry` + `process_borrowed_blocks_parallel_ordered`).
pub fn build_id_map_from_compact_v2_epoch(
    epoch_dir: impl AsRef<Path>,
    epoch: u64,
    out_path: impl AsRef<Path>,
    opts: RecomputeOptions,
) -> Result<(IdMapMeta, RecomputeStats)> {
    let report = run_nas_epoch_indexer(&NasIndexOptions {
        epoch_dir: epoch_dir.as_ref().to_path_buf(),
        epoch,
        start_row: 0,
        max_blocks: None,
        workers: opts
            .threads
            .unwrap_or_else(NasIndexOptions::default_workers),
        ed25519_batch_size: 4096,
        verify_all_ed25519: opts.verify_all_ed25519,
        drop_cache_behind: true,
        prewarm_registry: true,
        compressed_batch_mb: 16,
        anchor_bits: 10,
        sync: opts.sync,
        hash_algo: opts.hash_algo,
        mode: NasOutputMode::IdMap,
        id_map_out: Some(out_path.as_ref().to_path_buf()),
        hash_sidecar_out: None,
        msg_index_dir: None,
        full_msg_index_dir: None,
        spill_dir: None,
        stage1_buffer_entries: 4_000_000,
    })?;

    let meta = report
        .id_map_meta
        .context("IdMap mode did not produce IdMapMeta")?;
    Ok((
        meta,
        RecomputeStats {
            epoch: report.epoch,
            blocks: report.blocks,
            transactions: report.transactions,
            ambiguous_disambiguated: report.ambiguous_tower_syncs,
            ed25519_verified: report.ed25519_verified,
            elapsed_ms: report.elapsed_ms,
            tx_per_sec: report.tx_per_sec,
            output_bytes: report.output_bytes,
        },
    ))
}
