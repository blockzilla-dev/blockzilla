//! `blockzilla-get-transaction` CLI and HTTP/JSON-RPC server.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, BufWriter, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tx_id_map::{
    AddressEpochIndexOptions, DEFAULT_STAGE2_CHUNK_CAP, HddGate, IdMapCatalog, IdMapReader,
    NasIndexOptions, NasIndexReport, NasOutputMode, RecomputeOptions,
    build_address_index_for_epoch, build_id_map_from_compact_v2_epoch,
    build_id_map_from_single_block_zst, export_csv, export_jsonl,
    extract_shred_chunk_live_entries_with_algo, run_nas_epoch_indexer_pipelined,
    run_nas_epoch_indexer_to_spiller, run_nas_epoch_indexer_with_stage1,
};
use tx_index::{
    AddressTxShardReader, AddressTxStore, BZAX02_ACCOUNTS_FILE, BZAX02_META_FILE,
    BZBH01_DEFAULT_ANCHOR_BITS, BlockhashCatalog, DEFAULT_MAX_PDA_STREAMS, DEFAULT_SIG_FD_CACHE,
    DUPLICATES_FILE, DuplicateMsgHashGroup, EpochAddressCatalog, FULL_NUM_PARTITIONS, FullMsgEntry,
    FullMsgEpochSpiller, FullMsgIndexCatalog, FullMsgIndexReader, FullMsgPreparedEpoch,
    FullMsgStage1Writer, FullTxLocation, GetTransactionsForAddressRequestV1, IndexEntry,
    LiveSignatureStore, MemoryAddressTxStore, MessageHashAlgo, PdaScopeV1, RECENT_BLOCKHASH_WINDOW,
    REQ_FLAG_DESCENDING, REQ_FLAG_INCLUDE_BLOCK_TIMES, REQ_FLAG_INCLUDE_STATUS_BITMAP,
    RecentBlockhashRing, SignatureArchivePool, SignatureSourceMode, SortedTxIndex, TxId,
    TxIndexConfig, WIRE_VERSION_V1, finalize_full_msg_index_with_algo, format_pubkey_bs58,
    format_signature_bs58, format_txid_hex, merge_fwpda_epochs_to_bzpd01, parse_message_hash,
    parse_pubkey_bs58, parse_signature, parse_tx_id, parse_tx_locator, relation_kind_name,
    solana_message_hash,
};
use tx_resolver::{
    CandidateSearch, ChainedResolver, GetTransactionOptions, LocalCompactV2Resolver,
    RemoteGetBlockMode, RemoteGetBlockResolver, TransactionEncoding,
    build_blockhash_index_from_archive, read_epoch_blockhashes, read_latest_recent_blockhashes,
    scan_compact_v2_epoch_signatures, scan_single_block_zst_signatures,
};
use tx_server::{AppState, router};

#[derive(Parser)]
#[command(name = "blockzilla-get-transaction")]
#[command(
    about = "Full Solana getTransaction + getSignature + BZID01 identity map built on 2-tier sorted interpolation"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum ExportFormat {
    Jsonl,
    Csv,
}

#[derive(Clone, Copy, ValueEnum)]
enum EncodingArg {
    Json,
    Base64,
}

#[derive(Clone, Copy, ValueEnum)]
enum RemoteModeArg {
    Blockzilla,
    JsonRpc,
}

#[derive(Clone, Copy, ValueEnum)]
enum HashAlgoArg {
    /// Canonical Solana domain-separated BLAKE3(`"solana-tx-message-v1" || wire_message`).
    Blake3,
    /// Plain SHA-256(`wire_message`) with no domain prefix (SIMD #763 simplicity option).
    Sha256,
}

impl From<HashAlgoArg> for MessageHashAlgo {
    fn from(v: HashAlgoArg) -> Self {
        match v {
            HashAlgoArg::Blake3 => Self::Blake3,
            HashAlgoArg::Sha256 => Self::Sha256,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum NasModeArg {
    IdMap,
    HashSidecar,
    /// Raw headerless per-epoch `32 B/tx` `epoch-<E>/txids.bin` matching `signatures.bin` / `first_tx_ordinal * 32`.
    RawTxIds,
    MsgIndex,
    FullMsgIndex,
    IdMapAndIndex,
    HashSidecarAndIndex,
    Null,
}

impl From<NasModeArg> for NasOutputMode {
    fn from(v: NasModeArg) -> Self {
        match v {
            NasModeArg::IdMap => Self::IdMap,
            NasModeArg::HashSidecar => Self::HashSidecar,
            NasModeArg::RawTxIds => Self::RawTxIds,
            NasModeArg::MsgIndex => Self::MsgIndex,
            NasModeArg::FullMsgIndex => Self::FullMsgIndex,
            NasModeArg::IdMapAndIndex => Self::IdMapAndIndex,
            NasModeArg::HashSidecarAndIndex => Self::HashSidecarAndIndex,
            NasModeArg::Null => Self::Null,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Serve Solana JSON-RPC (`getTransaction`, `getSignature`, `getSignatures`, `getMessageHash`) + REST API.
    Serve {
        #[arg(long)]
        sig_index: Option<PathBuf>,
        #[arg(long)]
        msg_index: Option<PathBuf>,
        /// Path(s) to finalized lossless `BZTX02` archive directories (repeatable: e.g. frozen base + rolling 1100+ delta).
        #[arg(long = "full-msg-index")]
        full_msg_indexes: Vec<PathBuf>,
        /// Optional hot-reloaded `BZTX02` directory for live unarchived `shred-compact-v2` chunks.
        #[arg(long)]
        live_full_msg_index: Option<PathBuf>,
        /// Compact V2 archive root containing `epoch-N/signatures.bin` and block files.
        #[arg(long)]
        archive_root: Option<PathBuf>,
        /// Optional live `shred-compact-v2` root containing `epoch-N/chunk-*/` for unarchived tip epochs.
        #[arg(long)]
        shred_root: Option<PathBuf>,
        /// Max open partition FDs per secondary/delta/live `BZTX02` index (keeps total FDs well under ulimit).
        #[arg(long, default_value_t = 32)]
        secondary_index_fds: usize,
        /// Max open per-epoch `signatures.bin` file descriptors kept cached by `SignatureArchivePool`.
        #[arg(long, default_value_t = DEFAULT_SIG_FD_CACHE)]
        sig_fd_cache: usize,
        /// Max lazily opened Compact V2 epoch readers kept cached for `getTransaction`.
        #[arg(long, default_value_t = 4)]
        resolver_epoch_cache: usize,
        /// Optional durable `BZLV01` WAL path for unarchived tip-of-chain ingestion via `POST /v1/ingest`.
        #[arg(long)]
        live_tail_path: Option<PathBuf>,
        /// Call `fsync` after every live-tail WAL batch append.
        #[arg(long, default_value_t = false)]
        live_tail_sync: bool,
        /// Optional immutable `BZAX01` address+PDA shard file for `getTransactionsForAddress`.
        #[arg(long)]
        address_shard: Option<PathBuf>,
        /// Per-epoch `BZAX02` address index root(s) or `epoch-<E>` dir(s) (repeatable).
        #[arg(long = "address-epochs-dir")]
        address_epochs_dirs: Vec<PathBuf>,
        /// Optional global cross-epoch `BZPD01` wallet→PDA catalog directory.
        #[arg(long)]
        pda_index: Option<PathBuf>,
        /// Maximum PDA streams merged for a single `getTransactionsForAddress` query.
        #[arg(long, default_value_t = DEFAULT_MAX_PDA_STREAMS)]
        max_pda_streams: usize,
        /// Optional immutable `BZBH01` blockhash index file/dir for `recentBlockhash` lookup & expiry.
        #[arg(long)]
        blockhash_index: Option<PathBuf>,
        #[arg(long = "id-map")]
        id_maps: Vec<PathBuf>,
        /// Epoch archive mapping `EPOCH=/path/to/archive/epoch-N` (repeatable).
        #[arg(long = "archive-epoch")]
        archive_epochs: Vec<String>,
        #[arg(long = "sample-block")]
        sample_blocks: Vec<PathBuf>,
        #[arg(long)]
        get_block_url: Option<String>,
        #[arg(long, env = "BZ_GET_BLOCK_TOKEN", hide_env_values = true)]
        get_block_token: Option<String>,
        #[arg(long, value_enum, default_value_t = RemoteModeArg::Blockzilla)]
        get_block_mode: RemoteModeArg,
        #[arg(long, default_value = "127.0.0.1:8795")]
        listen: SocketAddr,
        #[arg(long, default_value_t = 10)]
        anchor_bits: u8,
        /// Optional message hash algorithm (`blake3` or `sha256`); auto-detected from mounted `BZTX02` / `BZID01` when omitted.
        #[arg(long, value_enum)]
        hash_algo: Option<HashAlgoArg>,
        /// Disable write/admin routes (`/v1/ingest`, `/v1/flush`, `/v1/compact`) with HTTP 403.
        #[arg(long, default_value_t = false)]
        read_only: bool,
        /// Optional Bearer token required on all routes except `/healthz` (or use `--auth-token-file`).
        #[arg(long, env = "BZ_SERVER_AUTH_TOKEN", hide_env_values = true)]
        auth_token: Option<String>,
        /// Optional path to a file containing the Bearer auth token (trimmed; avoids passing token in argv).
        #[arg(long)]
        auth_token_file: Option<PathBuf>,
    },
    /// Recompute exact Solana `message_hash` in parallel and build a clean `BZID01` identity dataset.
    BuildIdMap {
        #[arg(long)]
        epoch_dir: Option<PathBuf>,
        #[arg(long)]
        sample_block: Option<PathBuf>,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = false)]
        verify_all_ed25519: bool,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long, value_enum, default_value_t = HashAlgoArg::Blake3)]
        hash_algo: HashAlgoArg,
    },
    /// Export a `BZID01` identity dataset to JSONL or CSV (`slot,tx_index,signature,message_hash`).
    ExportIdMap {
        #[arg(long)]
        id_map: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Jsonl)]
        format: ExportFormat,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stream a `BZID01` dataset into `sig-index` (and optional `msg-index`).
    IndexIdMap {
        #[arg(long)]
        id_map: PathBuf,
        #[arg(long)]
        sig_index: PathBuf,
        #[arg(long)]
        msg_index: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        anchor_bits: u8,
    },
    /// Scan only `signatures.bin` from a Compact V2 epoch archive directly into `sig-index`.
    IndexEpoch {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        sig_index: PathBuf,
        #[arg(long, default_value_t = 12)]
        anchor_bits: u8,
    },
    /// Index primary signatures from a standalone `.compact-v2.zst` block into `sig-index`.
    IndexBlock {
        #[arg(long)]
        block: PathBuf,
        #[arg(long)]
        sig_index: PathBuf,
        #[arg(long, default_value_t = 10)]
        anchor_bits: u8,
    },
    /// One-shot `getTransaction` lookup by 64B signature OR 32B `message_hash`.
    GetTx {
        #[arg(long)]
        sig_index: Option<PathBuf>,
        #[arg(long)]
        msg_index: Option<PathBuf>,
        #[arg(long)]
        full_msg_index: Option<PathBuf>,
        #[arg(long)]
        archive_root: Option<PathBuf>,
        #[arg(long)]
        id: String,
        #[arg(long, value_enum, default_value_t = EncodingArg::Json)]
        encoding: EncodingArg,
        #[arg(long)]
        max_supported_transaction_version: Option<u8>,
        #[arg(long = "archive-epoch")]
        archive_epochs: Vec<String>,
        #[arg(long = "sample-block")]
        sample_blocks: Vec<PathBuf>,
        #[arg(long)]
        get_block_url: Option<String>,
        #[arg(long, env = "BZ_GET_BLOCK_TOKEN", hide_env_values = true)]
        get_block_token: Option<String>,
        #[arg(long, value_enum, default_value_t = RemoteModeArg::Blockzilla)]
        get_block_mode: RemoteModeArg,
        /// Message hash algorithm when verifying `message_hash` (auto-detected from `--full-msg-index` when omitted).
        #[arg(long, value_enum)]
        hash_algo: Option<HashAlgoArg>,
    },
    /// Zero-decompression `getSignature(message_hash)` via `BZTX02` (`full-msg-index` + `archive-root`) or `msg-index` + `BZID01`.
    GetSignature {
        #[arg(long)]
        msg_index: Option<PathBuf>,
        #[arg(long = "id-map")]
        id_maps: Vec<PathBuf>,
        #[arg(long)]
        full_msg_index: Option<PathBuf>,
        #[arg(long)]
        archive_root: Option<PathBuf>,
        #[arg(long)]
        message_hash: String,
    },
    /// Zero-decompression `getMessageHash(signature)` via `sig-index` + `BZID01`.
    GetMessageHash {
        #[arg(long)]
        sig_index: PathBuf,
        #[arg(long = "id-map", required = true)]
        id_maps: Vec<PathBuf>,
        #[arg(long)]
        signature: String,
    },
    /// Locate candidate `(slot, tx_index[, sig_ordinal])` positions for a signature or message_hash.
    Locate {
        #[arg(long)]
        sig_index: Option<PathBuf>,
        #[arg(long)]
        msg_index: Option<PathBuf>,
        #[arg(long)]
        full_msg_index: Option<PathBuf>,
        #[arg(long)]
        id: String,
    },
    /// Print index statistics as JSON.
    Stats {
        #[arg(long)]
        sig_index: PathBuf,
        #[arg(long)]
        msg_index: Option<PathBuf>,
    },
    /// Run a 2-tier sorted interpolation benchmark.
    Bench {
        #[arg(long, default_value_t = 1_000_000)]
        entries: usize,
        #[arg(long, default_value_t = 10_000)]
        batch_size: usize,
        #[arg(long, default_value_t = 10)]
        anchor_bits: u8,
    },
    /// High-throughput zero-copy NAS indexer recomputing message_hash -> (signature, slot, slot_offset).
    IndexNas {
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        #[arg(long)]
        epoch_dir: Option<PathBuf>,
        /// Epoch list or range, e.g. `100`, `100..=105`, or `100,900,1099`.
        #[arg(long)]
        epochs: Option<String>,
        #[arg(long, default_value_t = 0)]
        start_row: usize,
        #[arg(long)]
        max_blocks: Option<usize>,
        #[arg(long)]
        workers: Option<usize>,
        /// Number of epochs to decode, hash, and spill concurrently in `full-msg-index` mode
        /// (each concurrent epoch uses `--workers` decode threads and shares serialized Stage 1 commits).
        #[arg(long, default_value_t = 1)]
        epoch_concurrency: usize,
        #[arg(long, default_value_t = 4096)]
        ed25519_batch_size: usize,
        #[arg(long, default_value_t = 16)]
        compressed_batch_mb: usize,
        #[arg(long, value_enum, default_value_t = NasModeArg::Null)]
        mode: NasModeArg,
        /// Message hash algorithm (`blake3` = Solana domain BLAKE3, `sha256` = plain SHA-256(wire_message)).
        #[arg(long, value_enum, default_value_t = HashAlgoArg::Blake3)]
        hash_algo: HashAlgoArg,
        #[arg(long)]
        output_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 10)]
        anchor_bits: u8,
        #[arg(long, default_value_t = false)]
        verify_all_ed25519: bool,
        #[arg(long, default_value_t = false)]
        no_drop_cache_behind: bool,
        #[arg(long, default_value_t = false)]
        no_prewarm_registry: bool,
        #[arg(long, default_value_t = false)]
        sync: bool,
        #[arg(long, default_value_t = false)]
        resume: bool,
        #[arg(long)]
        spill_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 4_000_000)]
        stage1_buffer_entries: usize,
        #[arg(long, default_value_t = false)]
        finalize: bool,
        #[arg(long, default_value_t = 2)]
        finalize_workers: usize,
        #[arg(long, default_value_t = false)]
        keep_stage1: bool,
        #[arg(long)]
        progress_jsonl: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        continue_on_error: bool,
        #[arg(long, default_value_t = false)]
        no_pipeline_stage1: bool,
    },
    /// Finalize Stage 1 `BZRN02` partition runs into 256 lossless `BZTX02` `l2/part-XXX.bztx` shards.
    FinalizeFullMsgIndex {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        spill_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 26)]
        anchor_bits: u8,
        #[arg(long, default_value_t = 2)]
        workers: usize,
        #[arg(long, default_value_t = false)]
        keep_stage1: bool,
        #[arg(long, default_value_t = false)]
        sync: bool,
        /// Optional expected message hash algorithm (auto-detected from Stage 1 checkpoint when omitted).
        #[arg(long, value_enum)]
        hash_algo: Option<HashAlgoArg>,
    },
    /// Benchmark lookup latency, single-pread hit rate, and Compact V2 signature parity of a finalized `BZTX02` index.
    BenchFullMsgIndex {
        #[arg(long)]
        full_msg_index: PathBuf,
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        #[arg(long, default_value_t = 10_000)]
        queries: usize,
        #[arg(long, default_value_t = 50)]
        verify_blocks: usize,
    },
    /// Audit duplicate `message_hash` groups in a finalized `BZTX02` index and classify identical vs distinct signatures.
    AuditFullMsgDuplicates {
        #[arg(long)]
        full_msg_index: PathBuf,
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        #[arg(long, default_value_t = 20)]
        sample_limit: usize,
    },
    /// Continuously index sealed epochs (`>= --delta-start-epoch`) into a rolling `BZTX02` delta
    /// and live 128-slot `shred-compact-v2` chunks into a bounded-RAM live `BZTX02` + `BZLV01` tail.
    TailLive {
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        #[arg(long, default_value = "/volume1/blockzilla/shred-compact-v2")]
        shred_root: PathBuf,
        /// Rolling `BZTX02` directory holding sealed epochs `>= --delta-start-epoch`.
        #[arg(long)]
        delta_index_dir: PathBuf,
        /// Live unarchived-epoch `BZTX02` directory (chunk-local `sig_ordinal`, auto-compacted & rotated).
        #[arg(long)]
        live_index_dir: PathBuf,
        /// Hot `BZLV01` WAL path for sub-minute uncompacted live chunks (pruned after each compaction).
        #[arg(long)]
        live_tail_path: PathBuf,
        /// Fast NVMe spill directory for Stage 1 / Stage 2 delta & live merges.
        #[arg(long)]
        spill_dir: PathBuf,
        /// First sealed epoch to include in `--delta-index-dir` (e.g. `1100` after frozen `0..=1099` base).
        #[arg(long, default_value_t = 1100)]
        delta_start_epoch: u64,
        /// Optional minimum epoch for live `shred-compact-v2` chunk tailing (defaults to `--delta-start-epoch`;
        /// set e.g. `1114` while `1109..=1113` are still downloading into `--archive-root`).
        #[arg(long)]
        live_start_epoch: Option<u64>,
        #[arg(long, default_value_t = 22)]
        delta_anchor_bits: u8,
        #[arg(long, default_value_t = 18)]
        live_anchor_bits: u8,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        #[arg(long, default_value_t = 2)]
        finalize_workers: usize,
        /// Compact live chunks into `--live-index-dir` every N new chunks.
        #[arg(long, default_value_t = 64)]
        compact_every_chunks: usize,
        /// Polling interval in milliseconds between archive/shred checks.
        #[arg(long, default_value_t = 5000)]
        poll_ms: u64,
        /// Run one full catch-up pass over currently available sealed epochs and live chunks, then exit.
        #[arg(long, default_value_t = false)]
        once: bool,
        /// Message hash algorithm (`blake3` or `sha256`) for delta, live `BZTX02`, and `BZLV01` WAL indexing.
        #[arg(long, value_enum, default_value_t = HashAlgoArg::Blake3)]
        hash_algo: HashAlgoArg,
    },
    /// Build a single global `BZBH01` blockhash -> (slot, last_valid_slot) index from Compact V2 archives.
    IndexBlockhashes {
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        /// Optional epoch list or range (e.g. `0..=1113`); defaults to all epochs in `--archive-root`.
        #[arg(long)]
        epochs: Option<String>,
        /// Output file path (e.g. `/volume1/blockzilla/indexes/blockhash-bzbh01/blockhashes.bzbh01`).
        #[arg(long)]
        out: PathBuf,
        /// Temporary 256-way spill directory (defaults to `<out>.spill` next to `--out`).
        #[arg(long)]
        spill_dir: Option<PathBuf>,
        #[arg(long, default_value_t = BZBH01_DEFAULT_ANCHOR_BITS)]
        anchor_bits: u8,
        #[arg(long, default_value_t = false)]
        sync: bool,
    },
    /// Build a per-epoch `BZAX02` reverse address index (and optional embedded `BZPD01` wallet→PDA index).
    IndexAddressEpoch {
        /// Compact V2 archive root containing `epoch-<E>/` (ignored if `--epoch-dir` is passed).
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        /// Explicit Compact V2 epoch directory (overrides `--archive-root/epoch-<E>`).
        #[arg(long)]
        epoch_dir: Option<PathBuf>,
        #[arg(long)]
        epoch: u64,
        /// Output directory (e.g. `/volume1/blockzilla/indexes/address-epochs/epoch-1102`).
        #[arg(long)]
        output_dir: PathBuf,
        /// Fast NVMe spill directory for 256-bucket Stage 1/2 temporary files.
        #[arg(long)]
        spill_dir: PathBuf,
        /// Optional `wallet-pda-epochs` root (auto-detects `epoch-<E>/pdas.bin` to embed `BZPD01`).
        #[arg(long)]
        pda_epochs_root: Option<PathBuf>,
        /// Explicit `FWPDAE01` `pdas.bin` file to convert and embed as `BZPD01`.
        #[arg(long)]
        pda_bin: Option<PathBuf>,
        /// Skip pure Vote program transactions (shrinks disk & build time ~35%).
        #[arg(long, default_value_t = false)]
        exclude_votes: bool,
        #[arg(long, default_value_t = 0)]
        start_row: usize,
        #[arg(long)]
        max_blocks: Option<usize>,
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Stage 2 parallel bucket workers (each writes to NVMe SSD).
        #[arg(long, default_value_t = 4)]
        stage2_workers: usize,
        /// Max records per Stage 2 worker before chunked-concat (`4M` ≈ `80 MiB`/worker).
        #[arg(long, default_value_t = DEFAULT_STAGE2_CHUNK_CAP)]
        stage2_chunk_cap: usize,
        #[arg(long, default_value_t = 16)]
        compressed_batch_mb: usize,
        #[arg(long, default_value_t = false)]
        no_drop_cache: bool,
        #[arg(long, default_value_t = false)]
        sync: bool,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
    /// Batch-build per-epoch `BZAX02` address (+ optional `BZPD01` PDA) indexes over an epoch range.
    IndexAddressEpochs {
        #[arg(long, default_value = "/volume1/blockzilla/archive")]
        archive_root: PathBuf,
        /// Epoch list or range (e.g. `1102..=980` or `1100,1101,1102`).
        #[arg(long)]
        epochs: String,
        /// Output root directory (creates `<output-root>/epoch-<E>/`).
        #[arg(long)]
        output_root: PathBuf,
        /// Additional finished-epoch directories to check when skipping already-indexed epochs
        /// (repeatable, e.g. `/volume1/blockzilla/indexes/address-epochs` when a mover prunes SSD).
        #[arg(long = "skip-existing-dir")]
        skip_existing_dirs: Vec<PathBuf>,
        /// Fast NVMe spill directory for temporary 256-bucket files.
        #[arg(long)]
        spill_dir: PathBuf,
        /// Optional `wallet-pda-epochs` root (auto-embeds `epoch-<E>/pdas.bin` whenever present).
        #[arg(long)]
        pda_epochs_root: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        exclude_votes: bool,
        /// Number of epochs indexed concurrently (pipelines HDD Stage 1 with NVMe Stage 2).
        #[arg(long, default_value_t = 1)]
        concurrency: usize,
        /// Max simultaneous Stage 0+1 HDD epoch readers (keeps `/volume1` HDD streaming sequentially).
        #[arg(long, default_value_t = 1)]
        hdd_concurrency: usize,
        /// Stage 1 zstd-decode workers per epoch.
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Stage 2 parallel bucket workers per epoch.
        #[arg(long, default_value_t = 4)]
        stage2_workers: usize,
        /// Max records per Stage 2 worker before chunked-concat.
        #[arg(long, default_value_t = DEFAULT_STAGE2_CHUNK_CAP)]
        stage2_chunk_cap: usize,
        #[arg(long, default_value_t = 16)]
        compressed_batch_mb: usize,
        #[arg(long, default_value_t = false)]
        no_drop_cache: bool,
        #[arg(long, default_value_t = false)]
        sync: bool,
        #[arg(long, default_value_t = false)]
        overwrite: bool,
    },
    /// Merge per-epoch `FWPDAE01` `wallet-pda-epochs/epoch-*/pdas.bin` files into one global `BZPD01` index.
    MergePdas {
        #[arg(long, default_value = "/volume1/blockzilla/wallet-pda-epochs")]
        pda_epochs_root: PathBuf,
        #[arg(long)]
        output_dir: PathBuf,
        #[arg(long)]
        spill_dir: PathBuf,
        #[arg(long)]
        min_epoch: Option<u64>,
        #[arg(long)]
        max_epoch: Option<u64>,
        #[arg(long, default_value_t = false)]
        sync: bool,
    },
    /// One-shot `getTransactionsForAddress` + wallet→PDA query against local `BZAX02`/`BZPD01` dirs.
    QueryAddress {
        #[arg(long = "address-epochs-dir", required = true)]
        address_epochs_dirs: Vec<PathBuf>,
        #[arg(long)]
        pda_index: Option<PathBuf>,
        #[arg(long)]
        pubkey: String,
        /// PDA scope: `none`, `all`, or `by-programs`.
        #[arg(long, default_value = "all")]
        pda_scope: String,
        #[arg(long = "program")]
        programs: Vec<String>,
        #[arg(long, default_value = "desc")]
        direction: String,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 25)]
        max_slots: u32,
        #[arg(long, default_value_t = 8)]
        max_inline_offsets: u32,
        #[arg(long, default_value_t = true)]
        include_block_times: bool,
        #[arg(long, default_value_t = false)]
        related_only: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            sig_index,
            msg_index,
            full_msg_indexes,
            live_full_msg_index,
            archive_root,
            shred_root,
            secondary_index_fds,
            sig_fd_cache,
            resolver_epoch_cache,
            live_tail_path,
            live_tail_sync,
            address_shard,
            address_epochs_dirs,
            pda_index,
            max_pda_streams,
            blockhash_index,
            id_maps,
            archive_epochs,
            sample_blocks,
            get_block_url,
            get_block_token,
            get_block_mode,
            listen,
            anchor_bits,
            hash_algo,
            read_only,
            auth_token,
            auth_token_file,
        } => {
            let has_any_full = !full_msg_indexes.is_empty() || live_full_msg_index.is_some();
            if sig_index.is_none()
                && !has_any_full
                && live_tail_path.is_none()
                && address_shard.is_none()
                && address_epochs_dirs.is_empty()
                && sample_blocks.is_empty()
                && archive_root.is_none()
            {
                bail!(
                    "specify at least one of --sig-index, --full-msg-index, --live-full-msg-index, --live-tail-path, --address-epochs-dir, --address-shard, --archive-root, or --sample-block"
                );
            }
            let effective_archive_root = match archive_root {
                Some(p) => Some(p),
                None if has_any_full => {
                    let default_root = PathBuf::from("/volume1/blockzilla/archive");
                    if default_root.is_dir() {
                        Some(default_root)
                    } else {
                        bail!(
                            "--archive-root is required with --full-msg-index when /volume1/blockzilla/archive does not exist"
                        );
                    }
                }
                None => None,
            };

            let sig_idx = match sig_index {
                Some(p) => Some(Arc::new(RwLock::new(SortedTxIndex::open_or_create(
                    &p,
                    TxIndexConfig::for_signatures(anchor_bits),
                    false,
                )?))),
                None => None,
            };
            let msg_idx = match msg_index {
                Some(p) => Some(Arc::new(RwLock::new(SortedTxIndex::open_or_create(
                    &p,
                    TxIndexConfig::for_message_hashes(anchor_bits),
                    false,
                )?))),
                None => None,
            };
            let requested_hash_algo: Option<MessageHashAlgo> = hash_algo.map(Into::into);
            let (full_msg_idx, sig_archive) = if has_any_full {
                let root = effective_archive_root
                    .as_deref()
                    .context("--archive-root is required with --full-msg-index")?;
                let mut catalog = match requested_hash_algo {
                    Some(algo) => FullMsgIndexCatalog::with_expected_hash_algo(algo),
                    None => FullMsgIndexCatalog::new(),
                };
                for (idx_i, dir) in full_msg_indexes.into_iter().enumerate() {
                    // First index gets eager 256 FDs; additional delta indexes use bounded LRU FDs + hot-reload.
                    let (max_fds, hot_reload, allow_missing) = if idx_i == 0 {
                        (FULL_NUM_PARTITIONS, false, false)
                    } else {
                        (secondary_index_fds.max(1), true, true)
                    };
                    catalog.add_index(
                        dir,
                        SignatureSourceMode::ArchiveEpoch,
                        max_fds,
                        hot_reload,
                        allow_missing,
                    )?;
                }
                if let Some(live_dir) = live_full_msg_index {
                    catalog.add_index(
                        live_dir,
                        SignatureSourceMode::ShredChunk,
                        secondary_index_fds.max(1),
                        true,
                        true,
                    )?;
                }
                let pool = SignatureArchivePool::new_with_shred_root(
                    root,
                    shred_root.clone(),
                    sig_fd_cache,
                );
                (Some(Arc::new(catalog)), Some(Arc::new(pool)))
            } else {
                (None, None)
            };
            let live_tail = match live_tail_path {
                Some(p) => Some(Arc::new(LiveSignatureStore::open_or_create(
                    &p,
                    live_tail_sync,
                )?)),
                None if sig_idx.is_none() => Some(Arc::new(LiveSignatureStore::in_memory())),
                None => None,
            };

            let catalog = load_id_map_catalog(&id_maps)?;
            let detected_full_algo = full_msg_idx.as_ref().and_then(|c| c.hash_algo());
            let detected_idmap_algo = catalog.hash_algo();
            if let (Some(fa), Some(ia)) = (detected_full_algo, detected_idmap_algo)
                && fa != ia
            {
                bail!("hash_algo mismatch between --full-msg-index ('{fa}') and --id-map ('{ia}')");
            }
            if let (Some(req), Some(ia)) = (requested_hash_algo, detected_idmap_algo)
                && req != ia
            {
                bail!("--hash-algo '{req}' conflicts with --id-map hash_algo '{ia}'");
            }
            let message_hash_algo = requested_hash_algo
                .or(detected_full_algo)
                .or(detected_idmap_algo)
                .unwrap_or(MessageHashAlgo::Blake3);
            let resolver = build_chained_resolver(
                &archive_epochs,
                &sample_blocks,
                effective_archive_root.as_deref(),
                shred_root.as_deref(),
                resolver_epoch_cache,
                get_block_url,
                get_block_token,
                get_block_mode,
            )?;
            let address_index: Option<Arc<dyn AddressTxStore>> = if !address_epochs_dirs.is_empty()
            {
                let mut catalog =
                    EpochAddressCatalog::open(&address_epochs_dirs, &[], pda_index.as_deref())
                        .with_context(|| "open BZAX02 epoch address catalog")?;
                catalog.set_max_pda_streams(max_pda_streams);
                let cstats = catalog.detailed_stats();
                eprintln!(
                    "mounted BZAX02 address catalog: epochs={:?} postings={} disk={:.2} GB global_pda={} embedded_pda_epochs={:?}",
                    cstats.epochs,
                    cstats.total_postings,
                    cstats.total_disk_bytes as f64 / 1e9,
                    cstats.global_pda.is_some(),
                    cstats.embedded_pda_epochs
                );
                Some(Arc::new(catalog))
            } else if let Some(shard_path) = address_shard {
                Some(Arc::new(
                    AddressTxShardReader::open(&shard_path).with_context(|| {
                        format!("open BZAX01 address shard {}", shard_path.display())
                    })?,
                ))
            } else if !sample_blocks.is_empty() {
                let mut mem = MemoryAddressTxStore::new();
                resolver
                    .local
                    .ingest_single_blocks_into_address_store(&mut mem)?;
                Some(Arc::new(mem))
            } else {
                None
            };
            let blockhash_catalog = if let Some(bh_path) = blockhash_index {
                Some(Arc::new(BlockhashCatalog::open(&bh_path).with_context(
                    || format!("open BZBH01 blockhash index {}", bh_path.display()),
                )?))
            } else if !archive_epochs.is_empty() {
                let mut rows = Vec::new();
                for spec in &archive_epochs {
                    if let Some((_, dir_str)) = spec.split_once('=')
                        && let Ok((ep_rows, _)) = read_epoch_blockhashes(Path::new(dir_str))
                    {
                        rows.extend(ep_rows);
                    }
                }
                if rows.is_empty() {
                    None
                } else {
                    rows.sort_unstable_by_key(|(s, _)| *s);
                    let cat = BlockhashCatalog::default();
                    cat.insert_chronological_blocks(&rows);
                    Some(Arc::new(cat))
                }
            } else {
                None
            };
            let recent_blockhashes: Option<Arc<RecentBlockhashRing>> =
                if shred_root.is_some() || effective_archive_root.is_some() {
                    let ring = Arc::new(RecentBlockhashRing::new(RECENT_BLOCKHASH_WINDOW));
                    match read_latest_recent_blockhashes(
                        shred_root.as_deref(),
                        effective_archive_root.as_deref(),
                        RECENT_BLOCKHASH_WINDOW,
                    ) {
                        Ok(entries) if !entries.is_empty() => {
                            let tip = entries.last().map(|&(s, _)| s).unwrap_or(0);
                            eprintln!(
                                "seeded RAM recent_blockhashes ring: {} blocks (tip_slot={})",
                                entries.len(),
                                tip
                            );
                            ring.replace_sorted(entries);
                        }
                        Ok(_) => {}
                        Err(e) => {
                            eprintln!("warning: initial recent_blockhashes ring scan failed: {e}");
                        }
                    }
                    let refresh_ring = Arc::clone(&ring);
                    let refresh_shred = shred_root.clone();
                    let refresh_archive = effective_archive_root.clone();
                    tokio::spawn(async move {
                        let mut interval = tokio::time::interval(Duration::from_secs(5));
                        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        interval.tick().await;
                        loop {
                            interval.tick().await;
                            let sr = refresh_shred.clone();
                            let ar = refresh_archive.clone();
                            if let Ok(Ok(entries)) = tokio::task::spawn_blocking(move || {
                                read_latest_recent_blockhashes(
                                    sr.as_deref(),
                                    ar.as_deref(),
                                    RECENT_BLOCKHASH_WINDOW,
                                )
                            })
                            .await
                                && !entries.is_empty()
                            {
                                refresh_ring.replace_sorted(entries);
                            }
                        }
                    });
                    Some(ring)
                } else {
                    None
                };
            let resolved_auth_token: Option<Arc<String>> = match (auth_token, auth_token_file) {
                (Some(t), _) if !t.trim().is_empty() => Some(Arc::new(t.trim().to_owned())),
                (_, Some(p)) => {
                    let raw = fs::read_to_string(&p)
                        .with_context(|| format!("read --auth-token-file {}", p.display()))?;
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        bail!("--auth-token-file {} is empty", p.display());
                    }
                    Some(Arc::new(trimmed.to_owned()))
                }
                _ => None,
            };
            let app = router(AppState {
                sig_index: sig_idx,
                msg_index: msg_idx,
                full_msg_index: full_msg_idx,
                sig_archive,
                live_tail,
                address_index,
                blockhash_index: blockhash_catalog,
                recent_blockhashes,
                id_maps: Arc::new(catalog),
                resolver: Arc::new(resolver),
                message_hash_algo,
                read_only,
                auth_token: resolved_auth_token.clone(),
            });
            let listener = tokio::net::TcpListener::bind(listen).await?;
            println!(
                "blockzilla-get-transaction listening on http://{listen} (message_hash_algo={message_hash_algo}, read_only={read_only}, auth={})",
                resolved_auth_token.is_some()
            );
            axum::serve(listener, app).await?;
        }
        Command::BuildIdMap {
            epoch_dir,
            sample_block,
            epoch,
            out,
            verify_all_ed25519,
            threads,
            hash_algo,
        } => {
            let opts = RecomputeOptions {
                verify_all_ed25519,
                threads,
                sync: false,
                hash_algo: hash_algo.into(),
            };
            let (meta, stats) = match (epoch_dir, sample_block) {
                (Some(dir), None) => build_id_map_from_compact_v2_epoch(dir, epoch, &out, opts)?,
                (None, Some(blk)) => build_id_map_from_single_block_zst(blk, epoch, &out, opts)?,
                _ => bail!("specify exactly one of --epoch-dir or --sample-block"),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "meta": meta, "stats": stats }))?
            );
        }
        Command::ExportIdMap {
            id_map,
            format,
            out,
        } => {
            let reader = IdMapReader::open(&id_map, false)?;
            let writer = BufWriter::new(File::create(&out)?);
            let rows = match format {
                ExportFormat::Jsonl => export_jsonl(&reader, writer)?,
                ExportFormat::Csv => export_csv(&reader, writer)?,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "exported_rows": rows,
                    "out": out,
                }))?
            );
        }
        Command::IndexIdMap {
            id_map,
            sig_index,
            msg_index,
            anchor_bits,
        } => {
            let reader = IdMapReader::open(&id_map, false)?;
            let mut sig_idx = SortedTxIndex::open_or_create(
                &sig_index,
                TxIndexConfig::for_signatures(anchor_bits),
                false,
            )?;
            let mut msg_idx = match &msg_index {
                Some(p) => Some(SortedTxIndex::open_or_create(
                    p,
                    TxIndexConfig::for_message_hashes(anchor_bits),
                    false,
                )?),
                None => None,
            };

            let started = Instant::now();
            let mut sig_batch = Vec::with_capacity(8192);
            let mut msg_batch = Vec::with_capacity(8192);
            let mut count = 0u64;
            reader.stream_records(|rec| {
                sig_batch.push(IndexEntry::from_signature(
                    &rec.signature,
                    rec.slot,
                    rec.tx_index,
                ));
                if msg_idx.is_some() {
                    msg_batch.push(IndexEntry::from_message_hash(
                        &rec.message_hash,
                        rec.slot,
                        rec.tx_index,
                    ));
                }
                count += 1;
                if sig_batch.len() >= 8192 {
                    sig_idx
                        .insert_batch(&sig_batch)
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    sig_batch.clear();
                    if let Some(m) = msg_idx.as_mut() {
                        m.insert_batch(&msg_batch)
                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                        msg_batch.clear();
                    }
                }
                Ok(())
            })?;
            if !sig_batch.is_empty() {
                sig_idx.insert_batch(&sig_batch)?;
            }
            if let Some(m) = msg_idx.as_mut()
                && !msg_batch.is_empty()
            {
                m.insert_batch(&msg_batch)?;
            }
            sig_idx.compact()?;
            if let Some(m) = msg_idx.as_mut() {
                m.compact()?;
            }
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "indexed_rows": count,
                    "elapsed_ms": elapsed_ms,
                    "sig_stats": sig_idx.stats(),
                    "msg_stats": msg_idx.as_ref().map(|m| m.stats()),
                }))?
            );
        }
        Command::IndexEpoch {
            archive,
            epoch,
            sig_index,
            anchor_bits,
        } => {
            let mut sig_idx = SortedTxIndex::open_or_create(
                &sig_index,
                TxIndexConfig::for_signatures(anchor_bits),
                false,
            )?;
            let started = Instant::now();
            let count = scan_compact_v2_epoch_signatures(archive, epoch, &mut sig_idx)?;
            sig_idx.compact()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "epoch": epoch,
                    "indexed_signatures": count,
                    "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0,
                    "stats": sig_idx.stats(),
                }))?
            );
        }
        Command::IndexBlock {
            block,
            sig_index,
            anchor_bits,
        } => {
            let mut sig_idx = SortedTxIndex::open_or_create(
                &sig_index,
                TxIndexConfig::for_signatures(anchor_bits),
                false,
            )?;
            let (slot, count) = scan_single_block_zst_signatures(block, &mut sig_idx)?;
            sig_idx.compact()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "slot": slot,
                    "indexed_signatures": count,
                    "stats": sig_idx.stats(),
                }))?
            );
        }
        Command::GetTx {
            sig_index,
            msg_index,
            full_msg_index,
            archive_root,
            id,
            encoding,
            max_supported_transaction_version,
            archive_epochs,
            sample_blocks,
            get_block_url,
            get_block_token,
            get_block_mode,
            hash_algo,
        } => {
            let parsed = parse_tx_id(&id).map_err(anyhow::Error::msg)?;
            let resolver = build_chained_resolver(
                &archive_epochs,
                &sample_blocks,
                archive_root.as_deref(),
                None,
                4,
                get_block_url,
                get_block_token,
                get_block_mode,
            )?;
            let requested_algo: Option<MessageHashAlgo> = hash_algo.map(Into::into);
            let mut opts = GetTransactionOptions {
                encoding: match encoding {
                    EncodingArg::Json => TransactionEncoding::Json,
                    EncodingArg::Base64 => TransactionEncoding::Base64,
                },
                max_supported_transaction_version,
                hash_algo: requested_algo.unwrap_or(MessageHashAlgo::Blake3),
            };
            let mut search = CandidateSearch::default();
            let result = match parsed {
                TxId::Signature(sig) => {
                    let sig_path = sig_index
                        .as_deref()
                        .context("--sig-index required for signature lookup")?;
                    let sig_idx = SortedTxIndex::open(sig_path, false)?;
                    let cands = sig_idx.locate_signature_candidates(&sig)?;
                    let mut found = None;
                    for c in cands {
                        let result = resolver
                            .resolve_by_signature(u64::from(c.slot), c.tx_index, &sig, opts)
                            .await;
                        if let Some(tx) = search.hit(result) {
                            found = Some(tx.to_solana_rpc_value());
                            break;
                        }
                    }
                    found
                }
                TxId::MessageHash(mh) => {
                    let mut found = None;
                    if let Some(full_dir) = full_msg_index {
                        let reader = FullMsgIndexReader::open(&full_dir)?;
                        let idx_algo = reader.meta().hash_algo;
                        if let Some(req) = requested_algo
                            && req != idx_algo
                        {
                            bail!(
                                "--hash-algo '{req}' conflicts with BZTX02 index hash_algo '{idx_algo}'"
                            );
                        }
                        opts.hash_algo = idx_algo;
                        for c in reader.locate_exact(&mh)? {
                            let result = resolver
                                .resolve_by_message_hash_with_sig_ordinal(
                                    u64::from(c.slot),
                                    c.tx_index,
                                    Some(c.sig_ordinal),
                                    &mh,
                                    opts,
                                )
                                .await;
                            if let Some(tx) = search.hit(result) {
                                found = Some(tx.to_solana_rpc_value());
                                break;
                            }
                        }
                    } else {
                        let idx_path = msg_index.context(
                            "--full-msg-index or --msg-index required for message_hash lookup",
                        )?;
                        let idx = SortedTxIndex::open(idx_path, false)?;
                        for c in idx.locate_message_hash_candidates(&mh)? {
                            let result = resolver
                                .resolve_by_message_hash(u64::from(c.slot), c.tx_index, &mh, opts)
                                .await;
                            if let Some(tx) = search.hit(result) {
                                found = Some(tx.to_solana_rpc_value());
                                break;
                            }
                        }
                    }
                    found
                }
            };
            if result.is_none() {
                search.finish()?;
            }
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::GetSignature {
            msg_index,
            id_maps,
            full_msg_index,
            archive_root,
            message_hash,
        } => {
            let mh = parse_message_hash(&message_hash).map_err(anyhow::Error::msg)?;
            let mut out = serde_json::Value::Null;
            if let Some(full_dir) = full_msg_index {
                let archive = archive_root
                    .as_deref()
                    .unwrap_or_else(|| Path::new("/volume1/blockzilla/archive"));
                let reader = FullMsgIndexReader::open(&full_dir)?;
                let matches = reader.get_signatures_from_archive(archive, &mh)?;
                if let Some(&(first_loc, first_sig)) = matches.first() {
                    let distinct_sigs: HashSet<[u8; 64]> =
                        matches.iter().map(|&(_, sig)| sig).collect();
                    let match_rows: Vec<serde_json::Value> = matches
                        .iter()
                        .map(|&(loc, sig)| {
                            json!({
                                "signature": format_signature_bs58(&sig),
                                "epoch": loc.epoch(),
                                "slot": loc.slot,
                                "slot_offset": loc.tx_index,
                                "txIndex": loc.tx_index,
                                "sig_ordinal": loc.sig_ordinal,
                                "sig_byte_offset": loc.sig_byte_offset(),
                            })
                        })
                        .collect();
                    out = json!({
                        "txid": format_txid_hex(&mh),
                        "signature": format_signature_bs58(&first_sig),
                        "epoch": first_loc.epoch(),
                        "slot": first_loc.slot,
                        "slot_offset": first_loc.tx_index,
                        "txIndex": first_loc.tx_index,
                        "sig_ordinal": first_loc.sig_ordinal,
                        "sig_byte_offset": first_loc.sig_byte_offset(),
                        "match_count": matches.len(),
                        "distinct_signatures": distinct_sigs.len(),
                        "matches": match_rows,
                    });
                }
            } else {
                let msg_index =
                    msg_index.context("--msg-index (or --full-msg-index) is required")?;
                let idx = SortedTxIndex::open(&msg_index, false)?;
                let catalog = load_id_map_catalog(&id_maps)?;
                for c in idx.locate_message_hash_candidates(&mh)? {
                    if let Some(sig) =
                        catalog.resolve_signature_for_message_hash(c.slot, c.tx_index, &mh)?
                    {
                        out = json!({
                            "txid": format_txid_hex(&mh),
                            "signature": format_signature_bs58(&sig),
                            "slot": c.slot,
                            "slot_offset": c.tx_index,
                            "txIndex": c.tx_index,
                        });
                        break;
                    }
                }
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::GetMessageHash {
            sig_index,
            id_maps,
            signature,
        } => {
            let sig = parse_signature(&signature).map_err(anyhow::Error::msg)?;
            let idx = SortedTxIndex::open(&sig_index, false)?;
            let catalog = load_id_map_catalog(&id_maps)?;
            let mut out = serde_json::Value::Null;
            for c in idx.locate_signature_candidates(&sig)? {
                if let Some(mh) =
                    catalog.resolve_message_hash_for_signature(c.slot, c.tx_index, &sig)?
                {
                    out = json!({
                        "signature": format_signature_bs58(&sig),
                        "txid": format_txid_hex(&mh),
                        "slot": c.slot,
                        "slot_offset": c.tx_index,
                        "txIndex": c.tx_index,
                    });
                    break;
                }
            }
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Command::Locate {
            sig_index,
            msg_index,
            full_msg_index,
            id,
        } => {
            let parsed = parse_tx_id(&id).map_err(anyhow::Error::msg)?;
            let to_json_cands = |cands: Vec<tx_index::TxLocation>| -> Vec<serde_json::Value> {
                cands
                    .into_iter()
                    .map(|c| {
                        json!({
                            "slot": c.slot,
                            "slot_offset": c.tx_index,
                            "tx_index": c.tx_index,
                        })
                    })
                    .collect()
            };
            match parsed {
                TxId::Signature(sig) => {
                    let s_dir = sig_index.context("--sig-index required for signature lookup")?;
                    let idx = SortedTxIndex::open(&s_dir, false)?;
                    let cands = to_json_cands(idx.locate_signature_candidates(&sig)?);
                    println!("{}", serde_json::to_string_pretty(&cands)?);
                }
                TxId::MessageHash(mh) => {
                    if let Some(full_dir) = full_msg_index {
                        let reader = FullMsgIndexReader::open(&full_dir)?;
                        let cands: Vec<serde_json::Value> = reader
                            .locate_exact(&mh)?
                            .into_iter()
                            .map(|c| {
                                json!({
                                    "epoch": c.epoch(),
                                    "slot": c.slot,
                                    "slot_offset": c.tx_index,
                                    "tx_index": c.tx_index,
                                    "sig_ordinal": c.sig_ordinal,
                                    "sig_byte_offset": c.sig_byte_offset(),
                                })
                            })
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&cands)?);
                    } else {
                        let p = msg_index
                            .context("--msg-index or --full-msg-index required for message_hash")?;
                        let idx = SortedTxIndex::open(p, false)?;
                        let cands = to_json_cands(idx.locate_message_hash_candidates(&mh)?);
                        println!("{}", serde_json::to_string_pretty(&cands)?);
                    }
                }
            }
        }
        Command::Stats {
            sig_index,
            msg_index,
        } => {
            let sig_idx = SortedTxIndex::open(&sig_index, false)?;
            let msg_idx = msg_index
                .map(|p| SortedTxIndex::open(p, false))
                .transpose()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "sig_index": sig_idx.stats(),
                    "msg_index": msg_idx.as_ref().map(|m| m.stats()),
                }))?
            );
        }
        Command::Bench {
            entries,
            batch_size,
            anchor_bits,
        } => {
            run_bench(entries, batch_size, anchor_bits)?;
        }
        Command::IndexNas {
            archive_root,
            epoch_dir,
            epochs,
            start_row,
            max_blocks,
            workers,
            epoch_concurrency,
            ed25519_batch_size,
            compressed_batch_mb,
            mode,
            hash_algo,
            output_dir,
            anchor_bits,
            verify_all_ed25519,
            no_drop_cache_behind,
            no_prewarm_registry,
            sync,
            resume,
            spill_dir,
            stage1_buffer_entries,
            finalize,
            finalize_workers,
            keep_stage1,
            progress_jsonl,
            continue_on_error,
            no_pipeline_stage1,
        } => {
            let out_mode: NasOutputMode = mode.into();
            let hash_algo: MessageHashAlgo = hash_algo.into();
            if out_mode != NasOutputMode::Null && output_dir.is_none() {
                bail!("--output-dir is required unless --mode null");
            }
            let workers = workers.unwrap_or_else(NasIndexOptions::default_workers);

            let epoch_list = if let Some(ref spec) = epochs {
                parse_epoch_spec(spec)?
            } else if let Some(ref dir) = epoch_dir {
                let name = dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.strip_prefix("epoch-"))
                    .context("specify --epochs <N> when --epoch-dir does not end in epoch-<N>")?;
                vec![
                    name.parse::<u64>()
                        .context("parse epoch from --epoch-dir")?,
                ]
            } else {
                bail!("specify --epochs or --epoch-dir");
            };
            if epoch_dir.is_some() && epoch_list.len() != 1 {
                bail!("--epoch-dir requires exactly 1 epoch in --epochs");
            }

            if let Some(ref root) = output_dir {
                fs::create_dir_all(root)?;
                if out_mode.wants_packed_96() {
                    fs::create_dir_all(root.join("id-maps"))?;
                }
                if out_mode.wants_bzmh_sidecar() {
                    fs::create_dir_all(root.join("hash-sidecars"))?;
                }
                fs::create_dir_all(root.join("receipts"))?;
            }

            let mut progress_file = match progress_jsonl {
                Some(ref p) => {
                    if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                        fs::create_dir_all(parent)?;
                    }
                    Some(OpenOptions::new().create(true).append(true).open(p)?)
                }
                None => None,
            };

            let full_msg_index_root = output_dir
                .as_ref()
                .filter(|_| out_mode.wants_full_msg_index())
                .map(|r| r.join("full-msg-index"));
            let mut shared_stage1 = match full_msg_index_root {
                Some(ref dir) => Some(FullMsgStage1Writer::open_or_create_with_algo(
                    dir,
                    spill_dir.clone(),
                    stage1_buffer_entries.max(100_000),
                    sync,
                    hash_algo,
                )?),
                None => None,
            };

            let use_concurrent_epochs = out_mode.wants_full_msg_index()
                && epoch_concurrency > 1
                && epoch_list.len() > 1
                && shared_stage1.is_some();
            let use_pipeline = out_mode.wants_full_msg_index()
                && !no_pipeline_stage1
                && epoch_list.len() > 1
                && shared_stage1.is_some();
            let mut reports = Vec::with_capacity(epoch_list.len());
            let mut failed_epochs = Vec::new();
            let mut pending_report: Option<(Option<PathBuf>, NasIndexReport)> = None;

            if use_concurrent_epochs {
                let s1 = shared_stage1.as_mut().expect("shared_stage1 checked");
                let conc = epoch_concurrency.clamp(1, 8);
                let per_epoch_buf = (stage1_buffer_entries / conc).max(250_000);
                let mut todo_epochs: Vec<(u64, Option<PathBuf>)> =
                    Vec::with_capacity(epoch_list.len());
                for epoch in epoch_list {
                    let receipt_path = output_dir.as_ref().map(|r| {
                        r.join("receipts")
                            .join(format!("epoch-{epoch}.receipt.json"))
                    });
                    if resume
                        && s1.is_epoch_completed(epoch)
                        && receipt_path.as_ref().is_none_or(|p| p.exists())
                    {
                        eprintln!("skipping epoch {epoch} (resume: already completed)");
                        continue;
                    }
                    todo_epochs.push((epoch, receipt_path));
                }

                enum ConcurrentEpochMsg {
                    Ok {
                        receipt_path: Option<PathBuf>,
                        report: NasIndexReport,
                        prepared: FullMsgPreparedEpoch,
                    },
                    Err {
                        epoch: u64,
                        err: anyhow::Error,
                    },
                }

                let spill_base_dir = s1.spill_base_dir().to_path_buf();
                let cursor = AtomicUsize::new(0);
                let stop_flag = AtomicBool::new(false);
                let mut first_fatal: Option<anyhow::Error> = None;

                if !todo_epochs.is_empty() {
                    let num_runners = conc.min(todo_epochs.len());
                    eprintln!(
                        "index-nas concurrent mode: epoch_concurrency={num_runners}, workers_per_epoch={workers}, per_epoch_buffer={per_epoch_buf}, hash_algo={hash_algo}, pending_epochs={}",
                        todo_epochs.len()
                    );
                    let (tx, rx) = mpsc::sync_channel::<ConcurrentEpochMsg>(1);
                    let archive_root_ref = &archive_root;
                    let full_root_ref = &full_msg_index_root;
                    let spill_dir_ref = &spill_dir;
                    let spill_base_ref = &spill_base_dir;
                    let todo_ref = &todo_epochs;
                    let cursor_ref = &cursor;
                    let stop_ref = &stop_flag;

                    std::thread::scope(|scope| {
                        for runner_id in 0..num_runners {
                            let tx_worker = tx.clone();
                            scope.spawn(move || loop {
                                if stop_ref.load(Ordering::Relaxed) {
                                    break;
                                }
                                let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                                let Some((epoch, receipt_path)) = todo_ref.get(idx) else {
                                    break;
                                };
                                let epoch = *epoch;
                                let receipt_path = receipt_path.clone();
                                let res: Result<(NasIndexReport, FullMsgPreparedEpoch)> = (|| {
                                    let mut spiller = FullMsgEpochSpiller::new(
                                        spill_base_ref,
                                        epoch,
                                        per_epoch_buf,
                                        hash_algo,
                                    )?;
                                    let opts = NasIndexOptions {
                                        epoch_dir: archive_root_ref.join(format!("epoch-{epoch}")),
                                        epoch,
                                        start_row,
                                        max_blocks,
                                        workers,
                                        ed25519_batch_size,
                                        verify_all_ed25519,
                                        drop_cache_behind: !no_drop_cache_behind,
                                        prewarm_registry: !no_prewarm_registry,
                                        compressed_batch_mb,
                                        anchor_bits,
                                        sync,
                                        hash_algo,
                                        mode: out_mode,
                                        id_map_out: None,
                                        hash_sidecar_out: None,
                                        msg_index_dir: None,
                                        full_msg_index_dir: full_root_ref.clone(),
                                        spill_dir: spill_dir_ref.clone(),
                                        stage1_buffer_entries: per_epoch_buf,
                                    };
                                    let report = run_nas_epoch_indexer_to_spiller(&opts, &mut spiller)?;
                                    let prepared = spiller.finish_payload()?;
                                    Ok((report, prepared))
                                })();

                                let msg = match res {
                                    Ok((report, prepared)) => ConcurrentEpochMsg::Ok {
                                        receipt_path,
                                        report,
                                        prepared,
                                    },
                                    Err(err) => {
                                        eprintln!(
                                            "epoch runner {runner_id} failed on epoch {epoch}: {err:#}"
                                        );
                                        ConcurrentEpochMsg::Err { epoch, err }
                                    }
                                };
                                if tx_worker.send(msg).is_err() {
                                    break;
                                }
                            });
                        }
                        drop(tx);

                        for msg in rx {
                            match msg {
                                ConcurrentEpochMsg::Ok {
                                    receipt_path,
                                    report,
                                    prepared,
                                } => {
                                    if first_fatal.is_some() {
                                        continue;
                                    }
                                    match s1.submit_prepared_epoch(prepared) {
                                        Ok(prev_commit) => {
                                            if let (Some((prev_rp, prev_rep)), Some(c)) =
                                                (pending_report.take(), prev_commit)
                                                && let Err(e) = finalize_epoch_report(
                                                    prev_rp,
                                                    prev_rep,
                                                    Some(c),
                                                    &mut progress_file,
                                                    &mut reports,
                                                )
                                            {
                                                stop_ref.store(true, Ordering::Relaxed);
                                                first_fatal.get_or_insert(e);
                                            }
                                            pending_report = Some((receipt_path, report));
                                        }
                                        Err(e) => {
                                            stop_ref.store(true, Ordering::Relaxed);
                                            first_fatal.get_or_insert(e.into());
                                        }
                                    }
                                }
                                ConcurrentEpochMsg::Err { epoch, err } => {
                                    if continue_on_error {
                                        if let Err(e) = record_epoch_error(
                                            epoch,
                                            &err,
                                            &mut progress_file,
                                            &mut failed_epochs,
                                        ) {
                                            stop_ref.store(true, Ordering::Relaxed);
                                            first_fatal.get_or_insert(e);
                                        }
                                    } else {
                                        stop_ref.store(true, Ordering::Relaxed);
                                        first_fatal.get_or_insert(err);
                                    }
                                }
                            }
                        }
                    });
                }

                if let Some(c) = s1.wait_pending_commit()?
                    && let Some((prev_rp, prev_rep)) = pending_report.take()
                {
                    finalize_epoch_report(
                        prev_rp,
                        prev_rep,
                        Some(c),
                        &mut progress_file,
                        &mut reports,
                    )?;
                }
                if let Some(err) = first_fatal {
                    return Err(err);
                }
            } else {
                for epoch in epoch_list {
                    let dir = match &epoch_dir {
                        Some(d) => d.clone(),
                        None => archive_root.join(format!("epoch-{epoch}")),
                    };
                    let id_map_out = output_dir
                        .as_ref()
                        .filter(|_| out_mode.wants_packed_96())
                        .map(|r| r.join("id-maps").join(format!("epoch-{epoch}.bzid")));
                    let hash_sidecar_out = output_dir.as_ref().and_then(|r| {
                        if out_mode.wants_raw_txids() {
                            Some(r.join(format!("epoch-{epoch}")).join("txids.bin"))
                        } else if out_mode.wants_bzmh_sidecar() {
                            Some(r.join("hash-sidecars").join(format!("epoch-{epoch}.bzmh")))
                        } else {
                            None
                        }
                    });
                    let msg_index_dir = output_dir
                        .as_ref()
                        .filter(|_| out_mode.wants_index())
                        .map(|r| r.join("msg-index"));
                    let receipt_path = output_dir.as_ref().map(|r| {
                        r.join("receipts")
                            .join(format!("epoch-{epoch}.receipt.json"))
                    });

                    if resume {
                        let done = if out_mode.wants_full_msg_index() {
                            shared_stage1
                                .as_ref()
                                .is_some_and(|s| s.is_epoch_completed(epoch))
                                && receipt_path.as_ref().is_none_or(|p| p.exists())
                        } else {
                            receipt_path.as_ref().is_some_and(|p| p.exists())
                                && id_map_out.as_ref().is_none_or(|p| p.exists())
                                && hash_sidecar_out.as_ref().is_none_or(|p| p.exists())
                        };
                        if done {
                            eprintln!("skipping epoch {epoch} (resume: already completed)");
                            continue;
                        }
                    }

                    let opts = NasIndexOptions {
                        epoch_dir: dir,
                        epoch,
                        start_row,
                        max_blocks,
                        workers,
                        ed25519_batch_size,
                        verify_all_ed25519,
                        drop_cache_behind: !no_drop_cache_behind,
                        prewarm_registry: !no_prewarm_registry,
                        compressed_batch_mb,
                        anchor_bits,
                        sync,
                        hash_algo,
                        mode: out_mode,
                        id_map_out,
                        hash_sidecar_out,
                        msg_index_dir,
                        full_msg_index_dir: full_msg_index_root.clone(),
                        spill_dir: spill_dir.clone(),
                        stage1_buffer_entries,
                    };

                    if use_pipeline {
                        let res = run_nas_epoch_indexer_pipelined(
                            &opts,
                            shared_stage1.as_mut().expect("shared_stage1 checked"),
                        );
                        match res {
                            Ok((report, prev_commit)) => {
                                if let (Some((prev_rp, prev_rep)), Some(c)) =
                                    (pending_report.take(), prev_commit)
                                {
                                    finalize_epoch_report(
                                        prev_rp,
                                        prev_rep,
                                        Some(c),
                                        &mut progress_file,
                                        &mut reports,
                                    )?;
                                }
                                pending_report = Some((receipt_path, report));
                            }
                            Err(err) => {
                                if let Some(ref mut s1) = shared_stage1
                                    && let Ok(Some(c)) = s1.wait_pending_commit()
                                    && let Some((prev_rp, prev_rep)) = pending_report.take()
                                {
                                    let _ = finalize_epoch_report(
                                        prev_rp,
                                        prev_rep,
                                        Some(c),
                                        &mut progress_file,
                                        &mut reports,
                                    );
                                }
                                if continue_on_error {
                                    record_epoch_error(
                                        epoch,
                                        &err,
                                        &mut progress_file,
                                        &mut failed_epochs,
                                    )?;
                                } else {
                                    return Err(err);
                                }
                            }
                        }
                    } else {
                        match run_nas_epoch_indexer_with_stage1(&opts, shared_stage1.as_mut()) {
                            Ok(report) => {
                                finalize_epoch_report(
                                    receipt_path,
                                    report,
                                    None,
                                    &mut progress_file,
                                    &mut reports,
                                )?;
                            }
                            Err(err) if continue_on_error => {
                                record_epoch_error(
                                    epoch,
                                    &err,
                                    &mut progress_file,
                                    &mut failed_epochs,
                                )?;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                }

                if use_pipeline && let Some(ref mut s1) = shared_stage1 {
                    if let Some(c) = s1.wait_pending_commit()?
                        && let Some((prev_rp, prev_rep)) = pending_report.take()
                    {
                        finalize_epoch_report(
                            prev_rp,
                            prev_rep,
                            Some(c),
                            &mut progress_file,
                            &mut reports,
                        )?;
                    }
                }
            }

            drop(shared_stage1);
            let finalize_meta = if finalize && let Some(ref dir) = full_msg_index_root {
                let t_fin = Instant::now();
                let meta = finalize_full_msg_index_with_algo(
                    dir,
                    spill_dir.as_deref(),
                    anchor_bits,
                    finalize_workers,
                    keep_stage1,
                    sync,
                    Some(hash_algo),
                )?;
                eprintln!(
                    "finalize complete: hash_algo={} entries={} bytes={} ms={:.1}",
                    meta.hash_algo,
                    meta.total_entries,
                    meta.total_file_bytes,
                    t_fin.elapsed().as_secs_f64() * 1000.0
                );
                Some(meta)
            } else {
                None
            };

            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "hash_algo": hash_algo,
                    "epoch_concurrency": epoch_concurrency.clamp(1, 8),
                    "workers": workers,
                    "ed25519_batch_size": ed25519_batch_size,
                    "compressed_batch_mb": compressed_batch_mb,
                    "verify_all_ed25519": verify_all_ed25519,
                    "drop_cache_behind": !no_drop_cache_behind,
                    "finalize_meta": finalize_meta,
                    "failed_epochs": failed_epochs,
                    "reports": reports,
                }))?
            );
        }
        Command::FinalizeFullMsgIndex {
            dir,
            spill_dir,
            anchor_bits,
            workers,
            keep_stage1,
            sync,
            hash_algo,
        } => {
            let started = Instant::now();
            let meta = finalize_full_msg_index_with_algo(
                &dir,
                spill_dir.as_deref(),
                anchor_bits,
                workers,
                keep_stage1,
                sync,
                hash_algo.map(Into::into),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "FINALIZED",
                    "elapsed_ms": started.elapsed().as_secs_f64() * 1000.0,
                    "meta": meta,
                }))?
            );
        }
        Command::BenchFullMsgIndex {
            full_msg_index,
            archive_root,
            queries,
            verify_blocks,
        } => {
            run_bench_full_msg_index(&full_msg_index, &archive_root, queries, verify_blocks)?;
        }
        Command::AuditFullMsgDuplicates {
            full_msg_index,
            archive_root,
            sample_limit,
        } => {
            run_audit_full_msg_duplicates(&full_msg_index, &archive_root, sample_limit)?;
        }
        Command::TailLive {
            archive_root,
            shred_root,
            delta_index_dir,
            live_index_dir,
            live_tail_path,
            spill_dir,
            delta_start_epoch,
            live_start_epoch,
            delta_anchor_bits,
            live_anchor_bits,
            workers,
            finalize_workers,
            compact_every_chunks,
            poll_ms,
            once,
            hash_algo,
        } => {
            run_tail_live(TailLiveConfig {
                archive_root,
                shred_root,
                delta_index_dir,
                live_index_dir,
                live_tail_path,
                spill_dir,
                delta_start_epoch,
                live_start_epoch: live_start_epoch.unwrap_or(delta_start_epoch),
                delta_anchor_bits,
                live_anchor_bits,
                workers: workers.max(1),
                finalize_workers: finalize_workers.max(1),
                compact_every_chunks: compact_every_chunks.max(1),
                poll_ms: poll_ms.max(500),
                once,
                hash_algo: hash_algo.into(),
            })?;
        }
        Command::IndexBlockhashes {
            archive_root,
            epochs,
            out,
            spill_dir,
            anchor_bits,
            sync,
        } => {
            let filter = match epochs {
                Some(spec) => Some(parse_epoch_spec(&spec)?),
                None => None,
            };
            let spill = spill_dir.unwrap_or_else(|| out.with_extension("bzbh01.spill"));
            let report = build_blockhash_index_from_archive(
                &archive_root,
                filter.as_deref(),
                &out,
                &spill,
                anchor_bits,
                sync,
            )?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::IndexAddressEpoch {
            archive_root,
            epoch_dir,
            epoch,
            output_dir,
            spill_dir,
            pda_epochs_root,
            pda_bin,
            exclude_votes,
            start_row,
            max_blocks,
            workers,
            stage2_workers,
            stage2_chunk_cap,
            compressed_batch_mb,
            no_drop_cache,
            sync,
            overwrite,
        } => {
            let resolved_epoch_dir =
                epoch_dir.unwrap_or_else(|| archive_root.join(format!("epoch-{epoch}")));
            let resolved_pda = match (pda_bin, pda_epochs_root) {
                (Some(p), _) => Some(p),
                (None, Some(root)) => {
                    let cand = root.join(format!("epoch-{epoch}")).join("pdas.bin");
                    cand.is_file().then_some(cand)
                }
                (None, None) => None,
            };
            let report = build_address_index_for_epoch(&AddressEpochIndexOptions {
                epoch_dir: resolved_epoch_dir,
                epoch,
                output_dir,
                spill_dir,
                pda_bin: resolved_pda,
                exclude_votes,
                start_row,
                max_blocks,
                workers,
                stage2_workers,
                stage2_chunk_cap,
                compressed_batch_mb,
                drop_cache_behind: !no_drop_cache,
                sync,
                overwrite,
                hdd_gate: None,
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Command::IndexAddressEpochs {
            archive_root,
            epochs,
            output_root,
            skip_existing_dirs,
            spill_dir,
            pda_epochs_root,
            exclude_votes,
            concurrency,
            hdd_concurrency,
            workers,
            stage2_workers,
            stage2_chunk_cap,
            compressed_batch_mb,
            no_drop_cache,
            sync,
            overwrite,
        } => {
            let epoch_list = parse_epoch_spec(&epochs)?;
            fs::create_dir_all(&output_root)?;
            let mut work_items: Vec<(u64, PathBuf, PathBuf, Option<PathBuf>)> = Vec::new();
            for ep in epoch_list {
                let out_dir = output_root.join(format!("epoch-{ep}"));
                if !overwrite {
                    let exists_in = |dir: &Path| {
                        dir.join(BZAX02_ACCOUNTS_FILE).is_file()
                            && dir.join(BZAX02_META_FILE).is_file()
                    };
                    if exists_in(&out_dir) {
                        eprintln!(
                            "skipping already-indexed epoch {ep} ({})",
                            out_dir.display()
                        );
                        continue;
                    }
                    if let Some(existing) = skip_existing_dirs
                        .iter()
                        .map(|root| root.join(format!("epoch-{ep}")))
                        .find(|cand| exists_in(cand))
                    {
                        eprintln!(
                            "skipping already-indexed epoch {ep} ({})",
                            existing.display()
                        );
                        continue;
                    }
                }
                let epoch_dir = archive_root.join(format!("epoch-{ep}"));
                if !epoch_dir.is_dir() {
                    eprintln!(
                        "skipping missing archive epoch {ep} ({})",
                        epoch_dir.display()
                    );
                    continue;
                }
                let pda_bin = pda_epochs_root.as_ref().and_then(|root| {
                    let cand = root.join(format!("epoch-{ep}")).join("pdas.bin");
                    cand.is_file().then_some(cand)
                });
                work_items.push((ep, epoch_dir, out_dir, pda_bin));
            }

            let conc = concurrency.max(1).min(work_items.len().max(1));
            let hdd_gate = if conc > 1 {
                Some(Arc::new(HddGate::new(hdd_concurrency.max(1))))
            } else {
                None
            };
            let batch_t0 = Instant::now();
            let next_idx = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let reports_mutex = std::sync::Mutex::new(Vec::with_capacity(work_items.len()));
            let first_err: std::sync::Mutex<Option<anyhow::Error>> = std::sync::Mutex::new(None);

            std::thread::scope(|scope| {
                for _ in 0..conc {
                    let work_ref = &work_items;
                    let next_ref = &next_idx;
                    let abort_ref = &abort;
                    let reports_ref = &reports_mutex;
                    let err_ref = &first_err;
                    let spill_ref = &spill_dir;
                    let gate_clone = hdd_gate.clone();
                    scope.spawn(move || {
                        loop {
                            if abort_ref.load(Ordering::Acquire) {
                                break;
                            }
                            let idx = next_ref.fetch_add(1, Ordering::AcqRel);
                            if idx >= work_ref.len() {
                                break;
                            }
                            let (ep, ref epoch_dir, ref out_dir, ref pda_bin) = work_ref[idx];
                            match build_address_index_for_epoch(&AddressEpochIndexOptions {
                                epoch_dir: epoch_dir.clone(),
                                epoch: ep,
                                output_dir: out_dir.clone(),
                                spill_dir: spill_ref.clone(),
                                pda_bin: pda_bin.clone(),
                                exclude_votes,
                                start_row: 0,
                                max_blocks: None,
                                workers,
                                stage2_workers,
                                stage2_chunk_cap,
                                compressed_batch_mb,
                                drop_cache_behind: !no_drop_cache,
                                sync,
                                overwrite,
                                hdd_gate: gate_clone.clone(),
                            }) {
                                Ok(rep) => {
                                    eprintln!(
                                        "indexed addr epoch={} blks={} txs={} accts={} postings={} size={:.2}GB pdas={} s1={:.1}s s2={:.1}s s3={:.1}s total={:.1}s rss={:.0}MiB",
                                        rep.epoch,
                                        rep.blocks,
                                        rep.transactions_indexed,
                                        rep.meta.accounts,
                                        rep.meta.total_postings,
                                        rep.total_output_bytes as f64 / 1e9,
                                        rep.meta.pda_links,
                                        rep.stage1_scan_ms / 1000.0,
                                        rep.stage2_finalize_ms / 1000.0,
                                        rep.stage3_pda_ms / 1000.0,
                                        rep.total_elapsed_ms / 1000.0,
                                        rep.peak_rss_mib
                                    );
                                    reports_ref.lock().unwrap().push(rep);
                                }
                                Err(e) => {
                                    abort_ref.store(true, Ordering::Release);
                                    let mut slot = err_ref.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(e);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            if let Some(e) = first_err.into_inner().unwrap() {
                return Err(e);
            }
            let mut reports = reports_mutex.into_inner().unwrap();
            reports.sort_unstable_by_key(|r| r.epoch);
            let wall_sec = batch_t0.elapsed().as_secs_f64();
            let total_txs: u64 = reports.iter().map(|r| r.transactions_scanned).sum();
            let total_postings: u64 = reports.iter().map(|r| r.meta.total_postings).sum();
            let total_bytes: u64 = reports.iter().map(|r| r.total_output_bytes).sum();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "epochsIndexed": reports.len(),
                    "concurrency": conc,
                    "hddConcurrency": hdd_concurrency,
                    "wallElapsedSec": wall_sec,
                    "effectiveTxPerSec": total_txs as f64 / wall_sec.max(1e-9),
                    "effectivePostingsPerSec": total_postings as f64 / wall_sec.max(1e-9),
                    "totalOutputBytes": total_bytes,
                    "reports": reports,
                }))?
            );
        }
        Command::MergePdas {
            pda_epochs_root,
            output_dir,
            spill_dir,
            min_epoch,
            max_epoch,
            sync,
        } => {
            let t0 = Instant::now();
            let stats = merge_fwpda_epochs_to_bzpd01(
                &pda_epochs_root,
                &output_dir,
                &spill_dir,
                min_epoch,
                max_epoch,
                sync,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "elapsedMs": t0.elapsed().as_secs_f64() * 1000.0,
                    "stats": stats,
                }))?
            );
        }
        Command::QueryAddress {
            address_epochs_dirs,
            pda_index,
            pubkey,
            pda_scope,
            programs,
            direction,
            cursor,
            max_slots,
            max_inline_offsets,
            include_block_times,
            related_only,
        } => {
            let pk = parse_pubkey_bs58(&pubkey).map_err(anyhow::Error::msg)?;
            let t_open = Instant::now();
            let catalog =
                EpochAddressCatalog::open(&address_epochs_dirs, &[], pda_index.as_deref())?;
            let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;

            if related_only {
                let t0 = Instant::now();
                let pdas = catalog.related_accounts_for_wallet(&pk)?;
                let query_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let rows: Vec<_> = pdas
                    .iter()
                    .map(|r| {
                        json!({
                            "address": format_pubkey_bs58(&r.pda),
                            "ownerProgram": format_pubkey_bs58(&r.owner_program),
                            "kind": relation_kind_name(r.relation_kind),
                            "firstSlot": r.first_slot,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "wallet": pubkey,
                        "openMs": open_ms,
                        "queryMs": query_ms,
                        "count": rows.len(),
                        "relatedAccounts": rows,
                    }))?
                );
            } else {
                let scope = match pda_scope.as_str() {
                    "none" => PdaScopeV1::None,
                    "all" => PdaScopeV1::All,
                    "by-programs" | "by_programs" => {
                        let mut ps = Vec::with_capacity(programs.len());
                        for p in &programs {
                            ps.push(parse_pubkey_bs58(p).map_err(anyhow::Error::msg)?);
                        }
                        PdaScopeV1::ByPrograms(ps)
                    }
                    other => bail!("unsupported --pda-scope '{other}'"),
                };
                let descending = match direction.as_str() {
                    "desc" | "descending" => true,
                    "asc" | "ascending" => false,
                    other => bail!("unsupported --direction '{other}'"),
                };
                let cursor_raw = match cursor.as_deref() {
                    Some(c) if !c.is_empty() => {
                        parse_tx_locator(c).map_err(anyhow::Error::msg)?.raw()
                    }
                    _ => 0,
                };
                let mut flags = REQ_FLAG_INCLUDE_STATUS_BITMAP;
                if descending {
                    flags |= REQ_FLAG_DESCENDING;
                }
                if include_block_times {
                    flags |= REQ_FLAG_INCLUDE_BLOCK_TIMES;
                }
                let req = GetTransactionsForAddressRequestV1 {
                    version: WIRE_VERSION_V1,
                    flags,
                    pubkey: pk,
                    pda_scope: scope,
                    cursor: cursor_raw,
                    until_cursor: 0,
                    max_slots,
                    max_inline_offsets,
                };
                let t0 = Instant::now();
                let page = catalog.query_address_page(&req)?;
                let query_ms = t0.elapsed().as_secs_f64() * 1000.0;
                let wincode_bytes = page.to_wincode_bytes()?.len();
                let json_val = page.to_json_value().map_err(anyhow::Error::msg)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "openMs": open_ms,
                        "queryMs": query_ms,
                        "wincodeBytes": wincode_bytes,
                        "page": json_val,
                    }))?
                );
            }
        }
    }
    Ok(())
}

fn finalize_epoch_report(
    receipt_path: Option<PathBuf>,
    mut report: NasIndexReport,
    commit: Option<tx_index::FullMsgEpochCommit>,
    progress_file: &mut Option<File>,
    reports: &mut Vec<NasIndexReport>,
) -> Result<()> {
    if let Some(c) = commit {
        report.output_bytes = c.bytes_written;
        report.stage_commit_ms = c.commit_ms;
        report.digest_hex = format!(
            "bztx02-stage1:epoch={}:txs={}:bytes={}:spilled={}",
            c.epoch, c.entries_written, c.bytes_written, c.spilled
        );
    }
    if let Some(ref rp) = receipt_path {
        fs::write(rp, serde_json::to_vec_pretty(&report)?)?;
    }
    if let Some(pf) = progress_file.as_mut() {
        writeln!(pf, "{}", serde_json::to_string(&report)?)?;
        pf.flush()?;
    }
    eprintln!(
        "epoch={} algo={} blks={} txs={} ({:.0} tx/s, {:.1} ms, commit={:.0} ms) rss={:.1}MiB v1={} ts={} hist_ts={} ed_fb={}",
        report.epoch,
        report.hash_algo,
        report.blocks,
        report.transactions,
        report.tx_per_sec,
        report.elapsed_ms,
        report.stage_commit_ms,
        report.peak_rss_mib,
        report.v1_transactions,
        report.ambiguous_tower_syncs,
        report.historical_tower_syncs,
        report.ed25519_batches_fallback
    );
    reports.push(report);
    Ok(())
}

fn record_epoch_error(
    epoch: u64,
    err: &anyhow::Error,
    progress_file: &mut Option<File>,
    failed_epochs: &mut Vec<serde_json::Value>,
) -> Result<()> {
    eprintln!("ERROR epoch={epoch}: {err:#}");
    if let Some(pf) = progress_file.as_mut() {
        writeln!(
            pf,
            "{}",
            serde_json::to_string(&json!({
                "epoch": epoch,
                "error": format!("{err:#}"),
            }))?
        )?;
        pf.flush()?;
    }
    failed_epochs.push(json!({
        "epoch": epoch,
        "error": format!("{err:#}"),
    }));
    Ok(())
}

fn parse_epoch_spec(spec: &str) -> Result<Vec<u64>> {
    let mut epochs = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once("..=") {
            let start: u64 = a.trim().parse()?;
            let end: u64 = b.trim().parse()?;
            if start <= end {
                epochs.extend(start..=end);
            } else {
                epochs.extend((end..=start).rev());
            }
        } else if let Some((a, b)) = part.split_once("..") {
            let start: u64 = a.trim().parse()?;
            let end: u64 = b.trim().parse()?;
            if start > end {
                bail!("invalid epoch range '{part}'");
            }
            epochs.extend(start..end);
        } else {
            epochs.push(part.parse()?);
        }
    }
    if epochs.is_empty() {
        bail!("empty --epochs specification");
    }
    Ok(epochs)
}

fn load_id_map_catalog(paths: &[PathBuf]) -> Result<IdMapCatalog> {
    let mut catalog = IdMapCatalog::new();
    for p in paths {
        catalog.add(IdMapReader::open(p, false)?);
    }
    Ok(catalog)
}

fn build_chained_resolver(
    archive_epochs: &[String],
    sample_blocks: &[PathBuf],
    archive_root: Option<&Path>,
    shred_root: Option<&Path>,
    resolver_epoch_cache: usize,
    get_block_url: Option<String>,
    get_block_token: Option<String>,
    get_block_mode: RemoteModeArg,
) -> Result<ChainedResolver> {
    let mut local = LocalCompactV2Resolver::new();
    if let Some(root) = archive_root {
        local.set_archive_root(root, resolver_epoch_cache);
    }
    if let Some(sroot) = shred_root {
        local.set_shred_root(sroot);
    }
    for spec in archive_epochs {
        let Some((epoch_str, dir_str)) = spec.split_once('=') else {
            bail!("--archive-epoch must be EPOCH=/path/to/epoch-dir, got '{spec}'");
        };
        let epoch: u64 = epoch_str
            .parse()
            .with_context(|| format!("invalid epoch in '{spec}'"))?;
        local.add_epoch_archive(epoch, dir_str)?;
    }
    for blk in sample_blocks {
        local.add_single_block_zst(blk)?;
    }
    let remote = match get_block_url {
        Some(url) => {
            let mode = match get_block_mode {
                RemoteModeArg::Blockzilla => RemoteGetBlockMode::BlockzillaHttp,
                RemoteModeArg::JsonRpc => RemoteGetBlockMode::SolanaJsonRpc,
            };
            Some(RemoteGetBlockResolver::new(url, get_block_token, mode)?)
        }
        None => None,
    };
    Ok(ChainedResolver::new(local, remote))
}

fn run_bench(entries: usize, batch_size: usize, anchor_bits: u8) -> Result<()> {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("blockzilla-get-tx-bench-{ts}"));
    struct Clean(PathBuf);
    impl Drop for Clean {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Clean(dir.clone());

    let mut cfg = TxIndexConfig::for_signatures(anchor_bits);
    cfg.max_l0_entries = (entries / 10).clamp(1_000, 100_000);
    let mut idx = SortedTxIndex::create(&dir, cfg)?;

    let rows: Vec<IndexEntry> = (0..entries)
        .map(|i| {
            let mut sig = [0u8; 64];
            sig[0..32].copy_from_slice(&solana_message_hash(&(i as u64).to_le_bytes()));
            sig[32..64].copy_from_slice(&solana_message_hash(
                &((i as u64) + 1_000_000_000).to_le_bytes(),
            ));
            IndexEntry::from_signature(&sig, 355_000_000 + (i / 2_000) as u32, (i % 2_000) as u16)
        })
        .collect();

    let build_start = Instant::now();
    for chunk in rows.chunks(batch_size) {
        idx.insert_batch(chunk)?;
    }
    idx.compact()?;
    let build_ms = build_start.elapsed().as_secs_f64() * 1000.0;
    drop(idx);

    let open_start = Instant::now();
    let reopened = SortedTxIndex::open(&dir, true)?;
    let reopen_verify_ms = open_start.elapsed().as_secs_f64() * 1000.0;
    let before = reopened.stats();

    let sample = entries.min(20_000);
    let mut latencies = Vec::with_capacity(sample);
    for (i, r) in rows.iter().enumerate() {
        let cands = if i < sample {
            let t0 = Instant::now();
            let c = reopened.locate_key64_candidates(r.key64)?;
            latencies.push(t0.elapsed().as_nanos());
            c
        } else {
            reopened.locate_key64_candidates(r.key64)?
        };
        if !cands.contains(&r.location()) {
            bail!("missing entry at {i}");
        }
    }
    let after = reopened.stats();

    let mut fp = 0usize;
    for i in entries..(entries + 100_000) {
        let mut sig = [0u8; 64];
        sig[0..32].copy_from_slice(&solana_message_hash(&(i as u64).to_le_bytes()));
        sig[32..64].copy_from_slice(&solana_message_hash(
            &((i as u64) + 2_000_000_000).to_le_bytes(),
        ));
        if !reopened.locate_signature_candidates(&sig)?.is_empty() {
            fp += 1;
        }
    }

    latencies.sort_unstable();
    let p50 = latencies[(latencies.len() * 50).div_ceil(100).saturating_sub(1)];
    let p95 = latencies[(latencies.len() * 95).div_ceil(100).saturating_sub(1)];

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "PASSED",
            "entries": entries,
            "anchor_bits": anchor_bits,
            "ram_bytes": before.total_ram_bytes,
            "ram_bits_per_key": before.resident_bits_per_key,
            "ssd_bytes": before.ssd_file_bytes,
            "ssd_bytes_per_key": (before.ssd_file_bytes as f64) / (entries as f64),
            "build_ms": build_ms,
            "ingest_keys_per_sec": (entries as f64) / (build_ms / 1000.0),
            "reopen_verify_ms": reopen_verify_ms,
            "avg_ssd_reads_per_member_lookup": ((after.ssd_reads - before.ssd_reads) as f64) / (entries as f64),
            "extra_boundary_reads": after.extra_boundary_reads - before.extra_boundary_reads,
            "warm_p50_ns": p50,
            "warm_p95_ns": p95,
            "negative_probes": 100_000,
            "negative_false_positives": fp,
        }))?
    );
    Ok(())
}

fn percentile_ns(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() * pct).div_ceil(100).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn run_bench_full_msg_index(
    full_msg_index: &Path,
    archive_root: &Path,
    queries: usize,
    verify_blocks: usize,
) -> Result<()> {
    let open_t0 = Instant::now();
    let reader = FullMsgIndexReader::open(full_msg_index)?;
    let open_ms = open_t0.elapsed().as_secs_f64() * 1000.0;
    let total_entries = reader.meta().total_entries;
    if total_entries == 0 {
        bail!("BZTX02 index has 0 entries");
    }

    let target_queries = queries.max(1).min(total_entries as usize);
    let per_part = target_queries.div_ceil(256).max(1);
    let mut samples: Vec<FullMsgEntry> = Vec::with_capacity(target_queries);
    for p in 0u8..=255 {
        let pe = reader.partition_entries(p);
        if pe == 0 {
            continue;
        }
        let step = (pe / per_part as u64).max(1);
        for (i, item) in reader.iter_partition(p)?.enumerate() {
            let entry = item?;
            if (i as u64).is_multiple_of(step) {
                samples.push(entry);
                if samples.len() >= target_queries {
                    break;
                }
            }
        }
        if samples.len() >= target_queries {
            break;
        }
    }

    let before = reader.stats();
    let mut locate_lat_ns = Vec::with_capacity(samples.len());
    let locate_t0 = Instant::now();
    for entry in &samples {
        let t0 = Instant::now();
        let found = reader.locate_exact(&entry.message_hash)?;
        locate_lat_ns.push(t0.elapsed().as_nanos() as u64);
        if !found.contains(&entry.location()) {
            bail!(
                "BZTX02 locate_exact missed {:?} at slot {} tx_index {}",
                format_txid_hex(&entry.message_hash),
                entry.slot,
                entry.tx_index
            );
        }
    }
    let locate_total_ms = locate_t0.elapsed().as_secs_f64() * 1000.0;
    let after = reader.stats();
    locate_lat_ns.sort_unstable();

    let sig_sample_n = samples.len().min(2_000);
    let mut sig_lat_ns = Vec::with_capacity(sig_sample_n);
    let mut fetched_sigs = Vec::with_capacity(sig_sample_n);
    let pool = SignatureArchivePool::new(archive_root, DEFAULT_SIG_FD_CACHE);
    let sig_t0 = Instant::now();
    for entry in &samples[..sig_sample_n] {
        let t0 = Instant::now();
        let hits = reader.get_signatures_with_pool(&pool, &entry.message_hash)?;
        let &(_, sig) = hits
            .iter()
            .find(|&&(loc, _)| loc == entry.location())
            .context("get_signatures_with_pool missed known entry")?;
        sig_lat_ns.push(t0.elapsed().as_nanos() as u64);
        fetched_sigs.push((*entry, sig));
    }
    let getsig_total_ms = sig_t0.elapsed().as_secs_f64() * 1000.0;
    sig_lat_ns.sort_unstable();

    let batch_hashes: Vec<[u8; 32]> = samples[..sig_sample_n]
        .iter()
        .map(|e| e.message_hash)
        .collect();
    let batch_t0 = Instant::now();
    for chunk in batch_hashes.chunks(100) {
        let _ = reader.get_signatures_batch_with_pool(&pool, chunk)?;
    }
    let batch_total_ms = batch_t0.elapsed().as_secs_f64() * 1000.0;

    // Parity verification against Compact V2 block payloads for up to `verify_blocks` entries
    // spread evenly across all sampled epochs.
    let mut parity_picks: Vec<(FullMsgEntry, [u8; 64])> = Vec::new();
    let mut seen_epochs: BTreeSet<u64> = BTreeSet::new();
    for &(entry, sig) in &fetched_sigs {
        if seen_epochs.insert(entry.epoch()) {
            parity_picks.push((entry, sig));
        }
    }
    let stride = (fetched_sigs.len() / verify_blocks.max(1)).max(1);
    for (idx, &(entry, sig)) in fetched_sigs.iter().enumerate() {
        if parity_picks.len() >= verify_blocks {
            break;
        }
        if idx.is_multiple_of(stride) && !parity_picks.iter().any(|(e, _)| *e == entry) {
            parity_picks.push((entry, sig));
        }
    }

    let mut local = LocalCompactV2Resolver::new();
    let mut loaded_epochs: BTreeSet<u64> = BTreeSet::new();
    for (entry, _) in &parity_picks {
        let ep = entry.epoch();
        if loaded_epochs.insert(ep) {
            local.add_epoch_archive(ep, archive_root.join(format!("epoch-{ep}")))?;
        }
    }
    let mut verified_blocks_ok = 0usize;
    for (entry, sig) in &parity_picks {
        let resolved = local
            .resolve_by_message_hash_with_sig_ordinal(
                u64::from(entry.slot),
                entry.tx_index,
                Some(entry.sig_ordinal),
                &entry.message_hash,
                GetTransactionOptions {
                    encoding: TransactionEncoding::Base64,
                    max_supported_transaction_version: Some(1),
                    hash_algo: reader.meta().hash_algo,
                },
            )?
            .with_context(|| {
                format!(
                    "Compact V2 parity resolve missing slot {} tx_index {} (epoch {})",
                    entry.slot,
                    entry.tx_index,
                    entry.epoch()
                )
            })?;
        if resolved.signature != *sig {
            bail!(
                "Signature mismatch at epoch {} slot {} tx_index {} sig_ordinal {}",
                entry.epoch(),
                entry.slot,
                entry.tx_index,
                entry.sig_ordinal
            );
        }
        if resolved.message_hash != Some(entry.message_hash) {
            bail!(
                "MessageHash mismatch at epoch {} slot {} tx_index {}",
                entry.epoch(),
                entry.slot,
                entry.tx_index
            );
        }
        verified_blocks_ok += 1;
    }

    let locate_reads = after.ssd_reads - before.ssd_reads;
    let locate_extra = after.extra_boundary_reads - before.extra_boundary_reads;
    let n_q = samples.len() as f64;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "status": "PASSED",
            "open_ms": open_ms,
            "meta": reader.meta(),
            "resident_anchor_mib": (after.resident_anchor_bytes as f64) / (1024.0 * 1024.0),
            "queries": samples.len(),
            "locate_qps": n_q / (locate_total_ms / 1000.0).max(1e-9),
            "locate_p50_us": percentile_ns(&locate_lat_ns, 50) as f64 / 1000.0,
            "locate_p95_us": percentile_ns(&locate_lat_ns, 95) as f64 / 1000.0,
            "locate_p99_us": percentile_ns(&locate_lat_ns, 99) as f64 / 1000.0,
            "avg_ssd_reads_per_query": (locate_reads as f64) / n_q,
            "extra_boundary_reads": locate_extra,
            "single_read_hit_pct": ((samples.len() as u64).saturating_sub(locate_extra) as f64 * 100.0) / n_q,
            "get_signature_queries": sig_sample_n,
            "get_signature_qps": (sig_sample_n as f64) / (getsig_total_ms / 1000.0).max(1e-9),
            "get_signature_p50_us": percentile_ns(&sig_lat_ns, 50) as f64 / 1000.0,
            "get_signature_p95_us": percentile_ns(&sig_lat_ns, 95) as f64 / 1000.0,
            "get_signature_p99_us": percentile_ns(&sig_lat_ns, 99) as f64 / 1000.0,
            "batch_100_queries": sig_sample_n,
            "batch_100_total_ms": batch_total_ms,
            "batch_100_qps": (sig_sample_n as f64) / (batch_total_ms / 1000.0).max(1e-9),
            "sig_archive": pool.stats(),
            "epochs_verified": loaded_epochs.into_iter().collect::<Vec<_>>(),
            "compact_v2_parity_verified": verified_blocks_ok,
        }))?
    );
    Ok(())
}

#[cfg(unix)]
fn read_exact_at_file(file: &File, dst: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(dst, offset)
}

#[cfg(not(unix))]
fn read_exact_at_file(_file: &File, _dst: &mut [u8], _offset: u64) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "positioned reads require Unix FileExt",
    ))
}

fn collect_duplicate_groups_from_iter(
    reader: &FullMsgIndexReader,
) -> Result<(Vec<DuplicateMsgHashGroup>, u64, u64, u64, u32)> {
    let mut groups = Vec::new();
    let mut cur_hash: Option<[u8; 32]> = None;
    let mut cur_locs: Vec<FullTxLocation> = Vec::new();
    let mut unique_hashes = 0u64;
    let mut dup_extra = 0u64;
    let mut max_locs = 0u32;

    let flush = |hash: [u8; 32],
                 locs: &mut Vec<FullTxLocation>,
                 unique_hashes: &mut u64,
                 dup_extra: &mut u64,
                 max_locs: &mut u32,
                 groups: &mut Vec<DuplicateMsgHashGroup>| {
        *unique_hashes += 1;
        let n = locs.len();
        *max_locs = (*max_locs).max(n as u32);
        if n > 1 {
            *dup_extra += (n - 1) as u64;
            groups.push(DuplicateMsgHashGroup {
                message_hash: format_txid_hex(&hash),
                count: n,
                locations: locs.clone(),
            });
        }
        locs.clear();
    };

    for item in reader.iter_all()? {
        let entry = item?;
        let loc = entry.location();
        match cur_hash {
            Some(h) if h == entry.message_hash => cur_locs.push(loc),
            Some(h) => {
                flush(
                    h,
                    &mut cur_locs,
                    &mut unique_hashes,
                    &mut dup_extra,
                    &mut max_locs,
                    &mut groups,
                );
                cur_hash = Some(entry.message_hash);
                cur_locs.push(loc);
            }
            None => {
                cur_hash = Some(entry.message_hash);
                cur_locs.push(loc);
            }
        }
    }
    if let Some(h) = cur_hash {
        flush(
            h,
            &mut cur_locs,
            &mut unique_hashes,
            &mut dup_extra,
            &mut max_locs,
            &mut groups,
        );
    }
    let dup_groups = groups.len() as u64;
    Ok((groups, unique_hashes, dup_groups, dup_extra, max_locs))
}

fn run_audit_full_msg_duplicates(
    full_msg_index: &Path,
    archive_root: &Path,
    sample_limit: usize,
) -> Result<()> {
    let reader = FullMsgIndexReader::open(full_msg_index)?;
    let meta = reader.meta();
    let total_entries = meta.total_entries;

    let dups_path = full_msg_index.join(DUPLICATES_FILE);
    let (groups, unique_hashes, dup_groups, dup_extra, max_locs) = if dups_path.exists() {
        let file = File::open(&dups_path)?;
        let mut loaded = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let g: DuplicateMsgHashGroup = serde_json::from_str(&line)?;
            loaded.push(g);
        }
        let extra: u64 = loaded
            .iter()
            .map(|g| g.count.saturating_sub(1) as u64)
            .sum();
        let max_l = loaded
            .iter()
            .map(|g| g.count as u32)
            .max()
            .unwrap_or(if total_entries > 0 { 1 } else { 0 });
        let uniq = if meta.unique_message_hashes > 0 {
            meta.unique_message_hashes
        } else {
            total_entries.saturating_sub(extra)
        };
        let dg = loaded.len() as u64;
        (
            loaded,
            uniq,
            dg,
            extra,
            max_l.max(meta.max_locations_per_message_hash),
        )
    } else {
        collect_duplicate_groups_from_iter(&reader)?
    };

    let mut sig_files: HashMap<u64, File> = HashMap::new();
    let mut groups_with_same_signature = 0u64;
    let mut groups_with_different_signatures = 0u64;
    let mut groups_same_slot = 0u64;
    let mut groups_same_epoch_diff_slot = 0u64;
    let mut groups_cross_epoch = 0u64;
    let mut epochs_with_duplicates: BTreeMap<u64, u64> = BTreeMap::new();
    let mut samples = Vec::new();

    for group in &groups {
        let mut distinct_sigs: HashSet<[u8; 64]> = HashSet::with_capacity(group.locations.len());
        let mut distinct_slots: HashSet<u32> = HashSet::with_capacity(group.locations.len());
        let mut distinct_epochs: HashSet<u64> = HashSet::with_capacity(group.locations.len());
        let collect_sample = samples.len() < sample_limit;
        let mut sample_locs = Vec::new();

        for &loc in &group.locations {
            let epoch = loc.epoch();
            distinct_slots.insert(loc.slot);
            distinct_epochs.insert(epoch);
            *epochs_with_duplicates.entry(epoch).or_insert(0) += 1;

            let f = if let Some(existing) = sig_files.get(&epoch) {
                existing
            } else {
                let p = archive_root
                    .join(format!("epoch-{epoch}"))
                    .join("signatures.bin");
                sig_files.insert(
                    epoch,
                    File::open(&p).with_context(|| format!("open {}", p.display()))?,
                );
                sig_files.get(&epoch).unwrap()
            };
            let mut sig = [0u8; 64];
            read_exact_at_file(f, &mut sig, loc.sig_byte_offset())?;
            distinct_sigs.insert(sig);

            if collect_sample {
                sample_locs.push(json!({
                    "epoch": epoch,
                    "slot": loc.slot,
                    "tx_index": loc.tx_index,
                    "sig_ordinal": loc.sig_ordinal,
                    "sig_byte_offset": loc.sig_byte_offset(),
                    "signature": format_signature_bs58(&sig),
                }));
            }
        }

        if distinct_sigs.len() <= 1 {
            groups_with_same_signature += 1;
        } else {
            groups_with_different_signatures += 1;
        }
        if distinct_slots.len() <= 1 {
            groups_same_slot += 1;
        } else if distinct_epochs.len() <= 1 {
            groups_same_epoch_diff_slot += 1;
        } else {
            groups_cross_epoch += 1;
        }

        if collect_sample {
            samples.push(json!({
                "message_hash": group.message_hash,
                "count": group.count,
                "distinct_signatures": distinct_sigs.len(),
                "locations": sample_locs,
            }));
        }
    }

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "total_entries": total_entries,
            "unique_message_hashes": unique_hashes,
            "duplicate_groups": dup_groups,
            "duplicate_extra_entries": dup_extra,
            "max_locations_per_hash": max_locs,
            "groups_with_same_signature": groups_with_same_signature,
            "groups_with_different_signatures": groups_with_different_signatures,
            "groups_same_slot": groups_same_slot,
            "groups_same_epoch_diff_slot": groups_same_epoch_diff_slot,
            "groups_cross_epoch": groups_cross_epoch,
            "epochs_with_duplicates": epochs_with_duplicates,
            "samples": samples,
        }))?
    );
    Ok(())
}

struct TailLiveConfig {
    archive_root: PathBuf,
    shred_root: PathBuf,
    delta_index_dir: PathBuf,
    live_index_dir: PathBuf,
    live_tail_path: PathBuf,
    spill_dir: PathBuf,
    delta_start_epoch: u64,
    live_start_epoch: u64,
    delta_anchor_bits: u8,
    live_anchor_bits: u8,
    workers: usize,
    finalize_workers: usize,
    compact_every_chunks: usize,
    poll_ms: u64,
    once: bool,
    hash_algo: MessageHashAlgo,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TailLiveState {
    live_epochs: BTreeSet<u64>,
    live_run_seq: u64,
    compacted_chunks: BTreeSet<String>,
    wal_chunks: BTreeSet<String>,
    compacted_max_slot: u32,
}

fn load_tail_live_state(path: &Path) -> Result<TailLiveState> {
    if !path.exists() {
        return Ok(TailLiveState::default());
    }
    let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

fn save_tail_live_state(path: &Path, state: &TailLiveState) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(state)?;
    fs::write(&tmp, &bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn list_sealed_archive_epochs(archive_root: &Path, min_epoch: u64) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    if !archive_root.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(archive_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(ep_str) = s.strip_prefix("epoch-") else {
            continue;
        };
        let Ok(ep) = ep_str.parse::<u64>() else {
            continue;
        };
        if ep < min_epoch {
            continue;
        }
        let dir = entry.path();
        if dir.join("archive-v2-blocks.zstd").is_file()
            && dir.join("archive-v2-blocks.index").is_file()
            && dir.join("signatures.bin").is_file()
        {
            out.push(ep);
        }
    }
    out.sort_unstable();
    Ok(out)
}

fn list_sealed_shred_chunks(
    shred_root: &Path,
    archive_root: &Path,
    min_epoch: u64,
    completed_delta_epochs: &BTreeSet<u64>,
) -> Result<Vec<(u64, String, PathBuf)>> {
    let mut out = Vec::new();
    if !shred_root.is_dir() {
        return Ok(out);
    }
    let mut epochs = Vec::new();
    for entry in fs::read_dir(shred_root)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(ep_str) = s.strip_prefix("epoch-") else {
            continue;
        };
        let Ok(ep) = ep_str.parse::<u64>() else {
            continue;
        };
        if ep < min_epoch
            || completed_delta_epochs.contains(&ep)
            || archive_root.join(format!("epoch-{ep}")).is_dir()
        {
            continue;
        }
        epochs.push((ep, entry.path()));
    }
    epochs.sort_unstable_by_key(|(ep, _)| *ep);
    for (ep, ep_dir) in epochs {
        let mut chunks = Vec::new();
        for centry in fs::read_dir(&ep_dir)? {
            let centry = centry?;
            let cname = centry.file_name();
            let Some(cs) = cname.to_str() else { continue };
            if !cs.starts_with("chunk-") {
                continue;
            }
            let cdir = centry.path();
            if cdir.join("archive-v2-generation.json").is_file()
                && cdir.join("chunk-audit.json").is_file()
                && cdir.join("archive-v2-blocks.zstd").is_file()
                && cdir.join("signatures.bin").is_file()
            {
                chunks.push((cs.to_owned(), cdir));
            }
        }
        chunks.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        for (cs, cdir) in chunks {
            out.push((ep, format!("epoch-{ep}/{cs}"), cdir));
        }
    }
    Ok(out)
}

fn reset_live_index_dir(live_index_dir: &Path) -> Result<()> {
    for sub in ["stage1", "l2"] {
        let p = live_index_dir.join(sub);
        if p.exists() {
            fs::remove_dir_all(&p)?;
        }
    }
    for file in ["meta.json", DUPLICATES_FILE] {
        let p = live_index_dir.join(file);
        if p.exists() {
            fs::remove_file(&p)?;
        }
    }
    Ok(())
}

fn run_tail_live(cfg: TailLiveConfig) -> Result<()> {
    fs::create_dir_all(&cfg.delta_index_dir)?;
    fs::create_dir_all(&cfg.live_index_dir)?;
    fs::create_dir_all(&cfg.spill_dir)?;
    let delta_spill = cfg.spill_dir.join("delta");
    let live_spill = cfg.spill_dir.join("live");
    fs::create_dir_all(&delta_spill)?;
    fs::create_dir_all(&live_spill)?;

    let state_path = cfg.live_index_dir.join("tail-live-state.json");
    let mut state = load_tail_live_state(&state_path)?;
    let live_tail = LiveSignatureStore::open_or_create(&cfg.live_tail_path, false)?;

    eprintln!(
        "tail-live started: hash_algo={} archive_root={} shred_root={} delta_dir={} live_dir={} live_wal={} delta_start_epoch={}",
        cfg.hash_algo,
        cfg.archive_root.display(),
        cfg.shred_root.display(),
        cfg.delta_index_dir.display(),
        cfg.live_index_dir.display(),
        cfg.live_tail_path.display(),
        cfg.delta_start_epoch
    );

    loop {
        // --- Phase A: incrementally index any newly sealed epochs >= delta_start_epoch ---
        let sealed_epochs = list_sealed_archive_epochs(&cfg.archive_root, cfg.delta_start_epoch)?;
        let completed_delta: BTreeSet<u64> = {
            let mut delta_s1 = FullMsgStage1Writer::open_or_create_with_algo(
                &cfg.delta_index_dir,
                Some(delta_spill.clone()),
                4_000_000,
                false,
                cfg.hash_algo,
            )?;
            let mut newly_indexed = Vec::new();
            for &ep in &sealed_epochs {
                if delta_s1.is_epoch_completed(ep) {
                    continue;
                }
                let ep_dir = cfg.archive_root.join(format!("epoch-{ep}"));
                eprintln!("tail-live: indexing sealed epoch {ep} into delta BZTX02...");
                let opts = NasIndexOptions {
                    epoch_dir: ep_dir,
                    epoch: ep,
                    start_row: 0,
                    max_blocks: None,
                    workers: cfg.workers,
                    ed25519_batch_size: 4096,
                    verify_all_ed25519: false,
                    drop_cache_behind: true,
                    prewarm_registry: true,
                    compressed_batch_mb: 16,
                    anchor_bits: cfg.delta_anchor_bits,
                    sync: false,
                    hash_algo: cfg.hash_algo,
                    mode: NasOutputMode::FullMsgIndex,
                    id_map_out: None,
                    hash_sidecar_out: None,
                    msg_index_dir: None,
                    full_msg_index_dir: Some(cfg.delta_index_dir.clone()),
                    spill_dir: Some(delta_spill.clone()),
                    stage1_buffer_entries: 4_000_000,
                };
                let rep = run_nas_epoch_indexer_with_stage1(&opts, Some(&mut delta_s1))?;
                eprintln!(
                    "tail-live: delta stage1 epoch={} blks={} txs={} ({:.0} tx/s, {:.1}s)",
                    ep,
                    rep.blocks,
                    rep.transactions,
                    rep.tx_per_sec,
                    rep.elapsed_ms / 1000.0
                );
                newly_indexed.push(ep);
            }
            let done_set: BTreeSet<u64> = delta_s1.completed_epochs().iter().copied().collect();
            drop(delta_s1);

            if !newly_indexed.is_empty()
                || (!done_set.is_empty() && !cfg.delta_index_dir.join("meta.json").exists())
            {
                let t0 = Instant::now();
                let meta = finalize_full_msg_index_with_algo(
                    &cfg.delta_index_dir,
                    Some(&delta_spill),
                    cfg.delta_anchor_bits,
                    cfg.finalize_workers,
                    true, // keep_stage1 so future sealed epochs append incrementally
                    false,
                    Some(cfg.hash_algo),
                )?;
                eprintln!(
                    "tail-live: delta BZTX02 finalized ({} epochs, {} entries, {:.2} GB, {:.1}s)",
                    done_set.len(),
                    meta.total_entries,
                    meta.total_file_bytes as f64 / 1e9,
                    t0.elapsed().as_secs_f64()
                );

                // Graduate any live epoch that has now landed in delta.
                let graduated: Vec<u64> = state
                    .live_epochs
                    .iter()
                    .copied()
                    .filter(|ep| done_set.contains(ep))
                    .collect();
                if !graduated.is_empty() {
                    let max_grad = *graduated.iter().max().unwrap();
                    let prune_slot = ((max_grad + 1) * 432_000 - 1).min(u64::from(u32::MAX)) as u32;
                    let pruned = live_tail.prune_slots_up_to(prune_slot)?;
                    for ep in &graduated {
                        state.live_epochs.remove(ep);
                    }
                    // If all previously tracked live epochs graduated, reset live_index_dir cleanly.
                    if state.live_epochs.is_empty() {
                        reset_live_index_dir(&cfg.live_index_dir)?;
                        state.live_run_seq = 0;
                        state.compacted_chunks.clear();
                        state.wal_chunks.clear();
                        state.compacted_max_slot = 0;
                    }
                    save_tail_live_state(&state_path, &state)?;
                    eprintln!(
                        "tail-live: graduated live epochs {:?} into delta (pruned {} WAL entries)",
                        graduated, pruned
                    );
                }
            }
            done_set
        };

        // --- Phase B: tail live 128-slot shred-compact-v2 chunks for unarchived epochs ---
        let live_chunks = list_sealed_shred_chunks(
            &cfg.shred_root,
            &cfg.archive_root,
            cfg.live_start_epoch,
            &completed_delta,
        )?;
        let pending_compact: Vec<(u64, String, PathBuf)> = live_chunks
            .iter()
            .filter(|(_, key, _)| !state.compacted_chunks.contains(key))
            .cloned()
            .collect();

        if pending_compact.len() >= cfg.compact_every_chunks
            || (cfg.once && !pending_compact.is_empty())
        {
            let batch_size = if cfg.once {
                pending_compact.len()
            } else {
                cfg.compact_every_chunks
            };
            let mut offset = 0usize;
            while offset < pending_compact.len() {
                let rem = pending_compact.len() - offset;
                if !cfg.once && rem < cfg.compact_every_chunks {
                    break;
                }
                let take = rem.min(batch_size);
                let slice = &pending_compact[offset..offset + take];
                let t0 = Instant::now();
                let mut live_s1 = FullMsgStage1Writer::open_or_create_with_algo(
                    &cfg.live_index_dir,
                    Some(live_spill.clone()),
                    2_000_000,
                    false,
                    cfg.hash_algo,
                )?;
                let run_id = state.live_run_seq + 1;
                live_s1.begin_epoch(run_id)?;
                let mut batch_txs = 0u64;
                let mut batch_max_slot = state.compacted_max_slot;
                let mut full_buf: Vec<FullMsgEntry> = Vec::with_capacity(65_536);
                for (ep, _key, cdir) in slice {
                    let (entries, cmax_slot) =
                        extract_shred_chunk_live_entries_with_algo(cdir, *ep, cfg.hash_algo)?;
                    batch_max_slot = batch_max_slot.max(cmax_slot);
                    full_buf.clear();
                    full_buf.reserve(entries.len());
                    for e in &entries {
                        full_buf.push(FullMsgEntry {
                            message_hash: e.message_hash,
                            slot: e.location.slot,
                            tx_index: e.location.tx_index,
                            sig_ordinal: e.location.sig_ordinal,
                        });
                    }
                    batch_txs += full_buf.len() as u64;
                    live_s1.push_batch(&full_buf)?;
                }
                live_s1.finish_epoch(run_id)?;
                drop(live_s1);

                let meta = finalize_full_msg_index_with_algo(
                    &cfg.live_index_dir,
                    Some(&live_spill),
                    cfg.live_anchor_bits,
                    cfg.finalize_workers,
                    true, // keep_stage1 for incremental live compactions within the epoch
                    false,
                    Some(cfg.hash_algo),
                )?;
                state.live_run_seq = run_id;
                state.compacted_max_slot = batch_max_slot;
                for (ep, key, _) in slice {
                    state.live_epochs.insert(*ep);
                    state.compacted_chunks.insert(key.clone());
                    state.wal_chunks.remove(key);
                }
                let pruned = live_tail.prune_slots_up_to(batch_max_slot)?;
                save_tail_live_state(&state_path, &state)?;
                eprintln!(
                    "tail-live: compacted {} live chunks ({} txs, max_slot={}) -> live BZTX02 ({} total entries, {:.2} GB, pruned {} WAL, {:.1}s)",
                    slice.len(),
                    batch_txs,
                    batch_max_slot,
                    meta.total_entries,
                    meta.total_file_bytes as f64 / 1e9,
                    pruned,
                    t0.elapsed().as_secs_f64()
                );
                offset += take;
            }
        }

        // Ingest remaining uncompacted chunks into hot BZLV01 WAL for sub-minute freshness.
        let pending_wal: Vec<(u64, String, PathBuf)> = live_chunks
            .into_iter()
            .filter(|(_, key, _)| {
                !state.compacted_chunks.contains(key) && !state.wal_chunks.contains(key)
            })
            .collect();
        for (ep, key, cdir) in pending_wal {
            let t0 = Instant::now();
            let (entries, cmax_slot) =
                extract_shred_chunk_live_entries_with_algo(&cdir, ep, cfg.hash_algo)?;
            let inserted = live_tail.insert_batch(&entries)?;
            state.live_epochs.insert(ep);
            state.wal_chunks.insert(key.clone());
            save_tail_live_state(&state_path, &state)?;
            eprintln!(
                "tail-live: WAL chunk {} ({} txs, max_slot={}, wal_entries={}, {:.0} ms)",
                key,
                inserted,
                cmax_slot,
                live_tail.stats().entries,
                t0.elapsed().as_secs_f64() * 1000.0
            );
        }

        if cfg.once {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "status": "OK",
                    "delta_epochs": completed_delta,
                    "live_epochs": state.live_epochs,
                    "compacted_chunks": state.compacted_chunks.len(),
                    "wal_chunks": state.wal_chunks.len(),
                    "compacted_max_slot": state.compacted_max_slot,
                    "live_tail": live_tail.stats(),
                }))?
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(cfg.poll_ms));
    }
    Ok(())
}
