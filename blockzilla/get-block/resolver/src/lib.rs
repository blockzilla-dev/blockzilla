//! A read-only ID broker. No block-resolution result cache is used.
pub mod cache;
pub mod catalog;
pub mod chunk_archive;
pub mod direct;
pub mod http;
pub mod ledger_compact;
pub mod native_archive;
pub mod recent;
pub mod slot_refs;
pub mod tls;

use anyhow::Result;
use blockzilla_archive_v2::{ArchiveV3Frame0Header, ArchiveV3Frame0V6, V6BlockContext};
use blockzilla_get_block::foundation_protocol::{PendingLocatorV1, ResolveRequestV1};
use blockzilla_get_block::slot_resolution::ResolutionV1;
use blockzilla_get_block::v3_resolution::AnyV3SlotResolution;

pub struct Resolved {
    pub resolution: ResolutionV1,
    pub pread_calls: u64,
    pub pread_bytes: u64,
}

pub struct ResolvedV3 {
    pub resolution: AnyV3SlotResolution,
    pub pread_calls: u64,
    pub pread_bytes: u64,
}

/// Pre-encoded single-buffer `BZV3RES1`/`BZV3RES2` wire bytes + `locator_bytes` produced directly
/// by the catalog with zero intermediate `Vec<[u8; 32]>` copies.
pub struct ResolvedV3Wire {
    pub body: Vec<u8>,
    pub locator_bytes: Vec<u8>,
    pub pread_calls: u64,
    pub pread_bytes: u64,
    /// Non-zero (e.g. `65_536`) when hot-prefix pubkeys `1..=prefix_limit` were elided.
    pub prefix_limit: u32,
}

/// Pre-encoded `BZR2` batch wire payload produced by `GET /v1/block-range/{start}/{count}`.
pub struct ResolvedV3RangeWire {
    pub body: Vec<u8>,
    pub next_slot: u64,
    pub entry_count: u32,
    pub pread_calls: u64,
    pub pread_bytes: u64,
    pub prefix_limit: u32,
}

pub enum Frame0Payload {
    Legacy(ArchiveV3Frame0Header),
    V6 {
        frame0: ArchiveV3Frame0V6,
        ctx: V6BlockContext,
        f1a_len: u32,
        f2_len: u32,
        f1b_len: u32,
        f3_len: u32,
        c_len: u32,
        vote_sig_count: u32,
        incomplete_metadata: bool,
    },
}

pub struct Frame0Read {
    pub payload: Frame0Payload,
    pub compressed_len: u32,
    pub uncompressed_len: u32,
    pub frame0_compressed_len: u32,
    pub frame0_uncompressed_len: usize,
    pub blockhash: [u8; 32],
    pub previous_blockhash: [u8; 32],
    pub first_signature_ordinal: u64,
    pub signature_count: u32,
    /// Absolute byte offset of inline raw signatures inside `blocks.zstd` / `blocks-NNN.zstd` (`BZSLOF3!`), else `None`.
    pub inline_signatures_offset: Option<u64>,
    /// True when the epoch stores blocks under short name `blocks.zstd`.
    pub blocks_short_name: bool,
    /// Optional `4 GiB` single-part shard index (`blocks-NNN.zstd`) for sharded `BZSLOF3!` epochs.
    pub shard_id: Option<u16>,
}

/// Separate the immutable file catalog from HTTP and cache tests.
pub trait ResolutionCatalog: Send + Sync + 'static {
    fn source_prefix(&self) -> &str;
    fn generation(&self) -> &str;
    fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>>;
    /// Distinguish an unmirrored epoch from a skipped slot in a loaded epoch.
    fn has_epoch(&self, _epoch: u64) -> bool {
        false
    }
    /// Read the admitted archived block hash without reading its payload.
    fn archived_blockhash(&self, _slot: u64) -> Result<Option<[u8; 32]>> {
        Ok(None)
    }
    /// Whether an epoch has an admitted `registry.mphf` reverse pubkey index.
    fn has_pubkey_index(&self, _epoch: u64) -> bool {
        false
    }
    /// Exact O(1) pubkey -> 1-based epoch registry ID lookup (verified against `registry.bin`).
    fn lookup_pubkey_id(&self, _epoch: u64, _key: &[u8; 32]) -> Result<Option<u32>> {
        Ok(None)
    }
    fn resolve(&self, request: &ResolveRequestV1) -> Result<Resolved>;
    /// Whether this slot's epoch has a local `frame0` or `slot-refs` sidecar allowing
    /// `GET /v1/block/{slot}` to return a complete resolution directly in 1 RTT.
    fn has_slot_refs(&self, _slot: u64) -> bool {
        false
    }
    /// Whether this slot's epoch has a local `BZF001` V3 `frame0.{index,zstd}` sidecar.
    fn has_frame0(&self, _slot: u64) -> bool {
        false
    }
    /// Telemetry label for direct 1-RTT resolution (`"FRAME0"` vs `"SLOT_REFS"`).
    fn direct_cache_label(&self, slot: u64) -> &'static str {
        if self.has_frame0(slot) {
            "FRAME0"
        } else {
            "SLOT_REFS"
        }
    }
    /// Resolve all block-local pubkeys, blockhashes, and vote hashes directly from the
    /// epoch's `frame0` or `slot-refs` sidecar + `mmap` registries in a single lookup.
    fn resolve_slot_direct(&self, _slot: u64) -> Result<Option<Resolved>> {
        Ok(None)
    }
    /// Resolve into the V3-native packed `BZV3RES1` or `BZV3RES2` format directly from `frame0` + `mmap`.
    fn resolve_v3_slot_direct(&self, _slot: u64) -> Result<Option<ResolvedV3>> {
        Ok(None)
    }
    /// Resolve into `BZV3RES2` (on `BZSLOF3! v4` epochs) with optional `votes=false` / `rewards=false` filtering.
    fn resolve_v3_slot_direct_with_options(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
    ) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct_with_options_ex(slot, include_votes, include_rewards, false)
    }
    /// Extended `BZV3RES2` resolver supporting `consensus_only` (zero pubkey/blockhash lookups).
    fn resolve_v3_slot_direct_with_options_ex(
        &self,
        slot: u64,
        _include_votes: bool,
        _include_rewards: bool,
        _consensus_only: bool,
    ) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct(slot)
    }
    /// Single-buffer zero-copy wire encoder for `GET /v1/block/{slot}` (`BZV3RES2` / `BZV3RES1`).
    fn resolve_v3_slot_direct_wire_ex(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
    ) -> Result<Option<ResolvedV3Wire>> {
        self.resolve_v3_slot_direct_wire_with_prefix(
            slot,
            include_votes,
            include_rewards,
            consensus_only,
            0,
        )
    }
    /// Single-buffer zero-copy wire encoder with optional 65k hot-prefix pubkey elision.
    fn resolve_v3_slot_direct_wire_with_prefix(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
        _prefix_limit: u32,
    ) -> Result<Option<ResolvedV3Wire>> {
        let Some(resolved) = self.resolve_v3_slot_direct_with_options_ex(
            slot,
            include_votes,
            include_rewards,
            consensus_only,
        )?
        else {
            return Ok(None);
        };
        let locator_bytes = resolved
            .resolution
            .locator()
            .wincode_bytes()
            .map_err(|e| anyhow::anyhow!("encode v3 locator: {e}"))?;
        let body = match &resolved.resolution {
            AnyV3SlotResolution::V1(r) => r
                .encode_with_locator_bytes(&locator_bytes)
                .map_err(|e| anyhow::anyhow!("encode BZV3RES1: {e}"))?,
            AnyV3SlotResolution::V2(r) => r
                .encode_with_locator_bytes(&locator_bytes)
                .map_err(|e| anyhow::anyhow!("encode BZV3RES2: {e}"))?,
        };
        Ok(Some(ResolvedV3Wire {
            body,
            locator_bytes,
            pread_calls: resolved.pread_calls,
            pread_bytes: resolved.pread_bytes,
            prefix_limit: 0,
        }))
    }
    /// True when the slot's epoch tables and `frame0.zstd` are pinned in 2 MiB HugePage RAM
    /// (zero disk I/O guaranteed, safe to execute inline without `spawn_blocking` hop).
    fn is_v3_slot_ram_pinned(&self, _slot: u64) -> bool {
        false
    }
    /// Resolve `1..=64` consecutive slots (bounded to one epoch, one shard, and 32 MiB R2 span)
    /// into a single `BZR2` wire payload for `GET /v1/block-range/{start}/{count}`.
    fn resolve_v3_slot_range_wire(
        &self,
        _start_slot: u64,
        _count: u32,
        _include_votes: bool,
        _include_rewards: bool,
        _consensus_only: bool,
        _prefix_limit: u32,
    ) -> Result<Option<ResolvedV3RangeWire>> {
        Ok(None)
    }
    /// Zero-R2 direct read of V3 Frame 0 + blockhash/previousBlockhash from `mmap`ped `frame0.{index,zstd}`.
    fn read_frame0_direct(&self, _slot: u64) -> Result<Option<Frame0Read>> {
        Ok(None)
    }
    /// Batch-resolve arbitrary `(pubkey_ids, blockhash_ids, vote_ids)` directly from the
    /// epoch's `mmap`ped registries into a raw binary `BZIR` payload.
    fn resolve_ids_batch(
        &self,
        _epoch: u64,
        _pubkey_ids: &[u32],
        _blockhash_ids: &[i32],
        _vote_ids: &[u32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    /// Read the 256-row `archive-v2-blocks.index` page covering `slot` directly from
    /// `mmap` into a raw binary `BZIP` v1 payload (`< 1 µs`, zero syscalls).
    fn read_index_page(&self, _slot: u64) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

impl ResolutionCatalog for catalog::Catalog {
    fn source_prefix(&self) -> &str {
        self.source_prefix()
    }
    fn generation(&self) -> &str {
        self.generation()
    }
    fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>> {
        self.pending(slot)
    }
    fn has_epoch(&self, epoch: u64) -> bool {
        self.has_epoch(epoch)
    }
    fn archived_blockhash(&self, slot: u64) -> Result<Option<[u8; 32]>> {
        self.archived_blockhash(slot)
    }
    fn has_pubkey_index(&self, epoch: u64) -> bool {
        self.has_pubkey_index(epoch)
    }
    fn lookup_pubkey_id(&self, epoch: u64, key: &[u8; 32]) -> Result<Option<u32>> {
        self.lookup_pubkey_id(epoch, key)
    }
    fn resolve(&self, request: &ResolveRequestV1) -> Result<Resolved> {
        self.resolve(request)
    }
    fn has_slot_refs(&self, slot: u64) -> bool {
        self.has_slot_refs(slot)
    }
    fn has_frame0(&self, slot: u64) -> bool {
        self.has_frame0(slot)
    }
    fn resolve_slot_direct(&self, slot: u64) -> Result<Option<Resolved>> {
        self.resolve_slot_direct(slot)
    }
    fn resolve_v3_slot_direct(&self, slot: u64) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct(slot)
    }
    fn resolve_v3_slot_direct_with_options(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
    ) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct_with_options_ex(slot, include_votes, include_rewards, false)
    }
    fn resolve_v3_slot_direct_with_options_ex(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
    ) -> Result<Option<ResolvedV3>> {
        self.resolve_v3_slot_direct_with_options_ex(
            slot,
            include_votes,
            include_rewards,
            consensus_only,
        )
    }
    fn resolve_v3_slot_direct_wire_with_prefix(
        &self,
        slot: u64,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
        prefix_limit: u32,
    ) -> Result<Option<ResolvedV3Wire>> {
        self.resolve_v3_slot_direct_wire_with_prefix(
            slot,
            include_votes,
            include_rewards,
            consensus_only,
            prefix_limit,
        )
    }
    fn is_v3_slot_ram_pinned(&self, slot: u64) -> bool {
        self.is_v3_slot_ram_pinned(slot)
    }
    fn resolve_v3_slot_range_wire(
        &self,
        start_slot: u64,
        count: u32,
        include_votes: bool,
        include_rewards: bool,
        consensus_only: bool,
        prefix_limit: u32,
    ) -> Result<Option<ResolvedV3RangeWire>> {
        self.resolve_v3_slot_range_wire(
            start_slot,
            count,
            include_votes,
            include_rewards,
            consensus_only,
            prefix_limit,
        )
    }
    fn read_frame0_direct(&self, slot: u64) -> Result<Option<Frame0Read>> {
        self.read_frame0_direct(slot)
    }
    fn resolve_ids_batch(
        &self,
        epoch: u64,
        pubkey_ids: &[u32],
        blockhash_ids: &[i32],
        vote_ids: &[u32],
    ) -> Result<Option<Vec<u8>>> {
        self.resolve_ids_batch(epoch, pubkey_ids, blockhash_ids, vote_ids)
    }
    fn read_index_page(&self, slot: u64) -> Result<Option<Vec<u8>>> {
        self.read_index_page(slot)
    }
}
