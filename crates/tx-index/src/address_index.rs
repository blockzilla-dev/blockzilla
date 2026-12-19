//! Native filesystem-backed `AddressTxStore` implementations (`MemoryAddressTxStore` and
//! `AddressTxShardReader`) sharing the exact `wasm32`-clean `BZAX01` planner, decoder, and
//! k-way merge-dedup engine from `tx-locator-wire`.

use std::{
    collections::{HashMap, HashSet},
    fs::File,
    hash::{BuildHasher, Hasher},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};
use tx_locator_wire::{
    ADDRESS_SHARD_MAGIC, AccountTxPosting, AddressIndexStats, AddressTxPageV1, BZAX_FOOTER_LEN,
    DEFAULT_SKIP_BLOCK_SLOTS, GetTransactionsForAddressRequestV1, OrientedAccountStream,
    PdaScopeV1, Pubkey32, RegisteredPda, RelatedAccountMeta, ShardAccountEntry, ShardDirectoryV1,
    ShardSkipBlock, TxLocator, WIRE_VERSION_V1, append_decoded_block_postings_slice,
    decode_bzax_skip_block_into, encode_wincode_into, merge_stream_slices_into_page,
    parse_bzax_directory, parse_bzax_footer, parse_request_bounds, plan_bzax_reads,
    validate_bzax_header_magic,
};

/// Fast keyed hasher specialized for 32-byte cryptographic Solana pubkeys (seeded once per map
/// from `RandomState`, ~5× faster than SipHash-1-3 on 32B keys with zero extra crates).
#[derive(Debug, Clone)]
struct PubkeyBuildHasher {
    seed: u64,
}

impl Default for PubkeyBuildHasher {
    fn default() -> Self {
        let rs = std::collections::hash_map::RandomState::new();
        let mut h = rs.build_hasher();
        h.write_u64(0x9e37_79b9_7f4a_7c15);
        Self { seed: h.finish() }
    }
}

struct PubkeyHasher {
    state: u64,
}

impl Hasher for PubkeyHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        if bytes.len() == 32 {
            let a = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
            let b = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
            let x = (a ^ self.state).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let y = (b ^ x).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            self.state = y ^ (y >> 31);
        } else {
            let mut h = self.state;
            for &byte in bytes {
                h = (h ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
            }
            self.state = h;
        }
    }
}

impl BuildHasher for PubkeyBuildHasher {
    type Hasher = PubkeyHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        PubkeyHasher { state: self.seed }
    }
}

type PubkeyMap<V> = HashMap<Pubkey32, V, PubkeyBuildHasher>;

/// Read interface for serving `getTransactionsForAddress`.
pub trait AddressTxStore: Send + Sync {
    fn query_address_page(
        &self,
        req: &GetTransactionsForAddressRequestV1,
    ) -> io::Result<AddressTxPageV1>;

    fn related_accounts_for_wallet(&self, wallet: &Pubkey32) -> io::Result<Vec<RegisteredPda>>;

    fn stats(&self) -> AddressIndexStats;

    fn detailed_stats(&self) -> Option<serde_json::Value> {
        None
    }
}

/// Compact 16-byte posting stored in a contiguous sorted `Vec` (half the size of
/// `(TxLocator, bool, Option<i64>)` and zero BTree node heap allocations).
///
/// Packs `(Option<i64> block_time, bool err)` into one `i64`:
/// - `i64::MIN`     => `(None, false)`
/// - `i64::MIN + 1` => `(None, true)`
/// - any other `v`  => `(Some(v >> 1), (v & 1) != 0)` (lossless for timestamps within ±4.6e18 s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CompactPosting {
    locator: TxLocator,
    bt_err: i64,
}

impl CompactPosting {
    const NONE_OK: i64 = i64::MIN;
    const NONE_ERR: i64 = i64::MIN + 1;

    #[inline(always)]
    fn new(locator: TxLocator, err: bool, block_time: Option<i64>) -> Self {
        let bt_err = match block_time {
            None => {
                if err {
                    Self::NONE_ERR
                } else {
                    Self::NONE_OK
                }
            }
            Some(bt) => (bt << 1) | i64::from(err),
        };
        Self { locator, bt_err }
    }

    #[inline(always)]
    fn err(self) -> bool {
        (self.bt_err & 1) != 0
    }

    #[inline(always)]
    fn block_time(self) -> Option<i64> {
        if self.bt_err == Self::NONE_OK || self.bt_err == Self::NONE_ERR {
            None
        } else {
            Some(self.bt_err >> 1)
        }
    }
}

/// In-memory address + wallet-PDA posting store backed by contiguous 16-byte sorted posting arrays
/// with O(1) monotonic append and direct flush to immutable `BZAX01` shards.
#[derive(Debug, Default)]
pub struct MemoryAddressTxStore {
    postings: PubkeyMap<Vec<CompactPosting>>,
    wallet_pdas: PubkeyMap<Vec<RegisteredPda>>,
    total_postings: u64,
}

impl MemoryAddressTxStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or expand a wallet -> PDA/ATA link (automatically merges `[first_slot, last_slot]`).
    pub fn register_pda(&mut self, reg: RegisteredPda) {
        let list = self.wallet_pdas.entry(reg.wallet).or_default();
        if let Some(existing) = list.iter_mut().find(|r| r.pda == reg.pda) {
            existing.first_slot = existing.first_slot.min(reg.first_slot);
            existing.last_slot = existing.last_slot.max(reg.last_slot);
            if existing.owner_program == [0u8; 32] {
                existing.owner_program = reg.owner_program;
            }
            if existing.relation_kind == 0 {
                existing.relation_kind = reg.relation_kind;
            }
        } else {
            list.push(reg);
        }
    }

    /// Record a transaction touching `accounts`: O(1) append fast path for monotonic ingestion,
    /// O(1) duplicate suppression within a tx, zero BTree nodes, zero per-tx `HashSet`.
    pub fn ingest_tx(
        &mut self,
        locator: TxLocator,
        err: bool,
        block_time: Option<i64>,
        accounts: &[Pubkey32],
    ) {
        let posting = CompactPosting::new(locator, err, block_time);
        for &acct in accounts {
            let list = self.postings.entry(acct).or_default();
            match list.last_mut() {
                None => {
                    list.push(posting);
                    self.total_postings += 1;
                }
                Some(last) if last.locator < locator => {
                    list.push(posting);
                    self.total_postings += 1;
                }
                Some(last) if last.locator == locator => {
                    *last = posting;
                }
                Some(_) => match list.binary_search_by_key(&locator, |p| p.locator) {
                    Ok(idx) => list[idx] = posting,
                    Err(idx) => {
                        list.insert(idx, posting);
                        self.total_postings += 1;
                    }
                },
            }
        }
    }

    fn collect_account_stream(
        &self,
        acct: &Pubkey32,
        descending: bool,
        cursor: Option<TxLocator>,
        until_cursor: Option<TxLocator>,
        max_slots: usize,
    ) -> Vec<AccountTxPosting> {
        let Some(list) = self.postings.get(acct) else {
            return Vec::new();
        };
        let (lo_excl, hi_excl) = if descending {
            (until_cursor, cursor)
        } else {
            (cursor, until_cursor)
        };
        let start = match lo_excl {
            Some(l) => list.partition_point(|p| p.locator <= l),
            None => 0,
        };
        let end = match hi_excl {
            Some(h) => list.partition_point(|p| p.locator < h),
            None => list.len(),
        };
        if start >= end {
            return Vec::new();
        }
        let slice = &list[start..end];
        let mut out = Vec::with_capacity(slice.len().min(max_slots.saturating_mul(2).max(8)));
        let mut distinct_slots = 0usize;
        let mut last_slot: Option<u64> = None;

        if descending {
            for &p in slice.iter().rev() {
                if last_slot != Some(p.locator.slot()) {
                    if distinct_slots > max_slots {
                        break;
                    }
                    distinct_slots += 1;
                    last_slot = Some(p.locator.slot());
                }
                out.push(AccountTxPosting {
                    locator: p.locator,
                    err: p.err(),
                    block_time: p.block_time(),
                });
            }
        } else {
            for &p in slice {
                if last_slot != Some(p.locator.slot()) {
                    if distinct_slots > max_slots {
                        break;
                    }
                    distinct_slots += 1;
                    last_slot = Some(p.locator.slot());
                }
                out.push(AccountTxPosting {
                    locator: p.locator,
                    err: p.err(),
                    block_time: p.block_time(),
                });
            }
        }
        out
    }

    /// Flush this in-memory store into an immutable, compact `BZAX01` on-disk `wincode` shard
    /// with 256-slot skip blocks and the wallet->PDA interval registry.
    pub fn write_shard(&self, path: impl AsRef<Path>) -> io::Result<AddressIndexStats> {
        write_address_shard(
            path,
            &self.postings,
            &self.wallet_pdas,
            DEFAULT_SKIP_BLOCK_SLOTS,
        )
    }
}

impl AddressTxStore for MemoryAddressTxStore {
    fn query_address_page(
        &self,
        req: &GetTransactionsForAddressRequestV1,
    ) -> io::Result<AddressTxPageV1> {
        let bounds = parse_request_bounds(req)?;
        let include_related = !matches!(req.pda_scope, PdaScopeV1::None);

        let mut streams: Vec<OrientedAccountStream> = Vec::with_capacity(16);
        streams.push(OrientedAccountStream {
            related_meta: None,
            items: self.collect_account_stream(
                &req.pubkey,
                bounds.descending,
                bounds.cursor,
                bounds.until_cursor,
                bounds.max_slots,
            ),
        });

        match &req.pda_scope {
            PdaScopeV1::None => {}
            PdaScopeV1::All => {
                if let Some(pdas) = self.wallet_pdas.get(&req.pubkey) {
                    for pda in pdas {
                        if pda.pda == req.pubkey
                            || !pda.intersects_cursor_window(
                                bounds.descending,
                                bounds.cursor,
                                bounds.until_cursor,
                            )
                        {
                            continue;
                        }
                        let items = self.collect_account_stream(
                            &pda.pda,
                            bounds.descending,
                            bounds.cursor,
                            bounds.until_cursor,
                            bounds.max_slots,
                        );
                        if !items.is_empty() {
                            streams.push(OrientedAccountStream {
                                related_meta: Some(pda.to_meta()),
                                items,
                            });
                        }
                    }
                }
            }
            PdaScopeV1::ByPrograms(progs) => {
                let prog_set: HashSet<Pubkey32> = progs.iter().copied().collect();
                if let Some(pdas) = self.wallet_pdas.get(&req.pubkey) {
                    for pda in pdas {
                        if pda.pda == req.pubkey
                            || !prog_set.contains(&pda.owner_program)
                            || !pda.intersects_cursor_window(
                                bounds.descending,
                                bounds.cursor,
                                bounds.until_cursor,
                            )
                        {
                            continue;
                        }
                        let items = self.collect_account_stream(
                            &pda.pda,
                            bounds.descending,
                            bounds.cursor,
                            bounds.until_cursor,
                            bounds.max_slots,
                        );
                        if !items.is_empty() {
                            streams.push(OrientedAccountStream {
                                related_meta: Some(pda.to_meta()),
                                items,
                            });
                        }
                    }
                }
            }
            PdaScopeV1::ExplicitAccounts(accts) => {
                let known: HashMap<Pubkey32, &RegisteredPda> = self
                    .wallet_pdas
                    .get(&req.pubkey)
                    .map(|v| v.iter().map(|r| (r.pda, r)).collect())
                    .unwrap_or_default();
                let mut seen = HashSet::new();
                seen.insert(req.pubkey);
                for &acct in accts {
                    if !seen.insert(acct) {
                        continue;
                    }
                    let meta = if let Some(reg) = known.get(&acct) {
                        if !reg.intersects_cursor_window(
                            bounds.descending,
                            bounds.cursor,
                            bounds.until_cursor,
                        ) {
                            continue;
                        }
                        reg.to_meta()
                    } else {
                        RelatedAccountMeta {
                            address: acct,
                            owner_program: [0u8; 32],
                            relation_kind: 0,
                        }
                    };
                    let items = self.collect_account_stream(
                        &acct,
                        bounds.descending,
                        bounds.cursor,
                        bounds.until_cursor,
                        bounds.max_slots,
                    );
                    if !items.is_empty() {
                        streams.push(OrientedAccountStream {
                            related_meta: Some(meta),
                            items,
                        });
                    }
                }
            }
        }

        merge_stream_slices_into_page(
            req,
            bounds.descending,
            bounds.max_slots,
            include_related,
            &streams,
        )
    }

    fn related_accounts_for_wallet(&self, wallet: &Pubkey32) -> io::Result<Vec<RegisteredPda>> {
        Ok(self.wallet_pdas.get(wallet).cloned().unwrap_or_default())
    }

    fn stats(&self) -> AddressIndexStats {
        AddressIndexStats {
            accounts: self.postings.len(),
            total_postings: self.total_postings,
            wallet_pda_links: self.wallet_pdas.values().map(Vec::len).sum(),
            shard_bytes: 0,
        }
    }
}

fn write_address_shard(
    path: impl AsRef<Path>,
    postings: &PubkeyMap<Vec<CompactPosting>>,
    wallet_pdas: &PubkeyMap<Vec<RegisteredPda>>,
    skip_block_slots: usize,
) -> io::Result<AddressIndexStats> {
    let skip_slots = skip_block_slots.max(1);
    let mut file = BufWriter::with_capacity(64 * 1024, File::create(path.as_ref())?);
    file.write_all(ADDRESS_SHARD_MAGIC)?;
    let mut offset = ADDRESS_SHARD_MAGIC.len() as u64;

    let mut sorted_pubkeys: Vec<Pubkey32> = postings.keys().copied().collect();
    sorted_pubkeys.sort_unstable();

    let mut dir_accounts = Vec::with_capacity(sorted_pubkeys.len());
    let mut total_postings = 0u64;
    let mut chunk_entries: Vec<(TxLocator, bool, Option<i64>)> = Vec::with_capacity(skip_slots * 2);
    let mut encode_buf: Vec<u8> = Vec::with_capacity(8 * 1024);

    let flush_chunk = |file: &mut BufWriter<File>,
                       offset: &mut u64,
                       first_slot: u64,
                       last_slot: u64,
                       has_bt: bool,
                       entries: &mut Vec<(TxLocator, bool, Option<i64>)>,
                       encode_buf: &mut Vec<u8>,
                       blocks: &mut Vec<ShardSkipBlock>|
     -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let page = AddressTxPageV1::from_sorted_single_account_postings(entries, true, has_bt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        page.to_wincode_bytes_into(encode_buf)?;
        let byte_len = u32::try_from(encode_buf.len())
            .map_err(|_| io::Error::other("shard skip block exceeds u32::MAX bytes"))?;
        let tx_count = u32::try_from(entries.len())
            .map_err(|_| io::Error::other("shard skip block tx count overflow"))?;
        file.write_all(encode_buf)?;
        blocks.push(ShardSkipBlock {
            first_slot,
            last_slot,
            byte_offset: *offset,
            byte_len,
            tx_count,
        });
        *offset += u64::from(byte_len);
        entries.clear();
        Ok(())
    };

    for pk in sorted_pubkeys {
        let tx_map = &postings[&pk];
        if tx_map.is_empty() {
            continue;
        }
        // `tx_map` is already strictly ascending by `TxLocator(slot, tx_index)`: stream directly
        // into `skip_slots`-slot chunks with zero intermediate `BTreeMap`s or `PageTxInput`s!
        let mut blocks = Vec::new();
        chunk_entries.clear();
        let mut chunk_slots = 0usize;
        let mut first_slot = 0u64;
        let mut last_slot = 0u64;
        let mut has_bt = false;

        for &p in tx_map {
            let loc = p.locator;
            let err = p.err();
            let bt = p.block_time();
            total_postings += 1;
            let slot = loc.slot();
            if chunk_slots == 0 {
                first_slot = slot;
                last_slot = slot;
                chunk_slots = 1;
            } else if slot != last_slot {
                if chunk_slots >= skip_slots {
                    flush_chunk(
                        &mut file,
                        &mut offset,
                        first_slot,
                        last_slot,
                        has_bt,
                        &mut chunk_entries,
                        &mut encode_buf,
                        &mut blocks,
                    )?;
                    first_slot = slot;
                    chunk_slots = 1;
                    has_bt = false;
                } else {
                    chunk_slots += 1;
                }
                last_slot = slot;
            }
            if bt.is_some() {
                has_bt = true;
            }
            chunk_entries.push((loc, err, bt));
        }
        flush_chunk(
            &mut file,
            &mut offset,
            first_slot,
            last_slot,
            has_bt,
            &mut chunk_entries,
            &mut encode_buf,
            &mut blocks,
        )?;

        dir_accounts.push(ShardAccountEntry { pubkey: pk, blocks });
    }

    let mut flat_pdas: Vec<RegisteredPda> = wallet_pdas
        .values()
        .flat_map(|v| v.iter().cloned())
        .collect();
    flat_pdas.sort_unstable_by(|a, b| a.wallet.cmp(&b.wallet).then_with(|| a.pda.cmp(&b.pda)));

    let directory = ShardDirectoryV1 {
        version: WIRE_VERSION_V1,
        total_postings,
        accounts: dir_accounts,
        wallet_pdas: flat_pdas,
    };
    let dir_offset = offset;
    encode_wincode_into(&directory, &mut encode_buf)?;
    let dir_len = encode_buf.len() as u64;
    file.write_all(&encode_buf)?;
    file.write_all(&dir_offset.to_le_bytes())?;
    file.write_all(&dir_len.to_le_bytes())?;
    file.write_all(ADDRESS_SHARD_MAGIC)?;
    file.flush()?;

    let shard_bytes = dir_offset + dir_len + BZAX_FOOTER_LEN as u64;
    Ok(AddressIndexStats {
        accounts: directory.accounts.len(),
        total_postings: directory.total_postings,
        wallet_pda_links: directory.wallet_pdas.len(),
        shard_bytes,
    })
}

/// Read-only `BZAX01` disk shard reader powered by the shared `tx_locator_wire::bzax_range` engine.
pub struct AddressTxShardReader {
    file: File,
    directory: ShardDirectoryV1,
    shard_bytes: u64,
}

impl AddressTxShardReader {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let mut file = File::open(path.as_ref())?;
        let shard_bytes = file.metadata()?.len();
        if shard_bytes < 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "BZAX01 shard too small",
            ));
        }
        let mut header8 = [0u8; 8];
        file.read_exact(&mut header8)?;
        validate_bzax_header_magic(&header8)?;

        file.seek(SeekFrom::End(-(BZAX_FOOTER_LEN as i64)))?;
        let mut footer = [0u8; BZAX_FOOTER_LEN];
        file.read_exact(&mut footer)?;
        let (dir_offset, dir_len) = parse_bzax_footer(&footer, shard_bytes)?;
        let dir_len_usize = usize::try_from(dir_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "directory too large"))?;
        let mut dir_buf = vec![0u8; dir_len_usize];
        file.seek(SeekFrom::Start(dir_offset))?;
        file.read_exact(&mut dir_buf)?;
        let directory = parse_bzax_directory(&dir_buf)?;
        Ok(Self {
            file,
            directory,
            shard_bytes,
        })
    }

    pub fn directory(&self) -> &ShardDirectoryV1 {
        &self.directory
    }
}

impl AddressTxStore for AddressTxShardReader {
    fn query_address_page(
        &self,
        req: &GetTransactionsForAddressRequestV1,
    ) -> io::Result<AddressTxPageV1> {
        let plan = plan_bzax_reads(&self.directory, req)?;
        let mut streams = Vec::with_capacity(plan.streams.len());
        // Reuse ONE read buffer and ONE posting decode buffer across all blocks & streams!
        let mut read_buf: Vec<u8> = Vec::new();
        let mut decode_buf: Vec<AccountTxPosting> = Vec::new();

        for planned in plan.streams {
            let cap_hint: usize = planned
                .blocks
                .iter()
                .map(|b| b.tx_count as usize)
                .sum::<usize>()
                .min(plan.bounds.max_slots.saturating_mul(4).max(16));
            let mut items = Vec::with_capacity(cap_hint);
            let mut distinct_slots = 0usize;
            let mut last_slot: Option<u64> = None;
            for blk in &planned.blocks {
                read_buf.resize(blk.byte_len as usize, 0);
                read_exact_at(&self.file, &mut read_buf, blk.byte_offset)?;
                decode_bzax_skip_block_into(&read_buf, Some(blk.tx_count), &mut decode_buf)?;
                if append_decoded_block_postings_slice(
                    &decode_buf,
                    plan.bounds,
                    &mut distinct_slots,
                    &mut last_slot,
                    &mut items,
                ) {
                    break;
                }
            }
            if !items.is_empty() {
                streams.push(OrientedAccountStream {
                    related_meta: planned.related_meta,
                    items,
                });
            }
        }

        merge_stream_slices_into_page(
            req,
            plan.bounds.descending,
            plan.bounds.max_slots,
            plan.include_related_accounts,
            &streams,
        )
    }

    fn related_accounts_for_wallet(&self, wallet: &Pubkey32) -> io::Result<Vec<RegisteredPda>> {
        Ok(self.directory.wallet_pdas_slice(wallet).to_vec())
    }

    fn stats(&self) -> AddressIndexStats {
        AddressIndexStats {
            accounts: self.directory.accounts.len(),
            total_postings: self.directory.total_postings,
            wallet_pda_links: self.directory.wallet_pdas.len(),
            shard_bytes: self.shard_bytes,
        }
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tx_locator_wire::{
        DecodedSlotHits, RELATION_PDA_SEED, RELATION_SPL_TOKEN_ATA, REQ_FLAG_DESCENDING,
        REQ_FLAG_INCLUDE_BLOCK_TIMES, REQ_FLAG_INCLUDE_STATUS_BITMAP,
    };

    fn mk_pk(seed: u8) -> Pubkey32 {
        let mut p = [0u8; 32];
        p[0] = seed;
        p[31] = seed.wrapping_mul(31).wrapping_add(7);
        p
    }

    fn temp_shard_path(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("bzax01-{label}-{nanos}.shard"))
    }

    #[test]
    fn unified_wallet_pda_pagination_dedup_pruning_and_shard_parity() {
        let wallet = mk_pk(1);
        let prog_token = mk_pk(10);
        let prog_defi = mk_pk(20);
        let ata_old = mk_pk(101);
        let ata_usdc = mk_pk(102);
        let defi_pda = mk_pk(103);

        let mut mem = MemoryAddressTxStore::new();
        mem.register_pda(RegisteredPda {
            wallet,
            pda: ata_old,
            owner_program: prog_token,
            relation_kind: RELATION_SPL_TOKEN_ATA,
            first_slot: 100,
            last_slot: 200,
        });
        mem.register_pda(RegisteredPda {
            wallet,
            pda: ata_usdc,
            owner_program: prog_token,
            relation_kind: RELATION_SPL_TOKEN_ATA,
            first_slot: 500,
            last_slot: 1_000,
        });
        mem.register_pda(RegisteredPda {
            wallet,
            pda: defi_pda,
            owner_program: prog_defi,
            relation_kind: RELATION_PDA_SEED,
            first_slot: 500,
            last_slot: 1_000,
        });

        mem.ingest_tx(
            TxLocator::try_new(100, 1).unwrap(),
            false,
            Some(1000),
            &[ata_old],
        );
        mem.ingest_tx(
            TxLocator::try_new(150, 2).unwrap(),
            false,
            Some(1020),
            &[wallet, ata_old],
        );
        mem.ingest_tx(
            TxLocator::try_new(900, 50).unwrap(),
            false,
            Some(2000),
            &[ata_usdc],
        );
        mem.ingest_tx(
            TxLocator::try_new(800, 10).unwrap(),
            false,
            Some(1960),
            &[wallet, ata_usdc, defi_pda],
        );
        mem.ingest_tx(
            TxLocator::try_new(800, 25).unwrap(),
            true,
            Some(1960),
            &[wallet],
        );
        mem.ingest_tx(
            TxLocator::try_new(700, 3).unwrap(),
            false,
            Some(1920),
            &[wallet, defi_pda],
        );
        mem.ingest_tx(
            TxLocator::try_new(600, 4).unwrap(),
            false,
            Some(1880),
            &[wallet, ata_usdc],
        );
        mem.ingest_tx(
            TxLocator::try_new(500, 8).unwrap(),
            false,
            Some(1840),
            &[defi_pda],
        );

        let shard_path = temp_shard_path("parity");
        let stats = mem.write_shard(&shard_path).unwrap();
        assert_eq!(stats.accounts, 4);
        assert_eq!(stats.wallet_pda_links, 3);
        let shard = AddressTxShardReader::open(&shard_path).unwrap();
        let _ = std::fs::remove_file(&shard_path);

        // Verify plan_bzax_reads prunes `ata_old` when querying slots >= 400!
        let recent_plan = plan_bzax_reads(
            shard.directory(),
            &GetTransactionsForAddressRequestV1 {
                version: WIRE_VERSION_V1,
                flags: REQ_FLAG_DESCENDING,
                pubkey: wallet,
                pda_scope: PdaScopeV1::All,
                cursor: 0,
                until_cursor: TxLocator::try_new(400, 0).unwrap().raw(),
                max_slots: 100,
                max_inline_offsets: 8,
            },
        )
        .unwrap();
        assert!(!recent_plan.streams.iter().any(|s| s.pubkey == ata_old));
        assert_eq!(recent_plan.streams.len(), 3); // wallet, ata_usdc, defi_pda only!

        for store in [&mem as &dyn AddressTxStore, &shard as &dyn AddressTxStore] {
            let mut cursor = 0u64;
            let mut all_txs: Vec<(TxLocator, Option<bool>, Vec<Pubkey32>)> = Vec::new();
            let mut pages = 0usize;
            loop {
                let req = GetTransactionsForAddressRequestV1 {
                    version: WIRE_VERSION_V1,
                    flags: REQ_FLAG_DESCENDING
                        | REQ_FLAG_INCLUDE_STATUS_BITMAP
                        | REQ_FLAG_INCLUDE_BLOCK_TIMES,
                    pubkey: wallet,
                    pda_scope: PdaScopeV1::All,
                    cursor,
                    until_cursor: 0,
                    max_slots: 3,
                    max_inline_offsets: 8,
                };
                let page = store.query_address_page(&req).unwrap();
                let wire = page.to_wincode_bytes().unwrap();
                let decoded = AddressTxPageV1::from_wincode_bytes(&wire)
                    .unwrap()
                    .decode_entries()
                    .unwrap();
                pages += 1;
                if pages == 1 {
                    assert!(
                        !decoded
                            .related_accounts
                            .iter()
                            .any(|r| r.address == ata_old)
                    );
                }
                for slot_e in &decoded.slots {
                    let resolve_pks = |idxs: &[u32]| -> Vec<Pubkey32> {
                        idxs.iter()
                            .map(|&id| {
                                if id == 0 {
                                    wallet
                                } else {
                                    decoded.related_accounts[(id - 1) as usize].address
                                }
                            })
                            .collect()
                    };
                    match &slot_e.hits {
                        DecodedSlotHits::Single(tx) => {
                            all_txs.push((tx.locator, tx.err, resolve_pks(&tx.account_indices)));
                        }
                        DecodedSlotHits::Inline(txs) => {
                            for tx in txs {
                                all_txs.push((
                                    tx.locator,
                                    tx.err,
                                    resolve_pks(&tx.account_indices),
                                ));
                            }
                        }
                        DecodedSlotHits::Summary { .. } => panic!("unexpected summary"),
                    }
                }
                if !decoded.has_more {
                    break;
                }
                cursor = decoded.next_cursor.unwrap().raw();
            }

            assert_eq!(pages, 3);
            let locs: Vec<TxLocator> = all_txs.iter().map(|x| x.0).collect();
            assert_eq!(
                locs,
                vec![
                    TxLocator::try_new(900, 50).unwrap(),
                    TxLocator::try_new(800, 10).unwrap(),
                    TxLocator::try_new(800, 25).unwrap(),
                    TxLocator::try_new(700, 3).unwrap(),
                    TxLocator::try_new(600, 4).unwrap(),
                    TxLocator::try_new(500, 8).unwrap(),
                    TxLocator::try_new(150, 2).unwrap(),
                    TxLocator::try_new(100, 1).unwrap(),
                ]
            );
            assert_eq!(all_txs[0].2, vec![ata_usdc]);
            let mut swap_accts = all_txs[1].2.clone();
            swap_accts.sort_unstable();
            let mut expected_swap = vec![wallet, ata_usdc, defi_pda];
            expected_swap.sort_unstable();
            assert_eq!(swap_accts, expected_swap);
            assert_eq!(all_txs[2].1, Some(true));

            let defi_only = store
                .query_address_page(&GetTransactionsForAddressRequestV1 {
                    version: WIRE_VERSION_V1,
                    flags: REQ_FLAG_DESCENDING,
                    pubkey: wallet,
                    pda_scope: PdaScopeV1::ByPrograms(vec![prog_defi]),
                    cursor: 0,
                    until_cursor: 0,
                    max_slots: 100,
                    max_inline_offsets: 8,
                })
                .unwrap()
                .decode_entries()
                .unwrap();
            let defi_slots: Vec<u64> = defi_only.slots.iter().map(|s| s.slot).collect();
            assert_eq!(defi_slots, vec![800, 700, 600, 500, 150]);
        }
    }
}
