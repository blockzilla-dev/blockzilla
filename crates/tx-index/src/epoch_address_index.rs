//! Scalable per-epoch `BZAX02` address index and `BZPD01` wallet→PDA index readers, writers,
//! `FWPDAE01` importers/mergers, and multi-epoch `EpochAddressCatalog` (`AddressTxStore`).

use crate::address_index::AddressTxStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use tx_locator_wire::{
    AccountTxPosting, AddressIndexStats, AddressTxPageV1, BZAX02_ACCOUNT_RECORD_BYTES,
    BZAX02_ACCOUNTS_FILE, BZAX02_ACCOUNTS_HEADER_BYTES, BZAX02_BLOCK_TIMES_FILE,
    BZAX02_BLOCK_TIMES_HEADER_BYTES, BZAX02_BLOCK_TIMES_MAGIC, BZAX02_DEFAULT_CHUNK_MAX_TXS,
    BZAX02_DEFAULT_CHUNK_SLOTS, BZAX02_FLAG_HAS_BLOCK_TIMES, BZAX02_FLAG_HAS_PDA_INDEX,
    BZAX02_FLAG_HAS_SKIP_TABLE, BZAX02_FLAG_VOTES_EXCLUDED, BZAX02_META_FILE, BZAX02_META_SCHEMA,
    BZAX02_MULTI_SKIP_BIT, BZAX02_POSTINGS_FILE, BZAX02_POSTINGS_HEADER_BYTES,
    BZAX02_POSTINGS_MAGIC, BZAX02_SKIP_RECORD_BYTES, BZAX02_SKIPS_FILE, BZAX02_SKIPS_HEADER_BYTES,
    BZAX02_SKIPS_MAGIC, BZAX02_VERSION, BZPD01_LINK_RECORD_BYTES, BZPD01_LINKS_FILE,
    BZPD01_LINKS_HEADER_BYTES, BZPD01_LINKS_MAGIC, BZPD01_META_FILE, BZPD01_PROGRAMS_FILE,
    BZPD01_VERSION, BZPD01_WALLET_RECORD_BYTES, BZPD01_WALLETS_FILE, BZPD01_WALLETS_HEADER_BYTES,
    Bzax02AccountRecord, Bzax02AccountsHeader, Bzax02ChunkEncoderScratch, Bzax02EpochMeta,
    Bzax02SkipBlock, Bzpd01LinkRecord, Bzpd01WalletRecord, Bzpd01WalletsHeader,
    GetTransactionsForAddressRequestV1, OrientedAccountStream, ParsedAddressQueryBounds,
    PdaScopeV1, Pubkey32, REQ_FLAG_INCLUDE_BLOCK_TIMES, RegisteredPda, RelatedAccountMeta,
    ShardSkipBlock, TxLocator, append_decoded_block_postings_slice,
    bzax02_account_bucket_byte_range, bzpd01_wallet_bucket_byte_range,
    classify_fwpda_relation_kind, decode_bzax_skip_block_into, decode_bzax02_skip_blocks,
    decode_bzpd01_links, decode_bzpd01_programs, decode_prefix_table_16,
    encode_bzax02_block_times_header, encode_bzax02_packed_chunk_append,
    encode_bzax02_postings_header, encode_bzax02_skips_header, encode_bzpd01_links_header,
    encode_bzpd01_programs, merge_stream_slices_into_page, pack_bzax02_loc, parse_request_bounds,
    pda_evidence_priority, pubkey_prefix_16, search_bzax02_account_bucket,
    search_bzpd01_wallet_bucket, select_overlapping_blocks, unpack_bzax02_slot_rel,
};

pub const FWPDAE01_MAGIC: &[u8; 8] = b"FWPDAE01";
pub const FWPDAE01_HEADER_BYTES: usize = 16;
pub const FWPDAE01_RECORD_BYTES: usize = 240;

pub const DEFAULT_MAX_PDA_STREAMS: usize = 8_192;

#[cfg(unix)]
#[inline]
fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn read_exact_at_file(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

// ---------------------------------------------------------------------------
// BZPD01 Reader + FWPDAE01 Importer & Multi-Epoch Merger
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bzpd01Stats {
    pub path: String,
    pub wallet_count: u64,
    pub link_count: u64,
    pub program_count: u32,
    pub first_epoch: u64,
    pub last_epoch: u64,
    pub disk_bytes: u64,
}

/// Lock-free positioned-`pread` reader for a `BZPD01` wallet→PDA index directory.
pub struct Bzpd01Reader {
    dir: PathBuf,
    header: Bzpd01WalletsHeader,
    prefix: Vec<u64>,
    programs: Vec<Pubkey32>,
    wallets_file: File,
    links_file: File,
    disk_bytes: u64,
}

impl Bzpd01Reader {
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let programs_bytes = fs::read(dir.join(BZPD01_PROGRAMS_FILE))?;
        let programs = decode_bzpd01_programs(&programs_bytes)?;

        let wallets_path = dir.join(BZPD01_WALLETS_FILE);
        let wallets_file = File::open(&wallets_path)?;
        let wallets_len = wallets_file.metadata()?.len();
        let mut header_buf = vec![0u8; BZPD01_WALLETS_HEADER_BYTES];
        read_exact_at_file(&wallets_file, &mut header_buf, 0)?;
        let header = Bzpd01WalletsHeader::decode(&header_buf[..64])?;
        if header.program_count as usize != programs.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "BZPD01 program_count {} != pda_programs.bin count {}",
                    header.program_count,
                    programs.len()
                ),
            ));
        }
        let prefix = decode_prefix_table_16(&header_buf[64..], header.wallet_count)?;
        let expected_wallets_len = BZPD01_WALLETS_HEADER_BYTES as u64
            + header.wallet_count * (BZPD01_WALLET_RECORD_BYTES as u64);
        if wallets_len < expected_wallets_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("pda_wallets.idx truncated: {wallets_len} < {expected_wallets_len}"),
            ));
        }

        let links_path = dir.join(BZPD01_LINKS_FILE);
        let links_file = File::open(&links_path)?;
        let links_len = links_file.metadata()?.len();
        let mut links_hdr = [0u8; BZPD01_LINKS_HEADER_BYTES];
        read_exact_at_file(&links_file, &mut links_hdr, 0)?;
        if &links_hdr[0..8] != BZPD01_LINKS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid BZPD01 pda_links.bin magic",
            ));
        }
        let disk_bytes = programs_bytes.len() as u64 + wallets_len + links_len;

        Ok(Self {
            dir,
            header,
            prefix,
            programs,
            wallets_file,
            links_file,
            disk_bytes,
        })
    }

    pub fn exists_in(dir: &Path) -> bool {
        dir.join(BZPD01_WALLETS_FILE).is_file()
            && dir.join(BZPD01_LINKS_FILE).is_file()
            && dir.join(BZPD01_PROGRAMS_FILE).is_file()
    }

    pub fn header(&self) -> Bzpd01WalletsHeader {
        self.header
    }

    pub fn stats(&self) -> Bzpd01Stats {
        Bzpd01Stats {
            path: self.dir.display().to_string(),
            wallet_count: self.header.wallet_count,
            link_count: self.header.link_count,
            program_count: self.header.program_count,
            first_epoch: self.header.first_epoch,
            last_epoch: self.header.last_epoch,
            disk_bytes: self.disk_bytes,
        }
    }

    /// Fetch all registered PDAs for `wallet` in 2 positioned `pread` calls.
    pub fn lookup_wallet(&self, wallet: &Pubkey32) -> io::Result<Vec<RegisteredPda>> {
        let Some((start, end)) = bzpd01_wallet_bucket_byte_range(&self.prefix, wallet) else {
            return Ok(Vec::new());
        };
        let mut bucket = vec![0u8; (end - start) as usize];
        read_exact_at_file(&self.wallets_file, &mut bucket, start)?;
        let Some(rec) = search_bzpd01_wallet_bucket(&bucket, wallet) else {
            return Ok(Vec::new());
        };
        if rec.links_count == 0 {
            return Ok(Vec::new());
        }
        let links_bytes_len = (rec.links_count as usize) * BZPD01_LINK_RECORD_BYTES;
        let mut links_buf = vec![0u8; links_bytes_len];
        read_exact_at_file(&self.links_file, &mut links_buf, rec.links_offset)?;
        decode_bzpd01_links(*wallet, &links_buf, &self.programs)
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingPdaLink {
    pda: Pubkey32,
    owner_program: Option<Pubkey32>,
    relation_kind: u8,
    confidence: u8,
    evidence_basis: u8,
    flags: u8,
    first_slot: u64,
}

impl PendingPdaLink {
    #[inline]
    fn should_replace(&self, candidate: &PendingPdaLink) -> bool {
        let cp = pda_evidence_priority(candidate.evidence_basis);
        let ep = pda_evidence_priority(self.evidence_basis);
        cp > ep || (cp == ep && candidate.first_slot < self.first_slot)
    }

    #[inline]
    fn merge_from(&mut self, other: &PendingPdaLink) {
        let min_slot = self.first_slot.min(other.first_slot);
        let best_owner = self.owner_program.or(other.owner_program);
        if self.should_replace(other) {
            *self = *other;
        }
        self.first_slot = min_slot;
        if self.owner_program.is_none() {
            self.owner_program = best_owner;
        }
    }
}

/// Parse one raw 240-byte `FWPDAE01` record into `(wallet, PendingPdaLink)`.
#[inline]
fn decode_fwpdae01_record(buf: &[u8; FWPDAE01_RECORD_BYTES]) -> (Pubkey32, PendingPdaLink) {
    let mut wallet = [0u8; 32];
    wallet.copy_from_slice(&buf[0..32]);
    let mut pda = [0u8; 32];
    pda.copy_from_slice(&buf[32..64]);
    let kind = buf[64];
    let confidence = buf[66];
    let fwpda_flags = buf[67];
    let evidence_basis = buf[69];
    let owner_program = if (fwpda_flags & 2) != 0 {
        let mut p = [0u8; 32];
        p.copy_from_slice(&buf[72..104]);
        Some(p)
    } else if (fwpda_flags & 4) != 0 {
        let mut p = [0u8; 32];
        p.copy_from_slice(&buf[104..136]);
        Some(p)
    } else {
        None
    };
    let first_slot = u64::from_le_bytes(buf[168..176].try_into().unwrap());
    let relation_kind = classify_fwpda_relation_kind(kind, owner_program.as_ref());
    let link = PendingPdaLink {
        pda,
        owner_program,
        relation_kind,
        confidence,
        evidence_basis,
        flags: fwpda_flags & 1, // bit 0 = proves_pda_derivation
        first_slot,
    };
    (wallet, link)
}

/// Streaming writer for `BZPD01` (`pda_programs.bin`, `pda_wallets.idx`, `pda_links.bin`).
/// Callers must push wallets in strictly ascending `wallet: [u8; 32]` order.
pub struct Bzpd01Writer {
    output_dir: PathBuf,
    first_epoch: u64,
    last_epoch: u64,
    program_map: HashMap<Pubkey32, u32>,
    programs: Vec<Pubkey32>,
    wallets_writer: BufWriter<File>,
    links_writer: BufWriter<File>,
    links_offset: u64,
    wallet_count: u64,
    link_count: u64,
    prefix_counts: Vec<u64>,
    prev_wallet: Option<Pubkey32>,
    sync: bool,
}

impl Bzpd01Writer {
    pub fn create(
        output_dir: impl AsRef<Path>,
        first_epoch: u64,
        last_epoch: u64,
        sync: bool,
    ) -> io::Result<Self> {
        let output_dir = output_dir.as_ref().to_path_buf();
        fs::create_dir_all(&output_dir)?;

        let mut wallets_file = File::create(output_dir.join(BZPD01_WALLETS_FILE))?;
        let zero_hdr = vec![0u8; BZPD01_WALLETS_HEADER_BYTES];
        wallets_file.write_all(&zero_hdr)?;

        let mut links_file = File::create(output_dir.join(BZPD01_LINKS_FILE))?;
        links_file.write_all(&encode_bzpd01_links_header())?;

        Ok(Self {
            output_dir,
            first_epoch,
            last_epoch,
            program_map: HashMap::with_capacity(4096),
            programs: Vec::with_capacity(4096),
            wallets_writer: BufWriter::with_capacity(4 * 1024 * 1024, wallets_file),
            links_writer: BufWriter::with_capacity(4 * 1024 * 1024, links_file),
            links_offset: BZPD01_LINKS_HEADER_BYTES as u64,
            wallet_count: 0,
            link_count: 0,
            prefix_counts: vec![0u64; 65_536],
            prev_wallet: None,
            sync,
        })
    }

    fn intern_program(&mut self, program: Option<Pubkey32>) -> io::Result<u32> {
        let Some(prog) = program else {
            return Ok(0);
        };
        if prog == [0u8; 32] {
            return Ok(0);
        }
        if let Some(&id) = self.program_map.get(&prog) {
            return Ok(id);
        }
        let id = u32::try_from(self.programs.len() + 1)
            .map_err(|_| io::Error::other("BZPD01 program dictionary overflow"))?;
        self.programs.push(prog);
        self.program_map.insert(prog, id);
        Ok(id)
    }

    fn write_wallet_pending(
        &mut self,
        wallet: Pubkey32,
        links: &mut Vec<PendingPdaLink>,
    ) -> io::Result<()> {
        if links.is_empty() {
            return Ok(());
        }
        if let Some(prev) = self.prev_wallet
            && wallet <= prev
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BZPD01 wallets must be written in strictly ascending pubkey order",
            ));
        }

        // Deduplicate by `pda` keeping highest evidence priority & earliest `first_slot`.
        links.sort_unstable_by(|a, b| a.pda.cmp(&b.pda));
        let mut write_idx = 0usize;
        for i in 0..links.len() {
            let item = links[i];
            if item.pda == wallet {
                continue;
            }
            if write_idx > 0 && links[write_idx - 1].pda == item.pda {
                links[write_idx - 1].merge_from(&item);
            } else {
                links[write_idx] = item;
                write_idx += 1;
            }
        }
        links.truncate(write_idx);
        if links.is_empty() {
            return Ok(());
        }

        let start_offset = self.links_offset;
        let mut rec_buf = [0u8; BZPD01_LINK_RECORD_BYTES];
        for link in links.iter() {
            let prog_idx = self.intern_program(link.owner_program)?;
            let encoded = Bzpd01LinkRecord {
                pda: link.pda,
                owner_program_idx: prog_idx,
                relation_kind: link.relation_kind,
                confidence: link.confidence,
                evidence_basis: link.evidence_basis,
                flags: link.flags,
                first_slot: link.first_slot,
            };
            encoded.encode_into(&mut rec_buf);
            self.links_writer.write_all(&rec_buf)?;
            self.links_offset += BZPD01_LINK_RECORD_BYTES as u64;
        }

        let wrec = Bzpd01WalletRecord {
            wallet,
            links_offset: start_offset,
            links_count: u32::try_from(links.len())
                .map_err(|_| io::Error::other("wallet PDA link count exceeds u32::MAX"))?,
            flags: 0,
        };
        let mut wbuf = [0u8; BZPD01_WALLET_RECORD_BYTES];
        wrec.encode_into(&mut wbuf);
        self.wallets_writer.write_all(&wbuf)?;

        self.prefix_counts[pubkey_prefix_16(&wallet)] += 1;
        self.wallet_count += 1;
        self.link_count += links.len() as u64;
        self.prev_wallet = Some(wallet);
        Ok(())
    }

    pub fn write_wallet_registered(
        &mut self,
        wallet: Pubkey32,
        links: &[RegisteredPda],
    ) -> io::Result<()> {
        let mut pending: Vec<PendingPdaLink> = links
            .iter()
            .map(|r| PendingPdaLink {
                pda: r.pda,
                owner_program: (r.owner_program != [0u8; 32]).then_some(r.owner_program),
                relation_kind: r.relation_kind,
                confidence: 1,
                evidence_basis: 1,
                flags: 1,
                first_slot: r.first_slot,
            })
            .collect();
        self.write_wallet_pending(wallet, &mut pending)
    }

    pub fn finish(mut self) -> io::Result<Bzpd01Stats> {
        self.links_writer.flush()?;
        let links_file = self.links_writer.into_inner().map_err(|e| e.into_error())?;
        if self.sync {
            links_file.sync_all()?;
        }
        let links_bytes = links_file.metadata()?.len();
        drop(links_file);

        self.wallets_writer.flush()?;
        let mut wallets_file = self
            .wallets_writer
            .into_inner()
            .map_err(|e| e.into_error())?;

        // Build final header + cumulative 16-bit prefix table.
        let header = Bzpd01WalletsHeader {
            version: BZPD01_VERSION,
            program_count: self.programs.len() as u32,
            wallet_count: self.wallet_count,
            link_count: self.link_count,
            first_epoch: self.first_epoch,
            last_epoch: self.last_epoch,
        };
        let mut header_bytes = Vec::with_capacity(BZPD01_WALLETS_HEADER_BYTES);
        header_bytes.extend_from_slice(&header.encode());
        let mut acc = 0u64;
        for &cnt in &self.prefix_counts {
            header_bytes.extend_from_slice(&acc.to_le_bytes());
            acc += cnt;
        }
        header_bytes.extend_from_slice(&acc.to_le_bytes());
        debug_assert_eq!(header_bytes.len(), BZPD01_WALLETS_HEADER_BYTES);
        debug_assert_eq!(acc, self.wallet_count);

        wallets_file.seek(SeekFrom::Start(0))?;
        wallets_file.write_all(&header_bytes)?;
        if self.sync {
            wallets_file.sync_all()?;
        }
        let wallets_bytes = wallets_file.metadata()?.len();
        drop(wallets_file);

        let prog_bytes = encode_bzpd01_programs(&self.programs);
        let prog_path = self.output_dir.join(BZPD01_PROGRAMS_FILE);
        fs::write(&prog_path, &prog_bytes)?;

        let stats = Bzpd01Stats {
            path: self.output_dir.display().to_string(),
            wallet_count: self.wallet_count,
            link_count: self.link_count,
            program_count: self.programs.len() as u32,
            first_epoch: self.first_epoch,
            last_epoch: self.last_epoch,
            disk_bytes: prog_bytes.len() as u64 + wallets_bytes + links_bytes,
        };
        fs::write(
            self.output_dir.join(BZPD01_META_FILE),
            serde_json::to_vec_pretty(&stats)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        )?;
        Ok(stats)
    }
}

/// Stream a sorted `FWPDAE01` `pdas.bin` file (`240 B/record`) directly into a compact `BZPD01`
/// directory (`~4–5×` smaller, `< 16 MB` RAM, bulk `4 MiB` reads with sized `chunks_exact(240)`).
pub fn convert_fwpda_epoch_to_bzpd01(
    pdas_bin_path: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    epoch: u64,
    sync: bool,
) -> io::Result<Bzpd01Stats> {
    let mut f = File::open(pdas_bin_path.as_ref())?;
    let mut hdr = [0u8; FWPDAE01_HEADER_BYTES];
    f.read_exact(&mut hdr)?;
    if &hdr[0..8] != FWPDAE01_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "invalid FWPDAE01 magic in {}",
                pdas_bin_path.as_ref().display()
            ),
        ));
    }
    let record_count = u64::from_le_bytes(hdr[8..16].try_into().unwrap());

    let mut writer = Bzpd01Writer::create(output_dir.as_ref(), epoch, epoch, sync)?;
    const RECORDS_PER_CHUNK: usize = 16_384;
    let mut chunk_buf = vec![0u8; RECORDS_PER_CHUNK * FWPDAE01_RECORD_BYTES];
    let mut cur_wallet: Option<Pubkey32> = None;
    let mut cur_links: Vec<PendingPdaLink> = Vec::with_capacity(64);
    let mut remaining = record_count;

    while remaining > 0 {
        let take = remaining.min(RECORDS_PER_CHUNK as u64) as usize;
        let bytes_len = take * FWPDAE01_RECORD_BYTES;
        f.read_exact(&mut chunk_buf[..bytes_len])?;
        for raw in chunk_buf[..bytes_len].chunks_exact(FWPDAE01_RECORD_BYTES) {
            let rec_ref: &[u8; FWPDAE01_RECORD_BYTES] = raw.try_into().unwrap();
            let (wallet, link) = decode_fwpdae01_record(rec_ref);
            match cur_wallet {
                None => {
                    cur_wallet = Some(wallet);
                    cur_links.push(link);
                }
                Some(cw) if cw == wallet => {
                    cur_links.push(link);
                }
                Some(cw) => {
                    if wallet < cw {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "FWPDAE01 pdas.bin is not sorted by wallet (use merge_fwpda_epochs_to_bzpd01)",
                        ));
                    }
                    writer.write_wallet_pending(cw, &mut cur_links)?;
                    cur_links.clear();
                    cur_wallet = Some(wallet);
                    cur_links.push(link);
                }
            }
        }
        remaining -= take as u64;
    }
    if let Some(cw) = cur_wallet {
        writer.write_wallet_pending(cw, &mut cur_links)?;
    }
    writer.finish()
}

/// Merge multiple per-epoch `FWPDAE01` `epoch-<E>/pdas.bin` files into a single global
/// cross-epoch `BZPD01` directory using 256-bucket NVMe spills (`< 300 MB` peak RAM).
pub fn merge_fwpda_epochs_to_bzpd01(
    pda_epochs_root: impl AsRef<Path>,
    output_dir: impl AsRef<Path>,
    spill_dir: impl AsRef<Path>,
    min_epoch: Option<u64>,
    max_epoch: Option<u64>,
    sync: bool,
) -> io::Result<Bzpd01Stats> {
    let mut epoch_files: Vec<(u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(pda_epochs_root.as_ref())? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(ep_str) = name_str.strip_prefix("epoch-") else {
            continue;
        };
        let Ok(ep) = ep_str.parse::<u64>() else {
            continue;
        };
        if let Some(lo) = min_epoch
            && ep < lo
        {
            continue;
        }
        if let Some(hi) = max_epoch
            && ep > hi
        {
            continue;
        }
        let pdas_path = entry.path().join("pdas.bin");
        if pdas_path.is_file() {
            epoch_files.push((ep, pdas_path));
        }
    }
    epoch_files.sort_unstable_by_key(|(ep, _)| *ep);
    if epoch_files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no epoch-*/pdas.bin files found in {}",
                pda_epochs_root.as_ref().display()
            ),
        ));
    }
    let first_epoch = epoch_files.first().unwrap().0;
    let last_epoch = epoch_files.last().unwrap().0;

    // Compact 80-byte spill record:
    // wallet(32) + pda(32) + owner_program_id(u32) + relation_kind(u8) + confidence(u8)
    // + evidence_basis(u8) + flags(u8) + first_slot(u64) = 80 B.
    const SPILL_REC_BYTES: usize = 80;
    const NUM_BUCKETS: usize = 256;

    let run_spill_dir = spill_dir
        .as_ref()
        .join(format!("bzpd01-merge-{}", std::process::id()));
    if run_spill_dir.exists() {
        fs::remove_dir_all(&run_spill_dir)?;
    }
    fs::create_dir_all(&run_spill_dir)?;

    let mut prog_map: HashMap<Pubkey32, u32> = HashMap::with_capacity(8192);
    let mut programs: Vec<Pubkey32> = Vec::with_capacity(8192);
    let mut intern_prog = |opt: Option<Pubkey32>| -> u32 {
        let Some(p) = opt else {
            return 0;
        };
        if p == [0u8; 32] {
            return 0;
        }
        if let Some(&id) = prog_map.get(&p) {
            return id;
        }
        let id = (programs.len() + 1) as u32;
        programs.push(p);
        prog_map.insert(p, id);
        id
    };

    // Phase 1: Scatter all epochs into 256 prefix buckets on NVMe (256 * 64 KiB = 16 MiB RAM).
    let mut bucket_writers: Vec<BufWriter<File>> = Vec::with_capacity(NUM_BUCKETS);
    for b in 0..NUM_BUCKETS {
        let f = File::create(run_spill_dir.join(format!("part-{b:02x}.bin")))?;
        bucket_writers.push(BufWriter::with_capacity(64 * 1024, f));
    }

    let mut rec_buf = [0u8; FWPDAE01_RECORD_BYTES];
    let mut spill_buf = [0u8; SPILL_REC_BYTES];
    for (_, path) in &epoch_files {
        let mut reader = BufReader::with_capacity(4 * 1024 * 1024, File::open(path)?);
        let mut hdr = [0u8; FWPDAE01_HEADER_BYTES];
        reader.read_exact(&mut hdr)?;
        if &hdr[0..8] != FWPDAE01_MAGIC {
            let _ = fs::remove_dir_all(&run_spill_dir);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid FWPDAE01 magic in {}", path.display()),
            ));
        }
        let count = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        for _ in 0..count {
            reader.read_exact(&mut rec_buf)?;
            let (wallet, link) = decode_fwpdae01_record(&rec_buf);
            if link.pda == wallet {
                continue;
            }
            let prog_idx = intern_prog(link.owner_program);
            spill_buf[0..32].copy_from_slice(&wallet);
            spill_buf[32..64].copy_from_slice(&link.pda);
            spill_buf[64..68].copy_from_slice(&prog_idx.to_le_bytes());
            spill_buf[68] = link.relation_kind;
            spill_buf[69] = link.confidence;
            spill_buf[70] = link.evidence_basis;
            spill_buf[71] = link.flags;
            spill_buf[72..80].copy_from_slice(&link.first_slot.to_le_bytes());
            bucket_writers[wallet[0] as usize].write_all(&spill_buf)?;
        }
    }
    for mut w in bucket_writers {
        w.flush()?;
    }

    // Phase 2: Sort & dedup each bucket in-memory (sub-splitting by byte 1 if > 2M recs) and emit.
    let mut writer = Bzpd01Writer::create(output_dir.as_ref(), first_epoch, last_epoch, sync)?;

    #[derive(Clone, Copy)]
    struct SpillRow {
        wallet: Pubkey32,
        pda: Pubkey32,
        prog_idx: u32,
        relation_kind: u8,
        confidence: u8,
        evidence_basis: u8,
        flags: u8,
        first_slot: u64,
    }

    impl SpillRow {
        fn decode(b: &[u8; SPILL_REC_BYTES]) -> Self {
            Self {
                wallet: b[0..32].try_into().unwrap(),
                pda: b[32..64].try_into().unwrap(),
                prog_idx: u32::from_le_bytes(b[64..68].try_into().unwrap()),
                relation_kind: b[68],
                confidence: b[69],
                evidence_basis: b[70],
                flags: b[71],
                first_slot: u64::from_le_bytes(b[72..80].try_into().unwrap()),
            }
        }
    }

    fn flush_sorted_rows(
        rows: &mut Vec<SpillRow>,
        programs: &[Pubkey32],
        writer: &mut Bzpd01Writer,
    ) -> io::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        rows.sort_unstable_by(|a, b| a.wallet.cmp(&b.wallet).then_with(|| a.pda.cmp(&b.pda)));
        let mut cur_links: Vec<PendingPdaLink> = Vec::with_capacity(64);
        let mut i = 0usize;
        while i < rows.len() {
            let wallet = rows[i].wallet;
            cur_links.clear();
            while i < rows.len() && rows[i].wallet == wallet {
                let r = rows[i];
                let owner_program = if r.prog_idx == 0 {
                    None
                } else {
                    programs.get((r.prog_idx - 1) as usize).copied()
                };
                cur_links.push(PendingPdaLink {
                    pda: r.pda,
                    owner_program,
                    relation_kind: r.relation_kind,
                    confidence: r.confidence,
                    evidence_basis: r.evidence_basis,
                    flags: r.flags,
                    first_slot: r.first_slot,
                });
                i += 1;
            }
            writer.write_wallet_pending(wallet, &mut cur_links)?;
        }
        rows.clear();
        Ok(())
    }

    const MAX_IN_RAM_ROWS: usize = 2_000_000; // ~160 MiB
    let mut rows: Vec<SpillRow> = Vec::new();
    for b in 0..NUM_BUCKETS {
        let part_path = run_spill_dir.join(format!("part-{b:02x}.bin"));
        let len = fs::metadata(&part_path)?.len();
        let rec_count = (len / SPILL_REC_BYTES as u64) as usize;
        if rec_count == 0 {
            let _ = fs::remove_file(&part_path);
            continue;
        }
        if rec_count <= MAX_IN_RAM_ROWS {
            rows.clear();
            rows.reserve(rec_count);
            let mut r = BufReader::with_capacity(2 * 1024 * 1024, File::open(&part_path)?);
            for _ in 0..rec_count {
                r.read_exact(&mut spill_buf)?;
                rows.push(SpillRow::decode(&spill_buf));
            }
            drop(r);
            let _ = fs::remove_file(&part_path);
            flush_sorted_rows(&mut rows, &programs, &mut writer)?;
        } else {
            // Sub-partition by wallet[1] to stay strictly under RAM cap.
            let sub_dir = run_spill_dir.join(format!("sub-{b:02x}"));
            fs::create_dir_all(&sub_dir)?;
            let mut sub_writers: Vec<BufWriter<File>> = Vec::with_capacity(NUM_BUCKETS);
            for s in 0..NUM_BUCKETS {
                let f = File::create(sub_dir.join(format!("sub-{s:02x}.bin")))?;
                sub_writers.push(BufWriter::with_capacity(16 * 1024, f));
            }
            let mut r = BufReader::with_capacity(2 * 1024 * 1024, File::open(&part_path)?);
            for _ in 0..rec_count {
                r.read_exact(&mut spill_buf)?;
                sub_writers[spill_buf[1] as usize].write_all(&spill_buf)?;
            }
            drop(r);
            for mut sw in sub_writers {
                sw.flush()?;
            }
            let _ = fs::remove_file(&part_path);
            for s in 0..NUM_BUCKETS {
                let sp = sub_dir.join(format!("sub-{s:02x}.bin"));
                let slen = fs::metadata(&sp)?.len();
                let scount = (slen / SPILL_REC_BYTES as u64) as usize;
                if scount == 0 {
                    let _ = fs::remove_file(&sp);
                    continue;
                }
                rows.clear();
                rows.reserve(scount);
                let mut sr = BufReader::with_capacity(1024 * 1024, File::open(&sp)?);
                for _ in 0..scount {
                    sr.read_exact(&mut spill_buf)?;
                    rows.push(SpillRow::decode(&spill_buf));
                }
                drop(sr);
                let _ = fs::remove_file(&sp);
                flush_sorted_rows(&mut rows, &programs, &mut writer)?;
            }
            let _ = fs::remove_dir_all(&sub_dir);
        }
    }
    let _ = fs::remove_dir_all(&run_spill_dir);
    writer.finish()
}

// ---------------------------------------------------------------------------
// BZAX02 Parallel Bucket Encoder & Epoch Writer (Zero-Alloc Direct LEB128)
// ---------------------------------------------------------------------------

/// Threshold above which a single bucket's encoded `postings` stream spills to a temp NVMe file
/// instead of staying in RAM (protects against mega-buckets like `Vote11111` / `SystemProgram`).
const BUCKET_POSTINGS_SPILL_THRESHOLD: usize = 32 * 1024 * 1024;

/// Encoded output of one 8-bit prefix bucket (`pubkey[0] == bucket_idx`), reusable across buckets
/// via buffer recycling so parallel Stage 2 workers perform zero per-bucket buffer reallocations.
pub struct Bzax02EncodedBucket {
    pub bucket_idx: u8,
    pub accounts_buf: Vec<u8>,
    pub skips_buf: Vec<u8>,
    pub postings_buf: Vec<u8>,
    pub postings_spill_path: Option<PathBuf>,
    pub postings_len: u64,
    pub account_count: u64,
    pub multi_skip_accounts: u64,
    pub total_postings: u64,
    pub total_chunks: u64,
    pub first_slot: u64,
    pub last_slot: u64,
    pub prefix_counts: [u64; 256],
}

impl Bzax02EncodedBucket {
    pub fn with_capacity() -> Self {
        Self {
            bucket_idx: 0,
            accounts_buf: Vec::with_capacity(6 * 1024 * 1024),
            skips_buf: Vec::with_capacity(512 * 1024),
            postings_buf: Vec::with_capacity(28 * 1024 * 1024),
            postings_spill_path: None,
            postings_len: 0,
            account_count: 0,
            multi_skip_accounts: 0,
            total_postings: 0,
            total_chunks: 0,
            first_slot: u64::MAX,
            last_slot: 0,
            prefix_counts: [0u64; 256],
        }
    }

    pub fn reset_for_bucket(&mut self, bucket_idx: u8) {
        self.bucket_idx = bucket_idx;
        self.accounts_buf.clear();
        self.skips_buf.clear();
        self.postings_buf.clear();
        self.postings_spill_path = None;
        self.postings_len = 0;
        self.account_count = 0;
        self.multi_skip_accounts = 0;
        self.total_postings = 0;
        self.total_chunks = 0;
        self.first_slot = u64::MAX;
        self.last_slot = 0;
        self.prefix_counts.fill(0);
    }
}

/// Thread-local zero-alloc encoder for one 8-bit prefix bucket (`pubkey[0] == bucket_idx`).
/// Uses direct LEB128 encoding (`encode_bzax02_packed_chunk_append`) with zero per-chunk heap
/// allocations and zero intermediate 24-byte tuple copies.
pub struct Bzax02BucketEncoder {
    epoch_first_slot: u64,
    chunk_max_slots: usize,
    chunk_max_txs: usize,
    spill_dir: PathBuf,
    spill_writer: Option<BufWriter<File>>,
    chunk_scratch: Bzax02ChunkEncoderScratch,
    account_skips: Vec<Bzax02SkipBlock>,
    /// Used only by streaming `begin_account`/`push_packed_slice`/`finish_account` for mega-buckets.
    active_pubkey: Option<Pubkey32>,
    active_packed: Vec<u64>,
    active_first_slot_rel: u32,
    active_last_slot_rel: u32,
    active_last_packed: Option<u64>,
    active_tx_count: u64,
    active_chunk_first_slot_rel: u32,
    active_chunk_last_slot_rel: u32,
    active_chunk_distinct_slots: usize,
}

impl Bzax02BucketEncoder {
    pub fn new(epoch_first_slot: u64, spill_dir: PathBuf) -> Self {
        Self {
            epoch_first_slot,
            chunk_max_slots: BZAX02_DEFAULT_CHUNK_SLOTS,
            chunk_max_txs: BZAX02_DEFAULT_CHUNK_MAX_TXS,
            spill_dir,
            spill_writer: None,
            chunk_scratch: Bzax02ChunkEncoderScratch::with_default_capacity(),
            account_skips: Vec::with_capacity(64),
            active_pubkey: None,
            active_packed: Vec::with_capacity(1024),
            active_first_slot_rel: 0,
            active_last_slot_rel: 0,
            active_last_packed: None,
            active_tx_count: 0,
            active_chunk_first_slot_rel: 0,
            active_chunk_last_slot_rel: 0,
            active_chunk_distinct_slots: 0,
        }
    }

    pub fn set_chunk_limits(&mut self, max_slots: usize, max_txs: usize) {
        self.chunk_max_slots = max_slots.max(1);
        self.chunk_max_txs = max_txs.max(1);
    }

    #[inline]
    fn ensure_spill_if_large(&mut self, out: &mut Bzax02EncodedBucket) -> io::Result<()> {
        if self.spill_writer.is_none() && out.postings_buf.len() >= BUCKET_POSTINGS_SPILL_THRESHOLD
        {
            let path = self
                .spill_dir
                .join(format!("enc-post-{:02x}.bin", out.bucket_idx));
            let mut w = BufWriter::with_capacity(2 * 1024 * 1024, File::create(&path)?);
            w.write_all(&out.postings_buf)?;
            out.postings_buf.clear();
            out.postings_spill_path = Some(path);
            self.spill_writer = Some(w);
        }
        Ok(())
    }

    #[inline]
    fn emit_chunk_slice(
        &mut self,
        out: &mut Bzax02EncodedBucket,
        first_slot_rel: u32,
        last_slot_rel: u32,
        slice: &[u64],
    ) -> io::Result<()> {
        let byte_offset = out.postings_len;
        let byte_len = if let Some(ref mut sw) = self.spill_writer {
            out.postings_buf.clear();
            let len = encode_bzax02_packed_chunk_append(
                self.epoch_first_slot,
                slice,
                &mut self.chunk_scratch,
                &mut out.postings_buf,
            )?;
            sw.write_all(&out.postings_buf)?;
            len
        } else {
            let len = encode_bzax02_packed_chunk_append(
                self.epoch_first_slot,
                slice,
                &mut self.chunk_scratch,
                &mut out.postings_buf,
            )?;
            self.ensure_spill_if_large(out)?;
            len
        };
        out.postings_len += u64::from(byte_len);
        out.total_chunks += 1;
        self.account_skips.push(Bzax02SkipBlock {
            first_slot_rel,
            last_slot_rel,
            byte_offset,
            byte_len,
            tx_count: slice.len() as u32,
        });
        Ok(())
    }

    #[inline]
    fn finish_account_record(
        &mut self,
        out: &mut Bzax02EncodedBucket,
        pubkey: Pubkey32,
        first_slot_rel: u32,
        last_slot_rel: u32,
        tx_count_u64: u64,
    ) -> io::Result<()> {
        let abs_first = self.epoch_first_slot + u64::from(first_slot_rel);
        let abs_last = self.epoch_first_slot + u64::from(last_slot_rel);
        out.first_slot = out.first_slot.min(abs_first);
        out.last_slot = out.last_slot.max(abs_last);

        let tx_count = u32::try_from(tx_count_u64).unwrap_or(u32::MAX);
        let rec = if self.account_skips.len() == 1 {
            let only = self.account_skips[0];
            Bzax02AccountRecord {
                pubkey,
                data_offset: only.byte_offset,
                data_len: only.byte_len,
                tx_count,
                first_slot_rel,
                last_slot_rel,
                is_multi_skip: false,
            }
        } else {
            let start_off = out.skips_buf.len() as u64;
            let mut sbuf = [0u8; BZAX02_SKIP_RECORD_BYTES];
            out.skips_buf
                .reserve(self.account_skips.len() * BZAX02_SKIP_RECORD_BYTES);
            for skip in &self.account_skips {
                skip.encode_into(&mut sbuf);
                out.skips_buf.extend_from_slice(&sbuf);
            }
            let data_len = u32::try_from(self.account_skips.len() * BZAX02_SKIP_RECORD_BYTES)
                .map_err(|_| io::Error::other("skip table length exceeds u32::MAX"))?;
            out.multi_skip_accounts += 1;
            Bzax02AccountRecord {
                pubkey,
                data_offset: start_off,
                data_len,
                tx_count,
                first_slot_rel,
                last_slot_rel,
                is_multi_skip: true,
            }
        };

        let mut abuf = [0u8; BZAX02_ACCOUNT_RECORD_BYTES];
        rec.encode_into(&mut abuf);
        out.accounts_buf.extend_from_slice(&abuf);
        out.prefix_counts[pubkey[1] as usize] += 1;
        out.account_count += 1;
        out.total_postings += tx_count_u64;
        Ok(())
    }

    /// Zero-copy fast path: encode one account directly from its contiguous, strictly ascending
    /// `&[u64]` `packed_locs` slice (no copying into intermediate buffers!).
    pub fn encode_account_packed_slice(
        &mut self,
        out: &mut Bzax02EncodedBucket,
        pubkey: Pubkey32,
        packed_locs: &[u64],
    ) -> io::Result<()> {
        let n = packed_locs.len();
        if n == 0 {
            return Ok(());
        }
        self.account_skips.clear();
        let acct_first_rel = unpack_bzax02_slot_rel(packed_locs[0]);
        let acct_last_rel = unpack_bzax02_slot_rel(packed_locs[n - 1]);

        // Ultra-fast single-chunk check (~99.3% of all accounts!):
        // if `n <= chunk_max_txs` and `acct_last_rel - acct_first_rel < chunk_max_slots`,
        // it is mathematically guaranteed to fit in 1 single chunk!
        if n <= self.chunk_max_txs
            && (acct_last_rel - acct_first_rel) < (self.chunk_max_slots as u32)
        {
            self.emit_chunk_slice(out, acct_first_rel, acct_last_rel, packed_locs)?;
            return self.finish_account_record(
                out,
                pubkey,
                acct_first_rel,
                acct_last_rel,
                n as u64,
            );
        }

        // General multi-chunk slice scan (still zero-copy directly on `&packed_locs[start..i]`)!
        let mut chunk_start = 0usize;
        let mut chunk_first_rel = acct_first_rel;
        let mut chunk_last_rel = acct_first_rel;
        let mut chunk_distinct_slots = 1usize;

        for (i, &p) in packed_locs.iter().enumerate().skip(1) {
            let sr = unpack_bzax02_slot_rel(p);
            if sr != chunk_last_rel {
                if chunk_distinct_slots >= self.chunk_max_slots
                    || (i - chunk_start) >= self.chunk_max_txs
                {
                    self.emit_chunk_slice(
                        out,
                        chunk_first_rel,
                        chunk_last_rel,
                        &packed_locs[chunk_start..i],
                    )?;
                    chunk_start = i;
                    chunk_first_rel = sr;
                    chunk_distinct_slots = 1;
                } else {
                    chunk_distinct_slots += 1;
                }
                chunk_last_rel = sr;
            }
        }
        if chunk_start < n {
            self.emit_chunk_slice(
                out,
                chunk_first_rel,
                chunk_last_rel,
                &packed_locs[chunk_start..n],
            )?;
        }

        self.finish_account_record(out, pubkey, acct_first_rel, acct_last_rel, n as u64)
    }

    /// Start streaming an account across multiple sequential run slices (mega-bucket path).
    pub fn begin_account(&mut self, pubkey: Pubkey32) -> io::Result<()> {
        if self.active_pubkey.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "previous account not finished in Bzax02BucketEncoder",
            ));
        }
        self.active_pubkey = Some(pubkey);
        self.active_packed.clear();
        self.account_skips.clear();
        self.active_first_slot_rel = 0;
        self.active_last_slot_rel = 0;
        self.active_last_packed = None;
        self.active_tx_count = 0;
        self.active_chunk_first_slot_rel = 0;
        self.active_chunk_last_slot_rel = 0;
        self.active_chunk_distinct_slots = 0;
        Ok(())
    }

    /// Push a strictly ascending slice of `packed_loc` values for the active streaming account.
    pub fn push_packed_slice(
        &mut self,
        out: &mut Bzax02EncodedBucket,
        slice: &[u64],
    ) -> io::Result<()> {
        for &p in slice {
            if let Some(prev) = self.active_last_packed {
                if (p >> 1) == (prev >> 1) {
                    if let Some(last) = self.active_packed.last_mut() {
                        *last |= p & 1;
                    }
                    continue;
                }
                if (p >> 1) < (prev >> 1) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "BZAX02 streaming postings must be monotonically ascending",
                    ));
                }
            }
            let sr = unpack_bzax02_slot_rel(p);
            if self.active_tx_count == 0 {
                self.active_first_slot_rel = sr;
            }
            self.active_last_slot_rel = sr;
            self.active_last_packed = Some(p);
            self.active_tx_count += 1;

            if self.active_packed.is_empty() {
                self.active_chunk_first_slot_rel = sr;
                self.active_chunk_last_slot_rel = sr;
                self.active_chunk_distinct_slots = 1;
            } else if sr != self.active_chunk_last_slot_rel {
                if self.active_chunk_distinct_slots >= self.chunk_max_slots
                    || self.active_packed.len() >= self.chunk_max_txs
                {
                    let fs = self.active_chunk_first_slot_rel;
                    let ls = self.active_chunk_last_slot_rel;
                    let mut tmp = std::mem::take(&mut self.active_packed);
                    let res = self.emit_chunk_slice(out, fs, ls, &tmp);
                    tmp.clear();
                    self.active_packed = tmp;
                    res?;
                    self.active_chunk_first_slot_rel = sr;
                    self.active_chunk_distinct_slots = 1;
                } else {
                    self.active_chunk_distinct_slots += 1;
                }
                self.active_chunk_last_slot_rel = sr;
            }
            self.active_packed.push(p);
        }
        Ok(())
    }

    pub fn finish_account(&mut self, out: &mut Bzax02EncodedBucket) -> io::Result<()> {
        let Some(pubkey) = self.active_pubkey.take() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "finish_account called with no active account",
            ));
        };
        if self.active_tx_count == 0 {
            return Ok(());
        }
        if !self.active_packed.is_empty() {
            let fs = self.active_chunk_first_slot_rel;
            let ls = self.active_chunk_last_slot_rel;
            let mut tmp = std::mem::take(&mut self.active_packed);
            let res = self.emit_chunk_slice(out, fs, ls, &tmp);
            tmp.clear();
            self.active_packed = tmp;
            res?;
        }
        let f_rel = self.active_first_slot_rel;
        let l_rel = self.active_last_slot_rel;
        let cnt = self.active_tx_count;
        self.finish_account_record(out, pubkey, f_rel, l_rel, cnt)
    }

    /// Flush any spilled postings temp file before handing `out` to the ordered committer.
    pub fn finish_bucket(&mut self) -> io::Result<()> {
        if let Some(mut sw) = self.spill_writer.take() {
            sw.flush()?;
        }
        Ok(())
    }
}

pub struct Bzax02EpochWriter {
    output_dir: PathBuf,
    epoch: u64,
    epoch_first_slot: u64,
    votes_excluded: bool,
    sync: bool,
    chunk_max_slots: usize,
    chunk_max_txs: usize,
    accounts_writer: BufWriter<File>,
    postings_writer: BufWriter<File>,
    skips_writer: BufWriter<File>,
    postings_offset: u64,
    skips_offset: u64,
    account_count: u64,
    multi_skip_accounts: u64,
    total_postings: u64,
    total_chunks: u64,
    first_slot: u64,
    last_slot: u64,
    prefix_counts: Vec<u64>,
    prev_pubkey: Option<Pubkey32>,
    // Reusable zero-alloc scratch buffers across all accounts
    chunk_packed: Vec<u64>,
    chunk_scratch: Bzax02ChunkEncoderScratch,
    encode_buf: Vec<u8>,
    account_skips: Vec<Bzax02SkipBlock>,
    // Streaming per-account state (supports 400M+ postings in < 1 MiB RAM)
    active_pubkey: Option<Pubkey32>,
    active_first_slot: u64,
    active_last_slot: u64,
    active_last_loc: Option<TxLocator>,
    active_tx_count: u64,
    active_chunk_first_slot: u64,
    active_chunk_last_slot: u64,
    active_chunk_distinct_slots: usize,
}

impl Bzax02EpochWriter {
    pub fn create(
        output_dir: impl AsRef<Path>,
        epoch: u64,
        epoch_first_slot: u64,
        votes_excluded: bool,
        sync: bool,
    ) -> io::Result<Self> {
        let output_dir = output_dir.as_ref().to_path_buf();
        fs::create_dir_all(&output_dir)?;

        let mut accounts_file = File::create(output_dir.join(BZAX02_ACCOUNTS_FILE))?;
        let zero_hdr = vec![0u8; BZAX02_ACCOUNTS_HEADER_BYTES];
        accounts_file.write_all(&zero_hdr)?;

        let mut postings_file = File::create(output_dir.join(BZAX02_POSTINGS_FILE))?;
        postings_file.write_all(&encode_bzax02_postings_header())?;

        let mut skips_file = File::create(output_dir.join(BZAX02_SKIPS_FILE))?;
        skips_file.write_all(&encode_bzax02_skips_header())?;

        Ok(Self {
            output_dir,
            epoch,
            epoch_first_slot,
            votes_excluded,
            sync,
            chunk_max_slots: BZAX02_DEFAULT_CHUNK_SLOTS,
            chunk_max_txs: BZAX02_DEFAULT_CHUNK_MAX_TXS,
            accounts_writer: BufWriter::with_capacity(4 * 1024 * 1024, accounts_file),
            postings_writer: BufWriter::with_capacity(8 * 1024 * 1024, postings_file),
            skips_writer: BufWriter::with_capacity(2 * 1024 * 1024, skips_file),
            postings_offset: BZAX02_POSTINGS_HEADER_BYTES as u64,
            skips_offset: BZAX02_SKIPS_HEADER_BYTES as u64,
            account_count: 0,
            multi_skip_accounts: 0,
            total_postings: 0,
            total_chunks: 0,
            first_slot: u64::MAX,
            last_slot: 0,
            prefix_counts: vec![0u64; 65_536],
            prev_pubkey: None,
            chunk_packed: Vec::with_capacity(512),
            chunk_scratch: Bzax02ChunkEncoderScratch::with_default_capacity(),
            encode_buf: Vec::with_capacity(16 * 1024),
            account_skips: Vec::with_capacity(16),
            active_pubkey: None,
            active_first_slot: u64::MAX,
            active_last_slot: 0,
            active_last_loc: None,
            active_tx_count: 0,
            active_chunk_first_slot: 0,
            active_chunk_last_slot: 0,
            active_chunk_distinct_slots: 0,
        })
    }

    /// Commit one pre-encoded 8-bit prefix bucket (`bucket_idx = 0..=255` in ascending order),
    /// relocating `data_offset`/`byte_offset` in-place and streaming straight to disk with zero
    /// extra allocations.
    pub fn append_encoded_bucket(
        &mut self,
        bucket: &mut Bzax02EncodedBucket,
        copy_buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        if bucket.account_count == 0 {
            if let Some(sp) = bucket.postings_spill_path.take() {
                let _ = fs::remove_file(sp);
            }
            return Ok(());
        }
        let postings_base = self.postings_offset;
        let skips_base = self.skips_offset;

        for rec in bucket
            .accounts_buf
            .chunks_exact_mut(BZAX02_ACCOUNT_RECORD_BYTES)
        {
            let packed_last = u32::from_le_bytes(rec[52..56].try_into().unwrap());
            let is_multi = (packed_last & BZAX02_MULTI_SKIP_BIT) != 0;
            let rel_off = u64::from_le_bytes(rec[32..40].try_into().unwrap());
            let abs_off = rel_off + if is_multi { skips_base } else { postings_base };
            rec[32..40].copy_from_slice(&abs_off.to_le_bytes());
        }

        for skip in bucket.skips_buf.chunks_exact_mut(BZAX02_SKIP_RECORD_BYTES) {
            let rel_off = u64::from_le_bytes(skip[8..16].try_into().unwrap());
            let abs_off = rel_off + postings_base;
            skip[8..16].copy_from_slice(&abs_off.to_le_bytes());
        }

        self.accounts_writer.write_all(&bucket.accounts_buf)?;
        if !bucket.skips_buf.is_empty() {
            self.skips_writer.write_all(&bucket.skips_buf)?;
            self.skips_offset += bucket.skips_buf.len() as u64;
        }
        if let Some(spill_path) = bucket.postings_spill_path.take() {
            let mut f = File::open(&spill_path)?;
            if copy_buf.len() < 1024 * 1024 {
                copy_buf.resize(1024 * 1024, 0);
            }
            loop {
                let n = f.read(copy_buf)?;
                if n == 0 {
                    break;
                }
                self.postings_writer.write_all(&copy_buf[..n])?;
            }
            drop(f);
            let _ = fs::remove_file(&spill_path);
        } else if !bucket.postings_buf.is_empty() {
            self.postings_writer.write_all(&bucket.postings_buf)?;
        }
        self.postings_offset += bucket.postings_len;

        let p_base = usize::from(bucket.bucket_idx) * 256;
        for (dst, &cnt) in self.prefix_counts[p_base..p_base + 256]
            .iter_mut()
            .zip(bucket.prefix_counts.iter())
        {
            *dst += cnt;
        }

        self.account_count += bucket.account_count;
        self.multi_skip_accounts += bucket.multi_skip_accounts;
        self.total_postings += bucket.total_postings;
        self.total_chunks += bucket.total_chunks;
        self.first_slot = self.first_slot.min(bucket.first_slot);
        self.last_slot = self.last_slot.max(bucket.last_slot);
        Ok(())
    }

    pub fn set_chunk_limits(&mut self, max_slots: usize, max_txs: usize) {
        self.chunk_max_slots = max_slots.max(1);
        self.chunk_max_txs = max_txs.max(1);
    }

    /// Start streaming postings for `pubkey` (must be strictly greater than previous account).
    pub fn begin_account(&mut self, pubkey: Pubkey32) -> io::Result<()> {
        if self.active_pubkey.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "previous BZAX02 account was not finished before begin_account",
            ));
        }
        if let Some(prev) = self.prev_pubkey
            && pubkey <= prev
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BZAX02 accounts must be written in strictly ascending pubkey order",
            ));
        }
        self.active_pubkey = Some(pubkey);
        self.active_first_slot = u64::MAX;
        self.active_last_slot = 0;
        self.active_last_loc = None;
        self.active_tx_count = 0;
        self.active_chunk_first_slot = 0;
        self.active_chunk_last_slot = 0;
        self.active_chunk_distinct_slots = 0;
        self.chunk_packed.clear();
        self.account_skips.clear();
        Ok(())
    }

    /// Push one posting for the currently active account (monotonically ascending; duplicates skipped).
    #[inline]
    pub fn push_posting(&mut self, loc: TxLocator, err: bool) -> io::Result<()> {
        if let Some(prev_loc) = self.active_last_loc {
            if loc == prev_loc {
                if let Some(last) = self.chunk_packed.last_mut() {
                    *last |= u64::from(err);
                }
                return Ok(());
            }
            if loc < prev_loc {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "BZAX02 postings for an account must be monotonically ascending",
                ));
            }
        }
        let slot = loc.slot();
        if slot < self.epoch_first_slot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "posting slot {slot} < epoch_first_slot {}",
                    self.epoch_first_slot
                ),
            ));
        }
        let slot_rel = u32::try_from(slot - self.epoch_first_slot)
            .map_err(|_| io::Error::other("slot_rel overflow"))?;
        if self.active_tx_count == 0 {
            self.active_first_slot = slot;
        }
        self.active_last_slot = slot;
        self.active_last_loc = Some(loc);
        self.active_tx_count += 1;

        if self.chunk_packed.is_empty() {
            self.active_chunk_first_slot = slot;
            self.active_chunk_last_slot = slot;
            self.active_chunk_distinct_slots = 1;
        } else if slot != self.active_chunk_last_slot {
            if self.active_chunk_distinct_slots >= self.chunk_max_slots
                || self.chunk_packed.len() >= self.chunk_max_txs
            {
                let fs = self.active_chunk_first_slot;
                let ls = self.active_chunk_last_slot;
                self.flush_chunk(fs, ls)?;
                self.active_chunk_first_slot = slot;
                self.active_chunk_distinct_slots = 1;
            } else {
                self.active_chunk_distinct_slots += 1;
            }
            self.active_chunk_last_slot = slot;
        }
        self.chunk_packed
            .push(pack_bzax02_loc(slot_rel, loc.tx_index(), err));
        Ok(())
    }

    /// Finish streaming postings for the currently active account and emit its `accounts.idx` row.
    pub fn finish_account(&mut self) -> io::Result<()> {
        let Some(pubkey) = self.active_pubkey.take() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "finish_account called with no active account",
            ));
        };
        if self.active_tx_count == 0 {
            return Ok(());
        }
        if !self.chunk_packed.is_empty() {
            let fs = self.active_chunk_first_slot;
            let ls = self.active_chunk_last_slot;
            self.flush_chunk(fs, ls)?;
        }

        self.first_slot = self.first_slot.min(self.active_first_slot);
        self.last_slot = self.last_slot.max(self.active_last_slot);

        let first_slot_rel = u32::try_from(self.active_first_slot - self.epoch_first_slot)
            .map_err(|_| io::Error::other("first_slot_rel overflow"))?;
        let last_slot_rel = u32::try_from(self.active_last_slot - self.epoch_first_slot)
            .map_err(|_| io::Error::other("last_slot_rel overflow"))?;
        let tx_count = u32::try_from(self.active_tx_count).unwrap_or(u32::MAX);

        let rec = if self.account_skips.len() == 1 {
            let only = self.account_skips[0];
            Bzax02AccountRecord {
                pubkey,
                data_offset: only.byte_offset,
                data_len: only.byte_len,
                tx_count,
                first_slot_rel,
                last_slot_rel,
                is_multi_skip: false,
            }
        } else {
            let start_off = self.skips_offset;
            let mut sbuf = [0u8; BZAX02_SKIP_RECORD_BYTES];
            for skip in &self.account_skips {
                skip.encode_into(&mut sbuf);
                self.skips_writer.write_all(&sbuf)?;
                self.skips_offset += BZAX02_SKIP_RECORD_BYTES as u64;
            }
            let data_len = u32::try_from(self.account_skips.len() * BZAX02_SKIP_RECORD_BYTES)
                .map_err(|_| io::Error::other("skip table length exceeds u32::MAX"))?;
            self.multi_skip_accounts += 1;
            Bzax02AccountRecord {
                pubkey,
                data_offset: start_off,
                data_len,
                tx_count,
                first_slot_rel,
                last_slot_rel,
                is_multi_skip: true,
            }
        };

        let mut abuf = [0u8; BZAX02_ACCOUNT_RECORD_BYTES];
        rec.encode_into(&mut abuf);
        self.accounts_writer.write_all(&abuf)?;

        self.prefix_counts[pubkey_prefix_16(&pubkey)] += 1;
        self.account_count += 1;
        self.total_postings += self.active_tx_count;
        self.prev_pubkey = Some(pubkey);
        Ok(())
    }

    /// Write one account's deduplicated, strictly ascending `(TxLocator, err)` postings.
    /// Accounts must be provided in strictly ascending `pubkey: [u8; 32]` order.
    pub fn write_account(
        &mut self,
        pubkey: Pubkey32,
        postings: &[(TxLocator, bool)],
    ) -> io::Result<()> {
        if postings.is_empty() {
            return Ok(());
        }
        self.begin_account(pubkey)?;
        for &(loc, err) in postings {
            self.push_posting(loc, err)?;
        }
        self.finish_account()
    }

    fn flush_chunk(&mut self, first_slot: u64, last_slot: u64) -> io::Result<()> {
        self.encode_buf.clear();
        let byte_len = encode_bzax02_packed_chunk_append(
            self.epoch_first_slot,
            &self.chunk_packed,
            &mut self.chunk_scratch,
            &mut self.encode_buf,
        )?;
        let tx_count = u32::try_from(self.chunk_packed.len())
            .map_err(|_| io::Error::other("posting chunk tx count exceeds u32::MAX"))?;
        let byte_offset = self.postings_offset;
        self.postings_writer.write_all(&self.encode_buf)?;
        self.postings_offset += u64::from(byte_len);
        self.account_skips.push(Bzax02SkipBlock {
            first_slot_rel: (first_slot - self.epoch_first_slot) as u32,
            last_slot_rel: (last_slot - self.epoch_first_slot) as u32,
            byte_offset,
            byte_len,
            tx_count,
        });
        self.total_chunks += 1;
        self.chunk_packed.clear();
        Ok(())
    }

    pub fn finish(
        mut self,
        blocks: u64,
        transactions: u64,
        block_times: Option<&[i64]>,
        pda_stats: Option<&Bzpd01Stats>,
    ) -> io::Result<Bzax02EpochMeta> {
        self.postings_writer.flush()?;
        let postings_file = self
            .postings_writer
            .into_inner()
            .map_err(|e| e.into_error())?;
        if self.sync {
            postings_file.sync_all()?;
        }
        let postings_bin_bytes = postings_file.metadata()?.len();
        drop(postings_file);

        self.skips_writer.flush()?;
        let skips_file = self.skips_writer.into_inner().map_err(|e| e.into_error())?;
        if self.sync {
            skips_file.sync_all()?;
        }
        let skips_bin_bytes = skips_file.metadata()?.len();
        drop(skips_file);

        let mut block_times_bin_bytes = 0u64;
        if let Some(times) = block_times {
            let bt_path = self.output_dir.join(BZAX02_BLOCK_TIMES_FILE);
            let mut bt_w = BufWriter::with_capacity(1024 * 1024, File::create(&bt_path)?);
            let hdr = encode_bzax02_block_times_header(
                self.epoch_first_slot,
                u32::try_from(times.len())
                    .map_err(|_| io::Error::other("block_times too large"))?,
            );
            bt_w.write_all(&hdr)?;
            for &t in times {
                bt_w.write_all(&t.to_le_bytes())?;
            }
            bt_w.flush()?;
            let bt_f = bt_w.into_inner().map_err(|e| e.into_error())?;
            if self.sync {
                bt_f.sync_all()?;
            }
            block_times_bin_bytes = bt_f.metadata()?.len();
        }

        let mut flags = 0u32;
        if self.votes_excluded {
            flags |= BZAX02_FLAG_VOTES_EXCLUDED;
        }
        if block_times.is_some() {
            flags |= BZAX02_FLAG_HAS_BLOCK_TIMES;
        }
        if self.multi_skip_accounts > 0 {
            flags |= BZAX02_FLAG_HAS_SKIP_TABLE;
        }
        if pda_stats.is_some() {
            flags |= BZAX02_FLAG_HAS_PDA_INDEX;
        }

        let (first_slot, last_slot) = if self.account_count == 0 {
            (0, 0)
        } else {
            (self.first_slot, self.last_slot)
        };

        let header = Bzax02AccountsHeader {
            version: BZAX02_VERSION,
            flags,
            epoch: self.epoch,
            epoch_first_slot: self.epoch_first_slot,
            first_slot,
            last_slot,
            account_count: self.account_count,
            total_postings: self.total_postings,
        };

        let mut hdr_bytes = Vec::with_capacity(BZAX02_ACCOUNTS_HEADER_BYTES);
        hdr_bytes.extend_from_slice(&header.encode());
        let mut acc = 0u64;
        for &cnt in &self.prefix_counts {
            hdr_bytes.extend_from_slice(&acc.to_le_bytes());
            acc += cnt;
        }
        hdr_bytes.extend_from_slice(&acc.to_le_bytes());
        debug_assert_eq!(hdr_bytes.len(), BZAX02_ACCOUNTS_HEADER_BYTES);
        debug_assert_eq!(acc, self.account_count);

        self.accounts_writer.flush()?;
        let mut accounts_file = self
            .accounts_writer
            .into_inner()
            .map_err(|e| e.into_error())?;
        accounts_file.seek(SeekFrom::Start(0))?;
        accounts_file.write_all(&hdr_bytes)?;
        if self.sync {
            accounts_file.sync_all()?;
        }
        let accounts_idx_bytes = accounts_file.metadata()?.len();
        drop(accounts_file);

        let meta = Bzax02EpochMeta {
            schema: BZAX02_META_SCHEMA.to_owned(),
            epoch: self.epoch,
            epoch_first_slot: self.epoch_first_slot,
            first_slot,
            last_slot,
            blocks,
            transactions,
            accounts: self.account_count,
            multi_skip_accounts: self.multi_skip_accounts,
            total_postings: self.total_postings,
            total_chunks: self.total_chunks,
            votes_excluded: self.votes_excluded,
            has_pda_index: pda_stats.is_some(),
            accounts_idx_bytes,
            postings_bin_bytes,
            skips_bin_bytes,
            block_times_bin_bytes,
            pda_wallets: pda_stats.map_or(0, |s| s.wallet_count),
            pda_links: pda_stats.map_or(0, |s| s.link_count),
            pda_programs: pda_stats.map_or(0, |s| s.program_count),
        };
        fs::write(
            self.output_dir.join(BZAX02_META_FILE),
            serde_json::to_vec_pretty(&meta)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
        )?;
        Ok(meta)
    }
}

// ---------------------------------------------------------------------------
// BZAX02 Single-Epoch Lock-Free `pread` Reader
// ---------------------------------------------------------------------------

pub struct Bzax02EpochReader {
    dir: PathBuf,
    header: Bzax02AccountsHeader,
    prefix: Vec<u64>,
    accounts_file: File,
    postings_file: File,
    skips_file: Option<File>,
    block_times_file: Option<(File, u32)>,
    pda_reader: Option<Bzpd01Reader>,
    disk_bytes: u64,
}

impl Bzax02EpochReader {
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        let accounts_file = File::open(dir.join(BZAX02_ACCOUNTS_FILE))?;
        let accounts_len = accounts_file.metadata()?.len();
        let mut hdr_buf = vec![0u8; BZAX02_ACCOUNTS_HEADER_BYTES];
        read_exact_at_file(&accounts_file, &mut hdr_buf, 0)?;
        let header = Bzax02AccountsHeader::decode(&hdr_buf[..64])?;
        let prefix = decode_prefix_table_16(&hdr_buf[64..], header.account_count)?;
        let expected_accounts_len = BZAX02_ACCOUNTS_HEADER_BYTES as u64
            + header.account_count * (BZAX02_ACCOUNT_RECORD_BYTES as u64);
        if accounts_len < expected_accounts_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("BZAX02 accounts.idx truncated: {accounts_len} < {expected_accounts_len}"),
            ));
        }

        let postings_file = File::open(dir.join(BZAX02_POSTINGS_FILE))?;
        let postings_len = postings_file.metadata()?.len();
        let mut phdr = [0u8; BZAX02_POSTINGS_HEADER_BYTES];
        read_exact_at_file(&postings_file, &mut phdr, 0)?;
        if &phdr[0..8] != BZAX02_POSTINGS_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid BZAX02 postings.bin magic",
            ));
        }

        let mut disk_bytes = accounts_len + postings_len;

        let skips_path = dir.join(BZAX02_SKIPS_FILE);
        let skips_file = if skips_path.is_file() {
            let f = File::open(&skips_path)?;
            let len = f.metadata()?.len();
            let mut shdr = [0u8; BZAX02_SKIPS_HEADER_BYTES];
            read_exact_at_file(&f, &mut shdr, 0)?;
            if &shdr[0..8] != BZAX02_SKIPS_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid BZAX02 skips.bin magic",
                ));
            }
            disk_bytes += len;
            Some(f)
        } else {
            None
        };

        let bt_path = dir.join(BZAX02_BLOCK_TIMES_FILE);
        let block_times_file = if bt_path.is_file() {
            let f = File::open(&bt_path)?;
            let len = f.metadata()?.len();
            let mut bthdr = [0u8; BZAX02_BLOCK_TIMES_HEADER_BYTES];
            read_exact_at_file(&f, &mut bthdr, 0)?;
            if &bthdr[0..8] != BZAX02_BLOCK_TIMES_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid BZAX02 block_times.bin magic",
                ));
            }
            let slot_count = u32::from_le_bytes(bthdr[12..16].try_into().unwrap());
            disk_bytes += len;
            Some((f, slot_count))
        } else {
            None
        };

        let pda_reader = if Bzpd01Reader::exists_in(&dir) {
            let r = Bzpd01Reader::open(&dir)?;
            disk_bytes += r.disk_bytes;
            Some(r)
        } else {
            None
        };

        Ok(Self {
            dir,
            header,
            prefix,
            accounts_file,
            postings_file,
            skips_file,
            block_times_file,
            pda_reader,
            disk_bytes,
        })
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.header.epoch
    }

    #[inline]
    pub fn header(&self) -> Bzax02AccountsHeader {
        self.header
    }

    #[inline]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[inline]
    pub fn disk_bytes(&self) -> u64 {
        self.disk_bytes
    }

    #[inline]
    pub fn pda_reader(&self) -> Option<&Bzpd01Reader> {
        self.pda_reader.as_ref()
    }

    /// True if `[self.first_slot, self.last_slot]` intersects `bounds`'s `(cursor, until_cursor)` window.
    #[inline]
    pub fn intersects_bounds(&self, bounds: ParsedAddressQueryBounds) -> bool {
        if self.header.account_count == 0 {
            return false;
        }
        let (min_slot, max_slot) = if bounds.descending {
            (
                bounds.until_cursor.map(|u| u.slot()).unwrap_or(0),
                bounds.cursor.map(|c| c.slot()).unwrap_or(u64::MAX),
            )
        } else {
            (
                bounds.cursor.map(|c| c.slot()).unwrap_or(0),
                bounds.until_cursor.map(|u| u.slot()).unwrap_or(u64::MAX),
            )
        };
        self.header.last_slot >= min_slot && self.header.first_slot <= max_slot
    }

    /// Look up one account in `accounts.idx`, reusing `bucket_cache` across lookups that hit
    /// the same 16-bit pubkey prefix (1 `pread` per distinct prefix!).
    pub fn lookup_account(
        &self,
        pubkey: &Pubkey32,
        bucket_cache: &mut Option<(u16, Vec<u8>)>,
    ) -> io::Result<Option<Bzax02AccountRecord>> {
        let Some((start, end)) = bzax02_account_bucket_byte_range(&self.prefix, pubkey) else {
            return Ok(None);
        };
        let p16 = u16::from_be_bytes([pubkey[0], pubkey[1]]);
        let needs_read = match bucket_cache {
            Some((cached_p16, _)) => *cached_p16 != p16,
            None => true,
        };
        if needs_read {
            let len = (end - start) as usize;
            let mut buf = bucket_cache
                .take()
                .map(|(_, mut v)| {
                    v.resize(len, 0);
                    v
                })
                .unwrap_or_else(|| vec![0u8; len]);
            read_exact_at_file(&self.accounts_file, &mut buf, start)?;
            *bucket_cache = Some((p16, buf));
        }
        let (_, buf) = bucket_cache.as_ref().unwrap();
        Ok(search_bzax02_account_bucket(buf, pubkey))
    }

    #[inline]
    pub fn lookup_block_time(&self, slot: u64) -> io::Result<Option<i64>> {
        let Some((ref f, slot_count)) = self.block_times_file else {
            return Ok(None);
        };
        let Some(rel) = slot.checked_sub(self.header.epoch_first_slot) else {
            return Ok(None);
        };
        if rel >= u64::from(slot_count) {
            return Ok(None);
        }
        let mut buf = [0u8; 8];
        let off = BZAX02_BLOCK_TIMES_HEADER_BYTES as u64 + rel * 8;
        read_exact_at_file(f, &mut buf, off)?;
        let bt = i64::from_le_bytes(buf);
        Ok((bt != i64::MIN).then_some(bt))
    }

    /// Resolve an account's skip blocks (0 `pread` for inline single-chunk accounts, 1 `pread`
    /// in `skips.bin` for hot multi-chunk accounts).
    pub fn resolve_skip_blocks(
        &self,
        rec: &Bzax02AccountRecord,
    ) -> io::Result<Vec<ShardSkipBlock>> {
        if !rec.is_multi_skip {
            return Ok(vec![rec.as_single_skip_block(self.header.epoch_first_slot)]);
        }
        let Some(ref skips_file) = self.skips_file else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "multi-skip account record references missing skips.bin",
            ));
        };
        let mut buf = vec![0u8; rec.data_len as usize];
        read_exact_at_file(skips_file, &mut buf, rec.data_offset)?;
        decode_bzax02_skip_blocks(&buf, self.header.epoch_first_slot)
    }

    /// Read postings for `rec` overlapping `bounds` into `out` (in query direction), stopping
    /// early as soon as `distinct_slots > target_max_slots`.
    #[allow(clippy::too_many_arguments)]
    pub fn read_account_postings_into(
        &self,
        rec: &Bzax02AccountRecord,
        bounds: ParsedAddressQueryBounds,
        need_block_times: bool,
        distinct_slots: &mut usize,
        last_slot: &mut Option<u64>,
        raw_buf: &mut Vec<u8>,
        decoded_buf: &mut Vec<AccountTxPosting>,
        out: &mut Vec<AccountTxPosting>,
    ) -> io::Result<bool> {
        // Quick slot-interval prune using `accounts.idx` bounds before touching skips/postings!
        let (min_slot, max_slot) = if bounds.descending {
            (
                bounds.until_cursor.map(|u| u.slot()).unwrap_or(0),
                bounds.cursor.map(|c| c.slot()).unwrap_or(u64::MAX),
            )
        } else {
            (
                bounds.cursor.map(|c| c.slot()).unwrap_or(0),
                bounds.until_cursor.map(|u| u.slot()).unwrap_or(u64::MAX),
            )
        };
        let acct_first = rec.first_slot(self.header.epoch_first_slot);
        let acct_last = rec.last_slot(self.header.epoch_first_slot);
        if acct_last < min_slot || acct_first > max_slot {
            return Ok(false);
        }

        let blocks = self.resolve_skip_blocks(rec)?;
        let selected = select_overlapping_blocks(&blocks, bounds);
        let start_out_len = out.len();
        let mut reached_limit = false;

        for blk in selected {
            raw_buf.resize(blk.byte_len as usize, 0);
            read_exact_at_file(&self.postings_file, raw_buf, blk.byte_offset)?;
            decode_bzax_skip_block_into(raw_buf, Some(blk.tx_count), decoded_buf)?;
            if append_decoded_block_postings_slice(
                decoded_buf,
                bounds,
                distinct_slots,
                last_slot,
                out,
            ) {
                reached_limit = true;
                break;
            }
        }

        // Fill `block_time` lazily only for the returned slice (1 O(1) lookup per distinct slot!).
        if need_block_times && self.block_times_file.is_some() && out.len() > start_out_len {
            let mut cached_slot = u64::MAX;
            let mut cached_bt: Option<i64> = None;
            for item in &mut out[start_out_len..] {
                let s = item.locator.slot();
                if s != cached_slot {
                    cached_bt = self.lookup_block_time(s)?;
                    cached_slot = s;
                }
                item.block_time = cached_bt;
            }
        }

        Ok(reached_limit)
    }
}

// ---------------------------------------------------------------------------
// Multi-Epoch + Global PDA Catalog (`AddressTxStore`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EpochAddressCatalogStats {
    pub epochs: Vec<u64>,
    pub epoch_count: usize,
    pub total_accounts_sum: u64,
    pub total_postings: u64,
    pub total_disk_bytes: u64,
    pub global_pda: Option<Bzpd01Stats>,
    pub embedded_pda_epochs: Vec<u64>,
}

/// Multi-epoch `BZAX02` address + `BZPD01` wallet→PDA catalog implementing [`AddressTxStore`].
pub struct EpochAddressCatalog {
    /// Mounted epoch readers sorted strictly ascending by `epoch`.
    epochs: Vec<Arc<Bzax02EpochReader>>,
    /// Optional global cross-epoch `BZPD01` wallet→PDA catalog.
    global_pda: Option<Arc<Bzpd01Reader>>,
    max_pda_streams: usize,
}

impl EpochAddressCatalog {
    pub fn open(
        epoch_roots: &[PathBuf],
        explicit_epoch_dirs: &[PathBuf],
        global_pda_dir: Option<&Path>,
    ) -> io::Result<Self> {
        let mut by_epoch: HashMap<u64, Arc<Bzax02EpochReader>> = HashMap::new();

        for dir in explicit_epoch_dirs {
            if dir.join(BZAX02_ACCOUNTS_FILE).is_file() {
                let reader = Arc::new(Bzax02EpochReader::open(dir)?);
                by_epoch.insert(reader.epoch(), reader);
            }
        }

        for root in epoch_roots {
            if root.join(BZAX02_ACCOUNTS_FILE).is_file() {
                let reader = Arc::new(Bzax02EpochReader::open(root)?);
                by_epoch.insert(reader.epoch(), reader);
                continue;
            }
            if !root.is_dir() {
                continue;
            }
            for entry in fs::read_dir(root)? {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_string_lossy().starts_with('.') {
                    continue;
                }
                let path = entry.path();
                if path.is_dir()
                    && path.join(BZAX02_ACCOUNTS_FILE).is_file()
                    && path.join(BZAX02_META_FILE).is_file()
                {
                    let reader = Arc::new(Bzax02EpochReader::open(&path)?);
                    by_epoch.insert(reader.epoch(), reader);
                }
            }
        }

        let mut epochs: Vec<Arc<Bzax02EpochReader>> = by_epoch.into_values().collect();
        epochs.sort_unstable_by_key(|r| r.epoch());

        let global_pda = match global_pda_dir {
            Some(p) if Bzpd01Reader::exists_in(p) => Some(Arc::new(Bzpd01Reader::open(p)?)),
            Some(p) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("BZPD01 global PDA index not found in {}", p.display()),
                ));
            }
            None => None,
        };

        Ok(Self {
            epochs,
            global_pda,
            max_pda_streams: DEFAULT_MAX_PDA_STREAMS,
        })
    }

    pub fn set_max_pda_streams(&mut self, max: usize) {
        self.max_pda_streams = max.max(1);
    }

    pub fn epoch_count(&self) -> usize {
        self.epochs.len()
    }

    pub fn detailed_stats(&self) -> EpochAddressCatalogStats {
        let mut epochs_list = Vec::with_capacity(self.epochs.len());
        let mut embedded_pda_epochs = Vec::new();
        let mut total_accounts_sum = 0u64;
        let mut total_postings = 0u64;
        let mut total_disk_bytes = self.global_pda.as_ref().map_or(0, |p| p.disk_bytes);

        for ep in &self.epochs {
            epochs_list.push(ep.epoch());
            total_accounts_sum += ep.header().account_count;
            total_postings += ep.header().total_postings;
            total_disk_bytes += ep.disk_bytes();
            if ep.pda_reader().is_some() {
                embedded_pda_epochs.push(ep.epoch());
            }
        }

        EpochAddressCatalogStats {
            epochs: epochs_list,
            epoch_count: self.epochs.len(),
            total_accounts_sum,
            total_postings,
            total_disk_bytes,
            global_pda: self.global_pda.as_ref().map(|p| p.stats()),
            embedded_pda_epochs,
        }
    }

    /// Resolve deduplicated wallet → PDA links across the global `BZPD01` catalog (if mounted)
    /// and any embedded per-epoch `BZPD01` readers.
    fn resolve_wallet_pdas(&self, wallet: &Pubkey32) -> io::Result<Vec<RegisteredPda>> {
        let mut merged: HashMap<Pubkey32, RegisteredPda> = HashMap::new();
        let mut absorb = |list: Vec<RegisteredPda>| {
            for r in list {
                if r.pda == *wallet {
                    continue;
                }
                merged
                    .entry(r.pda)
                    .and_modify(|existing| {
                        existing.first_slot = existing.first_slot.min(r.first_slot);
                        existing.last_slot = existing.last_slot.max(r.last_slot);
                        if existing.owner_program == [0u8; 32] && r.owner_program != [0u8; 32] {
                            existing.owner_program = r.owner_program;
                        }
                        if existing.relation_kind == 0 && r.relation_kind != 0 {
                            existing.relation_kind = r.relation_kind;
                        }
                    })
                    .or_insert(r);
            }
        };

        if let Some(ref g) = self.global_pda {
            absorb(g.lookup_wallet(wallet)?);
        }
        // Scan embedded per-epoch PDA readers (newest first) if no global index covers them,
        // or to enrich with newly indexed epochs not yet merged into global.
        let global_last_epoch = self.global_pda.as_ref().map(|g| g.header().last_epoch);
        let global_first_epoch = self.global_pda.as_ref().map(|g| g.header().first_epoch);
        for ep in self.epochs.iter().rev() {
            if let Some(pda_r) = ep.pda_reader() {
                let covered_by_global = match (global_first_epoch, global_last_epoch) {
                    (Some(lo), Some(hi)) => ep.epoch() >= lo && ep.epoch() <= hi,
                    _ => false,
                };
                if !covered_by_global {
                    absorb(pda_r.lookup_wallet(wallet)?);
                }
            }
        }

        let mut out: Vec<RegisteredPda> = merged.into_values().collect();
        out.sort_unstable_by(|a, b| a.pda.cmp(&b.pda));
        Ok(out)
    }
}

impl AddressTxStore for EpochAddressCatalog {
    fn query_address_page(
        &self,
        req: &GetTransactionsForAddressRequestV1,
    ) -> io::Result<AddressTxPageV1> {
        let bounds = parse_request_bounds(req)?;
        if self.epochs.is_empty() {
            return Ok(AddressTxPageV1::empty(bounds.descending));
        }

        let include_related = !matches!(req.pda_scope, PdaScopeV1::None);
        let need_block_times = (req.flags & REQ_FLAG_INCLUDE_BLOCK_TIMES) != 0;

        // Build target stream descriptors: index 0 = base wallet, 1.. = filtered PDAs.
        struct TargetStream {
            pubkey: Pubkey32,
            related_meta: Option<RelatedAccountMeta>,
            first_slot: u64,
            last_slot: u64,
            items: Vec<AccountTxPosting>,
            distinct_slots: usize,
            last_seen_slot: Option<u64>,
            reached_limit: bool,
        }

        let mut targets: Vec<TargetStream> = Vec::with_capacity(16);
        targets.push(TargetStream {
            pubkey: req.pubkey,
            related_meta: None,
            first_slot: 0,
            last_slot: u64::MAX,
            items: Vec::new(),
            distinct_slots: 0,
            last_seen_slot: None,
            reached_limit: false,
        });

        match &req.pda_scope {
            PdaScopeV1::None => {}
            PdaScopeV1::All => {
                let pdas = self.resolve_wallet_pdas(&req.pubkey)?;
                for pda in pdas.into_iter().take(self.max_pda_streams) {
                    if pda.pda == req.pubkey
                        || !pda.intersects_cursor_window(
                            bounds.descending,
                            bounds.cursor,
                            bounds.until_cursor,
                        )
                    {
                        continue;
                    }
                    targets.push(TargetStream {
                        pubkey: pda.pda,
                        related_meta: Some(pda.to_meta()),
                        first_slot: pda.first_slot,
                        last_slot: pda.last_slot,
                        items: Vec::new(),
                        distinct_slots: 0,
                        last_seen_slot: None,
                        reached_limit: false,
                    });
                }
            }
            PdaScopeV1::ByPrograms(progs) => {
                let prog_set: HashSet<Pubkey32> = progs.iter().copied().collect();
                let pdas = self.resolve_wallet_pdas(&req.pubkey)?;
                for pda in pdas {
                    if targets.len() > self.max_pda_streams {
                        break;
                    }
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
                    targets.push(TargetStream {
                        pubkey: pda.pda,
                        related_meta: Some(pda.to_meta()),
                        first_slot: pda.first_slot,
                        last_slot: pda.last_slot,
                        items: Vec::new(),
                        distinct_slots: 0,
                        last_seen_slot: None,
                        reached_limit: false,
                    });
                }
            }
            PdaScopeV1::ExplicitAccounts(accts) => {
                let known: HashMap<Pubkey32, RegisteredPda> = self
                    .resolve_wallet_pdas(&req.pubkey)?
                    .into_iter()
                    .map(|r| (r.pda, r))
                    .collect();
                let mut seen = HashSet::new();
                seen.insert(req.pubkey);
                for &acct in accts.iter().take(self.max_pda_streams) {
                    if !seen.insert(acct) {
                        continue;
                    }
                    let (meta, first_slot, last_slot) = if let Some(reg) = known.get(&acct) {
                        if !reg.intersects_cursor_window(
                            bounds.descending,
                            bounds.cursor,
                            bounds.until_cursor,
                        ) {
                            continue;
                        }
                        (reg.to_meta(), reg.first_slot, reg.last_slot)
                    } else {
                        (
                            RelatedAccountMeta {
                                address: acct,
                                owner_program: [0u8; 32],
                                relation_kind: 0,
                            },
                            0,
                            u64::MAX,
                        )
                    };
                    targets.push(TargetStream {
                        pubkey: acct,
                        related_meta: Some(meta),
                        first_slot,
                        last_slot,
                        items: Vec::new(),
                        distinct_slots: 0,
                        last_seen_slot: None,
                        reached_limit: false,
                    });
                }
            }
        }

        // Order target indices by `pubkey` so per-epoch `accounts.idx` lookups hit the bucket cache.
        let mut lookup_order: Vec<usize> = (0..targets.len()).collect();
        lookup_order.sort_unstable_by(|&a, &b| targets[a].pubkey.cmp(&targets[b].pubkey));

        let mut raw_buf: Vec<u8> = Vec::with_capacity(16 * 1024);
        let mut decoded_buf: Vec<AccountTxPosting> = Vec::with_capacity(512);
        let mut union_slots: HashSet<u64> = HashSet::with_capacity(bounds.max_slots.min(4096) + 16);

        let epoch_indices: Vec<usize> = if bounds.descending {
            (0..self.epochs.len()).rev().collect()
        } else {
            (0..self.epochs.len()).collect()
        };

        for ep_idx in epoch_indices {
            let epoch_reader = &self.epochs[ep_idx];
            if !epoch_reader.intersects_bounds(bounds) {
                continue;
            }
            let ep_hdr = epoch_reader.header();
            let mut bucket_cache: Option<(u16, Vec<u8>)> = None;

            for &t_idx in &lookup_order {
                let target = &mut targets[t_idx];
                if target.reached_limit {
                    continue;
                }
                if target.first_slot > ep_hdr.last_slot || target.last_slot < ep_hdr.first_slot {
                    continue;
                }
                let Some(rec) = epoch_reader.lookup_account(&target.pubkey, &mut bucket_cache)?
                else {
                    continue;
                };
                let before_len = target.items.len();
                let hit_limit = epoch_reader.read_account_postings_into(
                    &rec,
                    bounds,
                    need_block_times,
                    &mut target.distinct_slots,
                    &mut target.last_seen_slot,
                    &mut raw_buf,
                    &mut decoded_buf,
                    &mut target.items,
                )?;
                target.reached_limit = hit_limit;
                for item in &target.items[before_len..] {
                    union_slots.insert(item.locator.slot());
                }
            }

            // Since epochs are strictly disjoint slot intervals ordered in query direction,
            // once the union across all streams has > `max_slots` distinct slots we never
            // need to touch older (or newer, in asc mode) epochs!
            if union_slots.len() > bounds.max_slots {
                break;
            }
        }

        let streams: Vec<OrientedAccountStream> = targets
            .into_iter()
            .filter(|t| !t.items.is_empty())
            .map(|t| OrientedAccountStream {
                related_meta: t.related_meta,
                items: t.items,
            })
            .collect();

        merge_stream_slices_into_page(
            req,
            bounds.descending,
            bounds.max_slots,
            include_related,
            &streams,
        )
    }

    fn related_accounts_for_wallet(&self, wallet: &Pubkey32) -> io::Result<Vec<RegisteredPda>> {
        self.resolve_wallet_pdas(wallet)
    }

    fn stats(&self) -> AddressIndexStats {
        let mut accounts = 0usize;
        let mut total_postings = 0u64;
        let mut wallet_pda_links = self.global_pda.as_ref().map_or(0usize, |p| {
            usize::try_from(p.header().link_count).unwrap_or(usize::MAX)
        });
        let mut shard_bytes = self.global_pda.as_ref().map_or(0u64, |p| p.disk_bytes);

        let global_range = self
            .global_pda
            .as_ref()
            .map(|g| (g.header().first_epoch, g.header().last_epoch));

        for ep in &self.epochs {
            accounts = accounts.saturating_add(ep.header().account_count as usize);
            total_postings = total_postings.saturating_add(ep.header().total_postings);
            shard_bytes = shard_bytes.saturating_add(ep.disk_bytes());
            if let Some(p) = ep.pda_reader() {
                let covered =
                    global_range.is_some_and(|(lo, hi)| ep.epoch() >= lo && ep.epoch() <= hi);
                if !covered {
                    wallet_pda_links = wallet_pda_links.saturating_add(
                        usize::try_from(p.header().link_count).unwrap_or(usize::MAX),
                    );
                }
            }
        }

        AddressIndexStats {
            accounts,
            total_postings,
            wallet_pda_links,
            shard_bytes,
        }
    }

    fn detailed_stats(&self) -> Option<serde_json::Value> {
        serde_json::to_value(self.detailed_stats()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tx_locator_wire::{
        RELATION_PDA_SEED, RELATION_SPL_TOKEN_ATA, REQ_FLAG_DESCENDING,
        REQ_FLAG_INCLUDE_STATUS_BITMAP, SPL_TOKEN_PROGRAM_BYTES, WIRE_VERSION_V1,
    };

    fn tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "bzax02-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn pk(tag: u8) -> Pubkey32 {
        let mut out = [0u8; 32];
        out[0] = tag;
        out[1] = tag.wrapping_mul(3);
        out[31] = tag;
        out
    }

    fn write_synthetic_fwpdae01(
        path: &Path,
        rows: &[(Pubkey32, Pubkey32, u8, u8, Option<Pubkey32>, u64)],
    ) {
        let mut f = File::create(path).unwrap();
        f.write_all(FWPDAE01_MAGIC).unwrap();
        f.write_all(&(rows.len() as u64).to_le_bytes()).unwrap();
        let mut rec = [0u8; FWPDAE01_RECORD_BYTES];
        for &(wallet, pda, kind, basis, owner, first_slot) in rows {
            rec.fill(0);
            rec[0..32].copy_from_slice(&wallet);
            rec[32..64].copy_from_slice(&pda);
            rec[64] = kind;
            rec[65] = 1; // address_kind
            rec[66] = 1; // verified
            let mut flags = 1u8; // proves_pda_derivation
            if let Some(prog) = owner {
                flags |= 2;
                rec[72..104].copy_from_slice(&prog);
            }
            rec[67] = flags;
            rec[68] = 1; // role
            rec[69] = basis;
            rec[168..176].copy_from_slice(&first_slot.to_le_bytes());
            f.write_all(&rec).unwrap();
        }
    }

    #[test]
    fn bzax02_multi_epoch_with_pda_merge_and_cursor_pagination() {
        let root = tmp_dir("multi-epoch");
        let wallet = pk(0x10);
        let ata = pk(0x20);
        let defi_pda = pk(0x30);
        let defi_prog = pk(0x99);

        // Epoch 100 (slots 43_200_000 .. 43_631_999)
        let ep100_base = 100 * 432_000;
        let ep100_dir = root.join("epoch-100");
        let mut w100 =
            Bzax02EpochWriter::create(&ep100_dir, 100, ep100_base, false, false).unwrap();
        w100.set_chunk_limits(4, 16); // force multi-skip blocks!
        let mut bt100 = vec![i64::MIN; 100];
        for i in 0..100u64 {
            bt100[i as usize] = 1_700_000_000 + i as i64;
        }
        // Wallet has 10 slots (forces 3 skip blocks)
        let mut wallet_e100 = Vec::new();
        for s in 0..10u64 {
            wallet_e100.push((
                TxLocator::try_new(ep100_base + s * 2, 1).unwrap(),
                s % 3 == 0,
            ));
        }
        let ata_e100 = vec![
            (TxLocator::try_new(ep100_base + 1, 5).unwrap(), false),
            // Same tx as wallet at slot+2, tx 1 -> must dedup!
            (TxLocator::try_new(ep100_base + 2, 1).unwrap(), false),
            (TxLocator::try_new(ep100_base + 2, 9).unwrap(), true),
        ];
        w100.write_account(wallet, &wallet_e100).unwrap();
        w100.write_account(ata, &ata_e100).unwrap();
        let meta100 = w100.finish(100, 50, Some(&bt100), None).unwrap();
        assert_eq!(meta100.accounts, 2);
        assert_eq!(meta100.multi_skip_accounts, 1);

        // Epoch 101 (slots 43_632_000 ..) + FWPDAE01 -> BZPD01 embedded PDA index
        let ep101_base = 101 * 432_000;
        let ep101_dir = root.join("epoch-101");
        let mut w101 =
            Bzax02EpochWriter::create(&ep101_dir, 101, ep101_base, false, false).unwrap();
        let mut bt101 = vec![i64::MIN; 50];
        for i in 0..50u64 {
            bt101[i as usize] = 1_700_500_000 + i as i64;
        }
        w101.write_account(
            wallet,
            &[(TxLocator::try_new(ep101_base + 10, 0).unwrap(), false)],
        )
        .unwrap();
        w101.write_account(
            defi_pda,
            &[(TxLocator::try_new(ep101_base + 20, 4).unwrap(), false)],
        )
        .unwrap();

        let raw_pda_path = root.join("pdas-101.bin");
        write_synthetic_fwpdae01(
            &raw_pda_path,
            &[
                // Duplicate ATA records: basis 4 (slot ep100_base+1) vs basis 1 (slot ep100_base+5)
                // -> must keep basis 1 AND min first_slot = ep100_base+1!
                (
                    wallet,
                    ata,
                    2,
                    4,
                    Some(SPL_TOKEN_PROGRAM_BYTES),
                    ep100_base + 1,
                ),
                (
                    wallet,
                    ata,
                    1,
                    1,
                    Some(SPL_TOKEN_PROGRAM_BYTES),
                    ep100_base + 5,
                ),
                (wallet, defi_pda, 3, 5, Some(defi_prog), ep101_base + 15),
            ],
        );
        let pda_stats =
            convert_fwpda_epoch_to_bzpd01(&raw_pda_path, &ep101_dir, 101, false).unwrap();
        assert_eq!(pda_stats.wallet_count, 1);
        assert_eq!(pda_stats.link_count, 2);
        let _meta101 = w101.finish(50, 20, Some(&bt101), Some(&pda_stats)).unwrap();

        let catalog = EpochAddressCatalog::open(&[root.clone()], &[], None).unwrap();
        assert_eq!(catalog.epoch_count(), 2);

        let related = catalog.related_accounts_for_wallet(&wallet).unwrap();
        assert_eq!(related.len(), 2);
        assert_eq!(related[0].pda, ata);
        assert_eq!(related[0].relation_kind, RELATION_SPL_TOKEN_ATA);
        assert_eq!(related[0].first_slot, ep100_base + 1);
        assert_eq!(related[1].pda, defi_pda);
        assert_eq!(related[1].relation_kind, RELATION_PDA_SEED);

        // Query across BOTH epochs descending with pda_scope = All + block times + pagination!
        let mut cursor = 0u64;
        let mut all_locators: Vec<(u64, u32)> = Vec::new();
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
                max_slots: 4,
                max_inline_offsets: 8,
            };
            let page = catalog.query_address_page(&req).unwrap();
            let decoded = page.decode_entries().unwrap();
            pages += 1;
            for s in &decoded.slots {
                assert!(s.block_time.is_some());
                match &s.hits {
                    tx_locator_wire::DecodedSlotHits::Single(tx) => {
                        all_locators.push((tx.locator.slot(), tx.locator.tx_index()));
                    }
                    tx_locator_wire::DecodedSlotHits::Inline(txs) => {
                        for tx in txs {
                            all_locators.push((tx.locator.slot(), tx.locator.tx_index()));
                        }
                    }
                    tx_locator_wire::DecodedSlotHits::Summary { .. } => {
                        panic!("unexpected summary")
                    }
                }
            }
            if !decoded.has_more {
                break;
            }
            cursor = decoded.next_cursor.unwrap().raw();
        }
        assert!(pages >= 3);
        // Expected unique txs: 10 (wallet e100) + 2 unique (ata e100: slot+1.5 and slot+2.9; slot+2.1 deduped!)
        // + 1 (wallet e101) + 1 (defi_pda e101) = 14 unique txs!
        assert_eq!(all_locators.len(), 14);
        assert_eq!(all_locators[0], (ep101_base + 20, 4));
        assert_eq!(all_locators[1], (ep101_base + 10, 0));
        assert_eq!(*all_locators.last().unwrap(), (ep100_base, 1));

        // Verify ByPrograms filter returns ONLY wallet + defi_pda (omits SPL ATA)!
        let req_prog = GetTransactionsForAddressRequestV1 {
            version: WIRE_VERSION_V1,
            flags: REQ_FLAG_DESCENDING | REQ_FLAG_INCLUDE_STATUS_BITMAP,
            pubkey: wallet,
            pda_scope: PdaScopeV1::ByPrograms(vec![defi_prog]),
            cursor: 0,
            until_cursor: 0,
            max_slots: 50,
            max_inline_offsets: 8,
        };
        let dec_prog = catalog
            .query_address_page(&req_prog)
            .unwrap()
            .decode_entries()
            .unwrap();
        assert_eq!(dec_prog.related_accounts.len(), 1);
        assert_eq!(dec_prog.related_accounts[0].address, defi_pda);

        let _ = fs::remove_dir_all(&root);
    }
}
