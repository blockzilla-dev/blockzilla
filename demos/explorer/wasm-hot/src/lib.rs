//! Zero-Worker, Zero-`registry.bin`, Zero-`block_access` WASM decoder for raw
//! `archive-v2-blocks.zstd` slices (+ optional raw `signatures.bin` slices) fetched
//! directly from Cloudflare R2 (`https://data.blockzilla.dev`) via HTTP Range requests.

use std::cell::RefCell;
use std::io::Read;
use std::slice;

use base64::Engine as _;
use blockzilla_archive_v2::{
    ARCHIVE_V2_TX_FLAG_HAS_ERROR, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
    ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
    ArchiveV2HotBlockHeader, ArchiveV2HotTxRow, deserialize_archive_v2_hot_block_blob,
    deserialize_archive_v2_hot_block_blob_borrowed_current,
    wire_decode::{MessageKind, MessageScratch, MetaScratch, ScratchIxData},
};
use blockzilla_compact::{
    CompactInstructionError, CompactLogStream, CompactTransactionError, LogEvent,
};
use blockzilla_primitives::{CompactPubkey, PubkeyResolver, StringTable};
use blockzilla_program_logs::{self as program_logs, ProgramLog};

const SIGNATURE_BYTES: usize = 64;

struct OpenedHotBlock {
    slot: u64,
    uncompressed_len: usize,
    header: ArchiveV2HotBlockHeader,
    tx_count: u32,
    tx_rows: Vec<ArchiveV2HotTxRow>,
    sig_offsets: Vec<u32>,
    total_sigs: u32,
    message_bytes: Vec<u8>,
    metadata_bytes: Vec<u8>,
    signatures: Vec<u8>,
}

impl OpenedHotBlock {
    fn from_raw(
        expected_slot: u64,
        hot_uncompressed: Vec<u8>,
        signatures: Vec<u8>,
    ) -> Result<Self, String> {
        let uncompressed_len = hot_uncompressed.len();
        let (header, tx_count, tx_rows, message_bytes, metadata_bytes) =
            match deserialize_archive_v2_hot_block_blob_borrowed_current(&hot_uncompressed) {
                Ok(borrowed) => {
                    let rows = borrowed.tx_rows().collect::<Vec<_>>();
                    let messages = borrowed.message_bytes.to_vec();
                    let metadata = borrowed.metadata_bytes.to_vec();
                    (
                        borrowed.header,
                        borrowed.tx_count,
                        rows,
                        messages,
                        metadata,
                    )
                }
                Err(_) => {
                    let owned = deserialize_archive_v2_hot_block_blob(&hot_uncompressed)
                        .map_err(|err| format!("decode hot block: {err}"))?;
                    (
                        owned.header,
                        owned.tx_count,
                        owned.tx_rows,
                        owned.message_bytes,
                        owned.metadata_bytes,
                    )
                }
            };

        if expected_slot != 0 && header.slot != expected_slot {
            return Err(format!(
                "block header slot {} differs from expected slot {expected_slot}",
                header.slot
            ));
        }
        if tx_rows.len() != tx_count as usize {
            return Err(format!(
                "block tx_rows length {} differs from tx_count {tx_count}",
                tx_rows.len()
            ));
        }

        let mut sig_offsets = Vec::with_capacity(tx_rows.len());
        let mut sig_cursor = 0u32;
        for row in &tx_rows {
            sig_offsets.push(sig_cursor);
            sig_cursor = sig_cursor
                .checked_add(u32::from(row.signature_count))
                .ok_or_else(|| "signature ordinal overflow".to_string())?;
        }

        Ok(Self {
            slot: header.slot,
            uncompressed_len,
            header,
            tx_count,
            tx_rows,
            sig_offsets,
            total_sigs: sig_cursor,
            message_bytes,
            metadata_bytes,
            signatures,
        })
    }

    #[inline]
    fn tx_signatures(&self, tx_index: usize) -> Option<&[u8]> {
        if self.signatures.is_empty() {
            return None;
        }
        let row = self.tx_rows.get(tx_index)?;
        let start = (self.sig_offsets[tx_index] as usize) * SIGNATURE_BYTES;
        let end = start + usize::from(row.signature_count) * SIGNATURE_BYTES;
        self.signatures.get(start..end)
    }

    #[inline]
    fn tx_message_slice(&self, row: &ArchiveV2HotTxRow) -> Result<&[u8], String> {
        let start = row.message_offset as usize;
        let end = start
            .checked_add(row.message_len as usize)
            .ok_or_else(|| "message slice overflow".to_string())?;
        self.message_bytes
            .get(start..end)
            .ok_or_else(|| format!("message slice out of bounds for tx {}", row.tx_index))
    }

    #[inline]
    fn tx_metadata_slice(&self, row: &ArchiveV2HotTxRow) -> Result<&[u8], String> {
        let start = row.metadata_offset as usize;
        let end = start
            .checked_add(row.metadata_len as usize)
            .ok_or_else(|| "metadata slice overflow".to_string())?;
        self.metadata_bytes
            .get(start..end)
            .ok_or_else(|| format!("metadata slice out of bounds for tx {}", row.tx_index))
    }
}

struct State {
    next_handle: u32,
    blocks: Vec<(u32, OpenedHotBlock)>,
    last_error: Vec<u8>,
}

impl State {
    const fn new() -> Self {
        Self {
            next_handle: 1,
            blocks: Vec::new(),
            last_error: Vec::new(),
        }
    }

    fn set_error(&mut self, msg: impl AsRef<[u8]>) {
        self.last_error.clear();
        self.last_error.extend_from_slice(msg.as_ref());
    }

    fn insert(&mut self, block: OpenedHotBlock) -> u32 {
        let mut id = self.next_handle;
        if id == 0 {
            id = 1;
        }
        self.next_handle = id.wrapping_add(1).max(1);
        self.blocks.push((id, block));
        id
    }

    fn get(&self, handle: u32) -> Option<&OpenedHotBlock> {
        self.blocks.iter().find(|(id, _)| *id == handle).map(|(_, b)| b)
    }

    fn remove(&mut self, handle: u32) {
        if let Some(pos) = self.blocks.iter().position(|(id, _)| *id == handle) {
            self.blocks.swap_remove(pos);
        }
    }
}

thread_local! {
    static STATE: RefCell<State> = const { RefCell::new(State::new()) };
}

#[inline]
fn pack_owned_vec(mut vec: Vec<u8>) -> u64 {
    vec.shrink_to_fit();
    let len = vec.len();
    let ptr = if len == 0 {
        // Return a non-zero sentinel pointer? No, callers only get non-empty JSON.
        std::ptr::null_mut()
    } else {
        vec.as_mut_ptr()
    };
    std::mem::forget(vec);
    ((len as u64) << 32) | (ptr as usize as u64)
}

fn decompress_zstd(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(input)
        .map_err(|err| format!("zstd header error: {err}"))?;
    let mut out = Vec::with_capacity(input.len().saturating_mul(5).max(4096));
    decoder
        .read_to_end(&mut out)
        .map_err(|err| format!("zstd decode error: {err}"))?;
    Ok(out)
}

// ============================================================================
// Minimal zero-dep JSON writer
// ============================================================================

struct JsonWriter {
    buf: Vec<u8>,
}

impl JsonWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline(always)]
    fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    #[inline(always)]
    fn u64(&mut self, value: u64) {
        let mut it = itoa::Buffer::new();
        self.buf.extend_from_slice(it.format(value).as_bytes());
    }

    #[inline(always)]
    fn i64(&mut self, value: i64) {
        let mut it = itoa::Buffer::new();
        self.buf.extend_from_slice(it.format(value).as_bytes());
    }

    #[inline(always)]
    fn option_i64(&mut self, value: Option<i64>) {
        match value {
            Some(v) => self.i64(v),
            None => self.raw(b"null"),
        }
    }

    #[inline(always)]
    fn option_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => self.u64(v),
            None => self.raw(b"null"),
        }
    }

    #[inline]
    fn hex_u32(&mut self, value: u32) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tmp = [0u8; 8];
        let mut v = value;
        let mut i = 8usize;
        loop {
            i -= 1;
            tmp[i] = HEX[(v & 0xf) as usize];
            v >>= 4;
            if v == 0 {
                break;
            }
        }
        self.buf.extend_from_slice(&tmp[i..]);
    }

    #[inline]
    fn json_str(&mut self, s: &str) {
        self.buf.push(b'"');
        self.write_json_escaped(s);
        self.buf.push(b'"');
    }

    #[inline]
    fn write_json_escaped(&mut self, s: &str) {
        let bytes = s.as_bytes();
        self.buf.reserve(bytes.len());
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b >= 0x20 && b != b'"' && b != b'\\' {
                continue;
            }
            if i > start {
                self.buf.extend_from_slice(&bytes[start..i]);
            }
            match b {
                b'"' => self.buf.extend_from_slice(b"\\\""),
                b'\\' => self.buf.extend_from_slice(b"\\\\"),
                0x08 => self.buf.extend_from_slice(b"\\b"),
                0x0c => self.buf.extend_from_slice(b"\\f"),
                b'\n' => self.buf.extend_from_slice(b"\\n"),
                b'\r' => self.buf.extend_from_slice(b"\\r"),
                b'\t' => self.buf.extend_from_slice(b"\\t"),
                c => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.buf.extend_from_slice(&[
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(c >> 4) as usize],
                        HEX[(c & 0x0f) as usize],
                    ]);
                }
            }
            start = i + 1;
        }
        if start < bytes.len() {
            self.buf.extend_from_slice(&bytes[start..]);
        }
    }

    #[inline]
    fn base58_32(&mut self, bytes: &[u8; 32]) {
        let mut quoted = [b'"'; five8::BASE58_ENCODED_32_MAX_LEN + 2];
        let output: &mut [u8; five8::BASE58_ENCODED_32_MAX_LEN] = (&mut quoted
            [1..five8::BASE58_ENCODED_32_MAX_LEN + 1])
            .try_into()
            .unwrap();
        let len = five8::encode_32(bytes, output) as usize;
        quoted[len + 1] = b'"';
        self.buf.extend_from_slice(&quoted[..len + 2]);
    }

    #[inline]
    fn base58_64(&mut self, bytes: &[u8; 64]) {
        let mut quoted = [b'"'; five8::BASE58_ENCODED_64_MAX_LEN + 2];
        let output: &mut [u8; five8::BASE58_ENCODED_64_MAX_LEN] = (&mut quoted
            [1..five8::BASE58_ENCODED_64_MAX_LEN + 1])
            .try_into()
            .unwrap();
        let len = five8::encode_64(bytes, output) as usize;
        quoted[len + 1] = b'"';
        self.buf.extend_from_slice(&quoted[..len + 2]);
    }

    #[inline]
    fn base64_bytes(&mut self, input: &[u8]) {
        let encoded = base64::engine::general_purpose::STANDARD.encode(input);
        self.buf.extend_from_slice(encoded.as_bytes());
    }

    #[inline]
    fn compact_pubkey(&mut self, key: CompactPubkey) {
        match key {
            CompactPubkey::Raw(bytes) => self.base58_32(&bytes),
            CompactPubkey::Id(id) => {
                self.raw(b"\"reg#");
                self.u64(u64::from(id));
                self.raw(b"\"");
            }
        }
    }

    #[inline]
    fn u8_array(&mut self, values: &[u8]) {
        if values.is_empty() {
            self.raw(b"[]");
            return;
        }
        self.buf.reserve(values.len() * 4 + 2);
        self.buf.push(b'[');
        for (i, &v) in values.iter().enumerate() {
            if i > 0 {
                self.buf.push(b',');
            }
            self.u64(u64::from(v));
        }
        self.buf.push(b']');
    }

    #[inline]
    fn u64_array(&mut self, values: &[u64]) {
        if values.is_empty() {
            self.raw(b"[]");
            return;
        }
        self.buf.reserve(values.len() * 12 + 2);
        self.buf.push(b'[');
        let mut it = itoa::Buffer::new();
        for (i, &v) in values.iter().enumerate() {
            if i > 0 {
                self.buf.push(b',');
            }
            self.buf.extend_from_slice(it.format(v).as_bytes());
        }
        self.buf.push(b']');
    }
}

struct EmptyPubkeyResolver;

impl PubkeyResolver for EmptyPubkeyResolver {
    fn resolve_pubkey(&self, _id: u32) -> Option<[u8; 32]> {
        None
    }
}

#[inline]
fn format_log_pubkey<'b>(
    key: CompactPubkey,
    buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
) -> &'b [u8] {
    match key {
        CompactPubkey::Raw(raw) => {
            let len = five8::encode_32(&raw, buf) as usize;
            &buf[..len]
        }
        CompactPubkey::Id(id) => {
            let mut it = itoa::Buffer::new();
            let s = it.format(id).as_bytes();
            buf[..4].copy_from_slice(b"reg#");
            buf[4..4 + s.len()].copy_from_slice(s);
            &buf[..4 + s.len()]
        }
    }
}

fn rpc_block_time(value: Option<i64>) -> Option<i64> {
    value.filter(|v| *v != 0)
}

fn render_hot_summary(block: &OpenedHotBlock) -> Result<Vec<u8>, String> {
    let n = block.tx_rows.len();
    let mut tx_cu = Vec::with_capacity(n);
    let mut tx_fee = Vec::with_capacity(n);
    let mut tx_err = Vec::with_capacity(n);
    let mut meta_scratch = MetaScratch::default();

    for row in &block.tx_rows {
        let has_err_flag = (row.flags & ARCHIVE_V2_TX_FLAG_HAS_ERROR) != 0;
        if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
            || (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0
        {
            tx_cu.push(0u64);
            tx_fee.push(0u64);
            tx_err.push(u8::from(has_err_flag));
            continue;
        }
        let meta_slice = block.tx_metadata_slice(row)?;
        meta_scratch.decode_current(meta_slice)?;
        tx_cu.push(meta_scratch.compute_units_consumed.unwrap_or(0));
        tx_fee.push(meta_scratch.fee);
        tx_err.push(u8::from(meta_scratch.err.is_some() || has_err_flag));
    }

    let has_sigs = !block.signatures.is_empty();
    let mut w = JsonWriter::with_capacity(256 + n * if has_sigs { 112 } else { 20 });
    w.raw(b"{\"slot\":");
    w.u64(block.slot);
    w.raw(b",\"parentSlot\":");
    w.u64(block.header.parent_slot);
    w.raw(b",\"blockTime\":");
    w.option_i64(rpc_block_time(block.header.block_time));
    w.raw(b",\"blockHeight\":");
    w.option_u64(block.header.block_height);
    w.raw(b",\"txCount\":");
    w.u64(u64::from(block.tx_count));
    w.raw(b",\"signatureCount\":");
    w.u64(u64::from(block.total_sigs));
    w.raw(b",\"rewardCount\":");
    w.u64(block.header.rewards.as_ref().map_or(0, |r| r.decoded.len() as u64));
    w.raw(b",\"uncompressedBytes\":");
    w.u64(block.uncompressed_len as u64);
    w.raw(b",\"txCu\":");
    w.u64_array(&tx_cu);
    w.raw(b",\"txFee\":");
    w.u64_array(&tx_fee);
    w.raw(b",\"txErr\":");
    w.u8_array(&tx_err);
    w.raw(b",\"txSigCounts\":[");
    for (i, row) in block.tx_rows.iter().enumerate() {
        if i > 0 {
            w.raw(b",");
        }
        w.u64(u64::from(row.signature_count));
    }
    w.raw(b"]");
    if has_sigs {
        w.raw(b",\"txSigs\":[");
        for i in 0..n {
            if i > 0 {
                w.raw(b",");
            }
            if let Some(sigs) = block.tx_signatures(i)
                && sigs.len() >= SIGNATURE_BYTES
            {
                let sig: &[u8; 64] = sigs[..SIGNATURE_BYTES].try_into().unwrap();
                w.base58_64(sig);
            } else {
                w.raw(b"\"tx-");
                w.u64(block.slot);
                w.raw(b"-");
                w.u64(i as u64);
                w.raw(b"\"");
            }
        }
        w.raw(b"]");
    }
    w.raw(b"}");
    Ok(w.buf)
}

fn render_hot_tx_meta(block: &OpenedHotBlock, tx_index: usize) -> Result<Vec<u8>, String> {
    let row = block
        .tx_rows
        .get(tx_index)
        .ok_or_else(|| format!("tx_index {tx_index} out of range (tx_count={})", block.tx_count))?;
    let mut w = JsonWriter::with_capacity(2048);
    let mut msg_scratch = MessageScratch::default();
    let mut meta_scratch = MetaScratch::default();

    let has_msg = (row.flags & ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK) == 0;
    if has_msg {
        let msg_slice = block.tx_message_slice(row)?;
        msg_scratch.decode_current(msg_slice)?;
    }

    w.raw(b"{\"txIndex\":");
    w.u64(tx_index as u64);
    w.raw(b",\"version\":");
    if has_msg {
        match msg_scratch.kind {
            MessageKind::Legacy => w.raw(br#""legacy""#),
            MessageKind::V0 => w.raw(b"0"),
            MessageKind::V1 => w.raw(b"1"),
        }
    } else {
        w.raw(b"null");
    }

    w.raw(b",\"signatures\":[");
    if let Some(sigs) = block.tx_signatures(tx_index) {
        for (i, chunk) in sigs.chunks_exact(SIGNATURE_BYTES).enumerate() {
            if i > 0 {
                w.raw(b",");
            }
            w.base58_64(chunk.try_into().unwrap());
        }
    }
    w.raw(b"]");

    w.raw(b",\"message\":");
    if has_msg {
        w.raw(b"{\"header\":{\"numRequiredSignatures\":");
        w.u64(u64::from(msg_scratch.header.num_required_signatures));
        w.raw(b",\"numReadonlySignedAccounts\":");
        w.u64(u64::from(msg_scratch.header.num_readonly_signed_accounts));
        w.raw(b",\"numReadonlyUnsignedAccounts\":");
        w.u64(u64::from(msg_scratch.header.num_readonly_unsigned_accounts));
        w.raw(b"},\"accountKeys\":[");
        for (i, &k) in msg_scratch.account_keys.iter().enumerate() {
            if i > 0 {
                w.raw(b",");
            }
            w.compact_pubkey(k);
        }
        w.raw(b"],\"instructions\":[");
        for (i, ix) in msg_scratch.instructions.iter().enumerate() {
            if i > 0 {
                w.raw(b",");
            }
            w.raw(b"{\"programIdIndex\":");
            w.u64(u64::from(ix.program_id_index));
            w.raw(b",\"accounts\":");
            w.u8_array(ix.accounts);
            w.raw(b",\"data\":");
            match &ix.data {
                ScratchIxData::Raw(b)
                | ScratchIxData::UnknownSystem(b)
                | ScratchIxData::UnknownVote(b) => {
                    w.raw(b"\"");
                    w.base64_bytes(b);
                    w.raw(b"\"");
                }
                ScratchIxData::ComputeBudget(_) => w.raw(br#""[compute-budget]""#),
                ScratchIxData::System(_) => w.raw(br#""[system]""#),
                ScratchIxData::VoteCompactUpdateVoteState(_)
                | ScratchIxData::VoteCompactUpdateVoteStateSwitch { .. }
                | ScratchIxData::VoteTowerSync { .. }
                | ScratchIxData::VoteTowerSyncSwitch { .. } => w.raw(br#""[vote]""#),
            }
            w.raw(b"}");
        }
        w.raw(b"]}");
    } else {
        w.raw(b"null");
    }

    w.raw(b",\"meta\":");
    if (row.flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0
        || (row.flags & ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK) != 0
    {
        w.raw(b"null");
    } else {
        let meta_slice = block.tx_metadata_slice(row)?;
        meta_scratch.decode_current(meta_slice)?;
        w.raw(b"{\"err\":");
        match meta_scratch.err.as_ref() {
            None => w.raw(b"null"),
            Some(err) => stream_compact_transaction_error(&mut w, err),
        }
        w.raw(b",\"fee\":");
        w.u64(meta_scratch.fee);
        w.raw(b",\"computeUnitsConsumed\":");
        w.option_u64(meta_scratch.compute_units_consumed);
        w.raw(b",\"preBalances\":");
        w.u64_array(&meta_scratch.pre_balances);
        w.raw(b",\"postBalances\":");
        w.u64_array(&meta_scratch.post_balances);
        w.raw(b",\"loadedAddresses\":{\"writable\":[");
        for (i, &k) in meta_scratch.loaded_writable_addresses.iter().enumerate() {
            if i > 0 {
                w.raw(b",");
            }
            w.compact_pubkey(k);
        }
        w.raw(b"],\"readonly\":[");
        for (i, &k) in meta_scratch.loaded_readonly_addresses.iter().enumerate() {
            if i > 0 {
                w.raw(b",");
            }
            w.compact_pubkey(k);
        }
        w.raw(b"]},\"innerInstructions\":");
        if !meta_scratch.has_inner_instructions {
            w.raw(b"null");
        } else {
            w.raw(b"[");
            for (gi, group) in meta_scratch.inner_groups.iter().enumerate() {
                if gi > 0 {
                    w.raw(b",");
                }
                w.raw(b"{\"index\":");
                w.u64(u64::from(group.index));
                w.raw(b",\"instructions\":[");
                let start = group.ix_start as usize;
                let end = start + group.ix_len as usize;
                for (ii, ix) in meta_scratch.inner_ixs[start..end].iter().enumerate() {
                    if ii > 0 {
                        w.raw(b",");
                    }
                    w.raw(b"{\"programIdIndex\":");
                    w.u64(u64::from(ix.program_id_index));
                    w.raw(b",\"accounts\":");
                    w.u8_array(ix.accounts);
                    w.raw(b",\"data\":\"");
                    w.base64_bytes(ix.data);
                    w.raw(b"\",\"stackHeight\":");
                    w.option_u64(ix.stack_height.map(u64::from));
                    w.raw(b"}");
                }
                w.raw(b"]}");
            }
            w.raw(b"]");
        }
        w.raw(b",\"logMessages\":");
        if !meta_scratch.has_logs {
            w.raw(b"null");
        } else {
            stream_hot_log_messages(&mut w, &meta_scratch.logs);
        }
        w.raw(b"}");
    }
    w.raw(b"}");
    Ok(w.buf)
}

fn stream_compact_transaction_error(w: &mut JsonWriter, err: &CompactTransactionError) {
    use CompactTransactionError as E;
    let raw: &[u8] = match err {
        E::AccountInUse => br#""AccountInUse""#,
        E::AccountLoadedTwice => br#""AccountLoadedTwice""#,
        E::AccountNotFound => br#""AccountNotFound""#,
        E::ProgramAccountNotFound => br#""ProgramAccountNotFound""#,
        E::InsufficientFundsForFee => br#""InsufficientFundsForFee""#,
        E::InvalidAccountForFee => br#""InvalidAccountForFee""#,
        E::AlreadyProcessed => br#""AlreadyProcessed""#,
        E::BlockhashNotFound => br#""BlockhashNotFound""#,
        E::InstructionError(index, ierr) => {
            w.raw(b"{\"InstructionError\":[");
            w.u64(u64::from(*index));
            w.raw(b",");
            stream_instruction_error(w, ierr);
            w.raw(b"]}");
            return;
        }
        E::CallChainTooDeep => br#""CallChainTooDeep""#,
        E::MissingSignatureForFee => br#""MissingSignatureForFee""#,
        E::InvalidAccountIndex => br#""InvalidAccountIndex""#,
        E::SignatureFailure => br#""SignatureFailure""#,
        E::InvalidProgramForExecution => br#""InvalidProgramForExecution""#,
        E::SanitizeFailure => br#""SanitizeFailure""#,
        E::ClusterMaintenance => br#""ClusterMaintenance""#,
        E::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        E::WouldExceedMaxBlockCostLimit => br#""WouldExceedMaxBlockCostLimit""#,
        E::UnsupportedVersion => br#""UnsupportedVersion""#,
        E::InvalidWritableAccount => br#""InvalidWritableAccount""#,
        E::WouldExceedMaxAccountCostLimit => br#""WouldExceedMaxAccountCostLimit""#,
        E::WouldExceedAccountDataBlockLimit => br#""WouldExceedAccountDataBlockLimit""#,
        E::TooManyAccountLocks => br#""TooManyAccountLocks""#,
        E::AddressLookupTableNotFound => br#""AddressLookupTableNotFound""#,
        E::InvalidAddressLookupTableOwner => br#""InvalidAddressLookupTableOwner""#,
        E::InvalidAddressLookupTableData => br#""InvalidAddressLookupTableData""#,
        E::InvalidAddressLookupTableIndex => br#""InvalidAddressLookupTableIndex""#,
        E::InvalidRentPayingAccount => br#""InvalidRentPayingAccount""#,
        E::WouldExceedMaxVoteCostLimit => br#""WouldExceedMaxVoteCostLimit""#,
        E::WouldExceedAccountDataTotalLimit => br#""WouldExceedAccountDataTotalLimit""#,
        E::DuplicateInstruction(index) => {
            w.raw(b"{\"DuplicateInstruction\":");
            w.u64(u64::from(*index));
            w.raw(b"}");
            return;
        }
        E::InsufficientFundsForRent { account_index } => {
            w.raw(b"{\"InsufficientFundsForRent\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return;
        }
        E::MaxLoadedAccountsDataSizeExceeded => br#""MaxLoadedAccountsDataSizeExceeded""#,
        E::InvalidLoadedAccountsDataSizeLimit => br#""InvalidLoadedAccountsDataSizeLimit""#,
        E::ResanitizationNeeded => br#""ResanitizationNeeded""#,
        E::ProgramExecutionTemporarilyRestricted { account_index } => {
            w.raw(b"{\"ProgramExecutionTemporarilyRestricted\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return;
        }
        E::UnbalancedTransaction => br#""UnbalancedTransaction""#,
        E::ProgramCacheHitMaxLimit => br#""ProgramCacheHitMaxLimit""#,
        E::CommitCancelled => br#""CommitCancelled""#,
    };
    w.raw(raw);
}

fn stream_instruction_error(w: &mut JsonWriter, err: &CompactInstructionError) {
    use CompactInstructionError as I;
    let raw: &[u8] = match err {
        I::GenericError => br#""GenericError""#,
        I::InvalidArgument => br#""InvalidArgument""#,
        I::InvalidInstructionData => br#""InvalidInstructionData""#,
        I::InvalidAccountData => br#""InvalidAccountData""#,
        I::AccountDataTooSmall => br#""AccountDataTooSmall""#,
        I::InsufficientFunds => br#""InsufficientFunds""#,
        I::IncorrectProgramId => br#""IncorrectProgramId""#,
        I::MissingRequiredSignature => br#""MissingRequiredSignature""#,
        I::AccountAlreadyInitialized => br#""AccountAlreadyInitialized""#,
        I::UninitializedAccount => br#""UninitializedAccount""#,
        I::UnbalancedInstruction => br#""UnbalancedInstruction""#,
        I::ModifiedProgramId => br#""ModifiedProgramId""#,
        I::ExternalAccountLamportSpend => br#""ExternalAccountLamportSpend""#,
        I::ExternalAccountDataModified => br#""ExternalAccountDataModified""#,
        I::ReadonlyLamportChange => br#""ReadonlyLamportChange""#,
        I::ReadonlyDataModified => br#""ReadonlyDataModified""#,
        I::DuplicateAccountIndex => br#""DuplicateAccountIndex""#,
        I::ExecutableModified => br#""ExecutableModified""#,
        I::RentEpochModified => br#""RentEpochModified""#,
        I::NotEnoughAccountKeys => br#""NotEnoughAccountKeys""#,
        I::AccountDataSizeChanged => br#""AccountDataSizeChanged""#,
        I::AccountNotExecutable => br#""AccountNotExecutable""#,
        I::AccountBorrowFailed => br#""AccountBorrowFailed""#,
        I::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        I::DuplicateAccountOutOfSync => br#""DuplicateAccountOutOfSync""#,
        I::Custom(code) => {
            w.raw(b"{\"Custom\":");
            w.u64(u64::from(*code));
            w.raw(b"}");
            return;
        }
        I::InvalidError => br#""InvalidError""#,
        I::ExecutableDataModified => br#""ExecutableDataModified""#,
        I::ExecutableLamportChange => br#""ExecutableLamportChange""#,
        I::ExecutableAccountNotRentExempt => br#""ExecutableAccountNotRentExempt""#,
        I::UnsupportedProgramId => br#""UnsupportedProgramId""#,
        I::CallDepth => br#""CallDepth""#,
        I::MissingAccount => br#""MissingAccount""#,
        I::ReentrancyNotAllowed => br#""ReentrancyNotAllowed""#,
        I::MaxSeedLengthExceeded => br#""MaxSeedLengthExceeded""#,
        I::InvalidSeeds => br#""InvalidSeeds""#,
        I::InvalidRealloc => br#""InvalidRealloc""#,
        I::ComputationalBudgetExceeded => br#""ComputationalBudgetExceeded""#,
        I::PrivilegeEscalation => br#""PrivilegeEscalation""#,
        I::ProgramEnvironmentSetupFailure => br#""ProgramEnvironmentSetupFailure""#,
        I::ProgramFailedToComplete => br#""ProgramFailedToComplete""#,
        I::ProgramFailedToCompile => br#""ProgramFailedToCompile""#,
        I::Immutable => br#""Immutable""#,
        I::IncorrectAuthority => br#""IncorrectAuthority""#,
        I::BorshIoError(_) => br#""BorshIoError""#,
        I::AccountNotRentExempt => br#""AccountNotRentExempt""#,
        I::InvalidAccountOwner => br#""InvalidAccountOwner""#,
        I::ArithmeticOverflow => br#""ArithmeticOverflow""#,
        I::UnsupportedSysvar => br#""UnsupportedSysvar""#,
        I::IllegalOwner => br#""IllegalOwner""#,
        I::MaxAccountsDataAllocationsExceeded => br#""MaxAccountsDataAllocationsExceeded""#,
        I::MaxAccountsExceeded => br#""MaxAccountsExceeded""#,
        I::MaxInstructionTraceLengthExceeded => br#""MaxInstructionTraceLengthExceeded""#,
        I::BuiltinProgramsMustConsumeComputeUnits => {
            br#""BuiltinProgramsMustConsumeComputeUnits""#
        }
    };
    w.raw(raw);
}

fn write_program_log_hot(log: &ProgramLog, strings: &StringTable, out: &mut String) {
    use std::fmt::Write as _;
    if let ProgramLog::Memo(
        blockzilla_program_logs::program_logs::memo::MemoLog::MemoLenAndDebug { len, memo },
    ) = log
    {
        let memo = strings.resolve(*memo);
        out.push_str("Memo (len ");
        out.push_str(strings.resolve(*len));
        out.push_str("): ");
        if memo.starts_with('"') && memo.ends_with('"') {
            out.push_str(memo);
        } else {
            let _ = write!(out, "{memo:?}");
        }
        return;
    }
    let resolver = EmptyPubkeyResolver;
    program_logs::write_program_log(log, &resolver, strings, out);
}

fn stream_hot_log_messages(w: &mut JsonWriter, logs: &CompactLogStream) {
    if logs.events.is_empty() {
        w.raw(b"[]");
        return;
    }
    w.raw(b"[");
    let st = &logs.strings;
    let dt = &logs.data;
    let mut b58_buf = [0u8; five8::BASE58_ENCODED_32_MAX_LEN];
    let mut scratch = String::new();

    for (index, event) in logs.events.iter().enumerate() {
        if index > 0 {
            w.raw(b",");
        }
        match event {
            LogEvent::Invoke { program, depth } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" invoke [");
                w.u64(u64::from(*depth));
                w.raw(b"]\"");
            }
            LogEvent::BpfInvoke { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Call BPF program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::Consumed { program, used, limit } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" consumed ");
                w.u64(u64::from(*used));
                w.raw(b" of ");
                w.u64(u64::from(*limit));
                w.raw(b" compute units\"");
            }
            LogEvent::BpfConsumed { used, limit } => {
                w.raw(b"\"BPF program consumed ");
                w.u64(u64::from(*used));
                w.raw(b" of ");
                w.u64(u64::from(*limit));
                w.raw(b" units\"");
            }
            LogEvent::Success { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" success\"");
            }
            LogEvent::BpfSuccess { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" success\"");
            }
            LogEvent::Failure { program, reason } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: ");
                w.write_json_escaped(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::BpfFailure { program, reason } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed ");
                w.write_json_escaped(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::FailureCustomProgramError { program, code } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::BpfFailureCustomProgramError { program, code } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::FailureInvalidAccountData { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid account data for instruction\"");
            }
            LogEvent::BpfFailureInvalidAccountData { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid account data for instruction\"");
            }
            LogEvent::FailureInvalidProgramArgument { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program ");
                w.raw(pk);
                w.raw(b" failed: invalid program argument\"");
            }
            LogEvent::BpfFailureInvalidProgramArgument { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"BPF program ");
                w.raw(pk);
                w.raw(b" failed invalid program argument\"");
            }
            LogEvent::FailedToComplete { reason } => {
                w.raw(b"\"Program failed to complete: ");
                w.write_json_escaped(st.resolve(*reason));
                w.raw(b"\"");
            }
            LogEvent::LogTruncated => w.raw(br#""Log truncated""#),
            LogEvent::StakeMergingAccounts => w.raw(br#""Merging stake accounts""#),
            LogEvent::LoaderUpgradedProgram { program } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Upgraded program ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::LoaderFinalizedAccount { account } => {
                let pk = format_log_pubkey(*account, &mut b58_buf);
                w.raw(b"\"Finalized account ");
                w.raw(pk);
                w.raw(b"\"");
            }
            LogEvent::ProgramLog(log) => {
                scratch.clear();
                match log {
                    ProgramLog::Empty => {}
                    ProgramLog::Token(t) => scratch.push_str(t.as_str()),
                    ProgramLog::Ata(t) => scratch.push_str(t.as_str()),
                    ProgramLog::AnchorInstruction { name } => {
                        scratch.push_str("Instruction: ");
                        scratch.push_str(st.resolve(*name));
                    }
                    ProgramLog::Unknown(id) => scratch.push_str(st.resolve(*id)),
                    other => write_program_log_hot(other, st, &mut scratch),
                }
                if scratch.is_empty() {
                    w.raw(br#""Program log:""#);
                } else {
                    w.raw(b"\"Program log: ");
                    w.write_json_escaped(&scratch);
                    w.raw(b"\"");
                }
            }
            LogEvent::ProgramLogError { msg } => {
                w.raw(b"\"Program log: Error: ");
                w.write_json_escaped(st.resolve(*msg));
                w.raw(b"\"");
            }
            LogEvent::ProgramIdLog { program, log } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                scratch.clear();
                match log {
                    ProgramLog::Empty => {}
                    ProgramLog::Token(t) => scratch.push_str(t.as_str()),
                    ProgramLog::Ata(t) => scratch.push_str(t.as_str()),
                    ProgramLog::AnchorInstruction { name } => {
                        scratch.push_str("Instruction: ");
                        scratch.push_str(st.resolve(*name));
                    }
                    ProgramLog::Unknown(id) => scratch.push_str(st.resolve(*id)),
                    other => write_program_log_hot(other, st, &mut scratch),
                }
                w.raw(b"\"Program ");
                w.raw(pk);
                if scratch.is_empty() {
                    w.raw(b" log:\"");
                } else {
                    w.raw(b" log: ");
                    w.write_json_escaped(&scratch);
                    w.raw(b"\"");
                }
            }
            LogEvent::ProgramPlainLog(log) => {
                scratch.clear();
                match log {
                    ProgramLog::Empty => {}
                    ProgramLog::Token(t) => scratch.push_str(t.as_str()),
                    ProgramLog::Ata(t) => scratch.push_str(t.as_str()),
                    ProgramLog::AnchorInstruction { name } => {
                        scratch.push_str("Instruction: ");
                        scratch.push_str(st.resolve(*name));
                    }
                    ProgramLog::Unknown(id) => scratch.push_str(st.resolve(*id)),
                    other => write_program_log_hot(other, st, &mut scratch),
                }
                w.json_str(&scratch);
            }
            LogEvent::ProgramAccountNotWritable => w.raw(br#""Program account not writeable""#),
            LogEvent::ProgramNotUpgradeable => w.raw(br#""Program not upgradeable""#),
            LogEvent::ProgramAndProgramDataAccountMismatch => {
                w.raw(br#""Program and ProgramData account mismatch""#)
            }
            LogEvent::ProgramWasExtendedInThisBlockAlready => {
                w.raw(br#""Program was extended in this block already""#)
            }
            LogEvent::CustomProgramError { code } => {
                w.raw(b"\"custom program error: 0x");
                w.hex_u32(*code);
                w.raw(b"\"");
            }
            LogEvent::Return { program, data } => {
                let pk = format_log_pubkey(*program, &mut b58_buf);
                w.raw(b"\"Program return: ");
                w.raw(pk);
                w.raw(b" ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk);
                }
                w.raw(b"\"");
            }
            LogEvent::Data { data } => {
                w.raw(b"\"Program data: ");
                for (ci, chunk) in dt.chunks(*data).enumerate() {
                    if ci > 0 {
                        w.raw(b" ");
                    }
                    w.base64_bytes(chunk);
                }
                w.raw(b"\"");
            }
            LogEvent::Consumption { units } => {
                w.raw(b"\"Program consumption: ");
                w.u64(u64::from(*units));
                w.raw(b" units remaining\"");
            }
            LogEvent::CbRequestUnits { units } => {
                w.raw(b"\"Program ComputeBudget111111111111111111111111111111 request units ");
                w.u64(u64::from(*units));
                w.raw(b"\"");
            }
            LogEvent::ProgramNotDeployed { program } => {
                if let Some(program) = program {
                    let pk = format_log_pubkey(*program, &mut b58_buf);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not deployed\"");
                } else {
                    w.raw(br#""Program is not deployed""#);
                }
            }
            LogEvent::ProgramNotCached { program } => {
                if let Some(program) = program {
                    let pk = format_log_pubkey(*program, &mut b58_buf);
                    w.raw(b"\"Program ");
                    w.raw(pk);
                    w.raw(b" is not cached\"");
                } else {
                    w.raw(br#""Program is not cached""#);
                }
            }
            LogEvent::UnknownProgram { program } => {
                w.raw(b"\"Unknown program ");
                w.write_json_escaped(st.resolve(*program));
                w.raw(b"\"");
            }
            LogEvent::UnknownAccount { account } => {
                w.raw(b"\"Instruction references an unknown account ");
                w.write_json_escaped(st.resolve(*account));
                w.raw(b"\"");
            }
            LogEvent::VerifyEd25519 => w.raw(br#""VerifyEd25519""#),
            LogEvent::VerifySecp256k1 => w.raw(br#""VerifySecp256k1""#),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => {
                let pk = format_log_pubkey(*account, &mut b58_buf);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s writable privilege escalated\"");
            }
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => {
                let pk = format_log_pubkey(*account, &mut b58_buf);
                w.raw(b"\"");
                w.raw(pk);
                w.raw(b"'s signer privilege escalated\"");
            }
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
                let pk = format_log_pubkey(*account, &mut b58_buf);
                w.raw(b"\"failed to verify account ");
                w.raw(pk);
                w.raw(b" instruction spent from the balance of an account it does not own\"");
            }
            LogEvent::CloseContextState => w.raw(br#""CloseContextState""#),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                w.json_str(st.resolve(*text));
            }
            LogEvent::ProgramIdMismatch => w.raw(br#""Program id mismatch""#),
            LogEvent::System(system_log) => {
                scratch.clear();
                let resolver = EmptyPubkeyResolver;
                system_log.write_to(st, &resolver, &mut scratch);
                w.json_str(&scratch);
            }
        }
    }
    w.raw(b"]");
}

// ============================================================================
// Exported WASM ABI
// ============================================================================

#[unsafe(no_mangle)]
pub extern "C" fn bz_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bz_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    unsafe {
        let _ = Vec::from_raw_parts(ptr, 0, len);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_last_error() -> u64 {
    STATE.with(|s| {
        let s = s.borrow();
        let len = s.last_error.len();
        if len == 0 {
            0
        } else {
            ((len as u64) << 32) | (s.last_error.as_ptr() as usize as u64)
        }
    })
}

/// Open a raw `archive-v2-blocks.zstd` slice (+ optional raw `signatures.bin` slice).
/// Returns non-zero handle on success, or 0 on error (`bz_last_error()`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn bz_open_hot_block(
    slot: u64,
    hot_ptr: *const u8,
    hot_len: usize,
    is_zstd: u32,
    sigs_ptr: *const u8,
    sigs_len: usize,
) -> u32 {
    let hot_input = if hot_ptr.is_null() || hot_len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(hot_ptr, hot_len) }
    };
    let sigs_vec = if sigs_ptr.is_null() || sigs_len == 0 {
        Vec::new()
    } else {
        unsafe { slice::from_raw_parts(sigs_ptr, sigs_len) }.to_vec()
    };

    let res = (|| -> Result<OpenedHotBlock, String> {
        let hot_raw = if is_zstd != 0 {
            decompress_zstd(hot_input)?
        } else {
            hot_input.to_vec()
        };
        OpenedHotBlock::from_raw(slot, hot_raw, sigs_vec)
    })();

    STATE.with(|s| {
        let mut s = s.borrow_mut();
        match res {
            Ok(block) => s.insert(block),
            Err(err) => {
                s.set_error(err);
                0
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_close_hot_block(handle: u32) {
    STATE.with(|s| s.borrow_mut().remove(handle));
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_hot_summary_json(handle: u32) -> u64 {
    STATE.with(|s| {
        let res = {
            let s_ref = s.borrow();
            match s_ref.get(handle) {
                Some(block) => render_hot_summary(block),
                None => Err(format!("unknown hot block handle {handle}")),
            }
        };
        match res {
            Ok(bytes) => pack_owned_vec(bytes),
            Err(err) => {
                s.borrow_mut().set_error(err);
                0
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn bz_hot_tx_meta_json(handle: u32, tx_index: u32) -> u64 {
    STATE.with(|s| {
        let res = {
            let s_ref = s.borrow();
            match s_ref.get(handle) {
                Some(block) => render_hot_tx_meta(block, tx_index as usize),
                None => Err(format!("unknown hot block handle {handle}")),
            }
        };
        match res {
            Ok(bytes) => pack_owned_vec(bytes),
            Err(err) => {
                s.borrow_mut().set_error(err);
                0
            }
        }
    })
}
