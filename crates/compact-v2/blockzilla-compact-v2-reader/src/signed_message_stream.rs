//! Zero-copy streaming decoder and canonical wire-message emitter for Compact V2 transactions.
//!
//! Emits exact Solana Legacy, V0, or V1 signed-message bytes directly into a [`SignedMessageSink`]
//! with zero per-transaction heap allocations on Legacy/V0 fast paths, using direct borrowed
//! slices from `message_bytes`, [`BlockhashResolver`], and any [`PubkeySliceResolver`].

use smallvec::SmallVec;
use thiserror::Error;

use crate::{
    BlockhashResolver, BlockhashResolverError, CompactV2MessageSchema, SignedMessageError,
    VoteHashKind, VoteHashResolver, pubkey_registry::PubkeySliceResolver,
};

const VERSIONED_MESSAGE_PREFIX: u8 = 0x80;
const V0_MESSAGE_VERSION: u8 = 0;
const V1_MESSAGE_VERSION: u8 = 1;
const MAX_MESSAGE_ACCOUNTS: usize = 256;
const MAX_SHORT_VEC_ITEMS: usize = u16::MAX as usize;
const V1_MAX_ADDRESSES: usize = 64;
const V1_MAX_INSTRUCTIONS: usize = 64;

const MAX_CREATE_ACCOUNT_WITH_SEED_BYTES: usize = MAX_SHORT_VEC_ITEMS - 92;
const MAX_ALLOCATE_WITH_SEED_BYTES: usize = MAX_SHORT_VEC_ITEMS - 84;
const MAX_ASSIGN_WITH_SEED_BYTES: usize = MAX_SHORT_VEC_ITEMS - 76;
const MAX_TRANSFER_WITH_SEED_BYTES: usize = MAX_SHORT_VEC_ITEMS - 52;

const V1_CONFIG_PRIORITY_FEE: u32 = 0b11;
const V1_CONFIG_COMPUTE_UNIT_LIMIT: u32 = 0b100;
const V1_CONFIG_LOADED_ACCOUNTS_DATA_SIZE: u32 = 0b1000;
const V1_CONFIG_HEAP_SIZE: u32 = 0b1_0000;

/// Errors raised while streaming Compact V2 message bytes into canonical wire format.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SignedMessageStreamError {
    #[error(transparent)]
    SignedMessage(#[from] SignedMessageError),
    #[error(transparent)]
    Blockhash(#[from] BlockhashResolverError),
    #[error("pubkey registry id {id} is outside 1..={entries}")]
    PubkeyIdOutOfRange { id: u32, entries: u32 },
    #[error("invalid Compact V2 wire message: {0}")]
    Wire(&'static str),
}

pub type SignedMessageStreamResult<T> = std::result::Result<T, SignedMessageStreamError>;

/// Sink receiving exact canonical Solana signed-message bytes in wire order.
pub trait SignedMessageSink {
    fn write_bytes(&mut self, bytes: &[u8]);

    #[inline(always)]
    fn write_byte(&mut self, byte: u8) {
        self.write_bytes(&[byte]);
    }
}

impl SignedMessageSink for Vec<u8> {
    #[inline(always)]
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }

    #[inline(always)]
    fn write_byte(&mut self, byte: u8) {
        self.push(byte);
    }
}

impl<T: SignedMessageSink + ?Sized> SignedMessageSink for &mut T {
    #[inline(always)]
    fn write_bytes(&mut self, bytes: &[u8]) {
        (**self).write_bytes(bytes);
    }

    #[inline(always)]
    fn write_byte(&mut self, byte: u8) {
        (**self).write_byte(byte);
    }
}

/// Reusable per-worker buffers for [`stream_compact_v2_signed_message`].
#[derive(Debug, Clone)]
pub struct SignedMessageStreamScratch {
    ix_buf: Vec<u8>,
    v1_header_buf: Vec<u8>,
    v1_payload_buf: Vec<u8>,
    captured_signers: SmallVec<[([u8; 32], Option<u32>); 4]>,
}

impl Default for SignedMessageStreamScratch {
    fn default() -> Self {
        Self {
            ix_buf: Vec::with_capacity(256),
            v1_header_buf: Vec::with_capacity(1024),
            v1_payload_buf: Vec::with_capacity(1024),
            captured_signers: SmallVec::new(),
        }
    }
}

impl SignedMessageStreamScratch {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline(always)]
    pub fn captured_signers(&self) -> &[([u8; 32], Option<u32>)] {
        &self.captured_signers
    }
}

/// Controls how `VoteTowerSync` / `VoteTowerSyncSwitch` ambiguity is handled during streaming.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedMessageStreamMode {
    /// Fail fast on the first `VoteTowerSync*` instruction without decoding it.
    FastUnambiguous,
    /// Emit a single candidate form when `<= 1` `VoteTowerSync*` instructions are present.
    SingleTowerSync { historical: bool },
    /// Canonical V3 mode: every `VoteTowerSync*` instruction uses the canonical wire form,
    /// so any number of `VoteTowerSync*` instructions stream directly with zero Ed25519 proof.
    CanonicalTowerSync,
}

/// Result of streaming one Compact V2 transaction message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedMessageStreamOutcome {
    Emitted {
        first_signer: [u8; 32],
        first_signer_registry_id: Option<u32>,
        num_required_signatures: u8,
        had_tower_sync: bool,
        is_v1: bool,
    },
    NeedsTowerSync,
    MultiTowerSync,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MsgKind {
    Legacy,
    V0,
    V1,
}

/// Stream canonical Solana signed-message wire bytes directly from Compact V2 `message_bytes` into
/// `sink`, resolving compact pubkeys and blockhashes by reference with zero per-tx heap allocations
/// on the Legacy/V0 fast paths.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn stream_compact_v2_signed_message<R: PubkeySliceResolver, S: SignedMessageSink>(
    schema: CompactV2MessageSchema,
    bytes: &[u8],
    registry: &R,
    blockhashes: &BlockhashResolver,
    vote_hashes: Option<&dyn VoteHashResolver>,
    mode: SignedMessageStreamMode,
    capture_all_signers: bool,
    scratch: &mut SignedMessageStreamScratch,
    sink: &mut S,
) -> SignedMessageStreamResult<SignedMessageStreamOutcome> {
    if capture_all_signers {
        scratch.captured_signers.clear();
    }
    match schema {
        CompactV2MessageSchema::Current => stream_const::<false, R, S>(
            bytes,
            registry,
            blockhashes,
            vote_hashes,
            mode,
            capture_all_signers,
            scratch,
            sink,
        ),
        CompactV2MessageSchema::May24PreUnknownFallbacks => stream_const::<true, R, S>(
            bytes,
            registry,
            blockhashes,
            vote_hashes,
            mode,
            capture_all_signers,
            scratch,
            sink,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_const<const MAY24: bool, R: PubkeySliceResolver, S: SignedMessageSink>(
    bytes: &[u8],
    registry: &R,
    blockhashes: &BlockhashResolver,
    vote_hashes: Option<&dyn VoteHashResolver>,
    mode: SignedMessageStreamMode,
    capture_all_signers: bool,
    scratch: &mut SignedMessageStreamScratch,
    sink: &mut S,
) -> SignedMessageStreamResult<SignedMessageStreamOutcome> {
    let mut cursor = bytes;
    let kind = match read_leb128_u32_fast(&mut cursor)? {
        0 => MsgKind::Legacy,
        1 => MsgKind::V0,
        2 if !MAY24 => MsgKind::V1,
        _ => return Err(SignedMessageStreamError::Wire("invalid message kind tag")),
    };

    if cursor.len() < 3 {
        return Err(SignedMessageStreamError::Wire("truncated message header"));
    }
    let header = [cursor[0], cursor[1], cursor[2]];
    cursor = &cursor[3..];

    if kind == MsgKind::V1 {
        return stream_v1::<MAY24, R, S>(
            &mut cursor,
            header,
            registry,
            blockhashes,
            vote_hashes,
            mode,
            capture_all_signers,
            scratch,
            sink,
        );
    }

    let num_required = usize::from(header[0]);
    let readonly_signed = usize::from(header[1]);
    let readonly_unsigned = usize::from(header[2]);

    if kind == MsgKind::V0 {
        sink.write_byte(VERSIONED_MESSAGE_PREFIX | V0_MESSAGE_VERSION);
    }
    sink.write_bytes(&header);

    let static_count = read_bounded_len_fast(&mut cursor, MAX_MESSAGE_ACCOUNTS, 1)?;
    validate_header_partitions(
        kind == MsgKind::Legacy,
        header,
        static_count,
        num_required,
        readonly_signed,
        readonly_unsigned,
    )?;

    let (sv_buf, sv_len) = encode_short_vec_u16(static_count)?;
    sink.write_bytes(&sv_buf[..sv_len]);

    let mut first_signer = [0u8; 32];
    let mut first_signer_reg_id = None;
    for idx in 0..static_count {
        let (key, reg_id) = read_and_resolve_pubkey(&mut cursor, registry)?;
        if idx == 0 {
            first_signer = *key;
            first_signer_reg_id = reg_id;
        }
        if capture_all_signers && idx < num_required {
            scratch.captured_signers.push((*key, reg_id));
        }
        sink.write_bytes(key);
    }

    let blockhash = read_recent_blockhash(&mut cursor, blockhashes)?;
    sink.write_bytes(blockhash);

    let instruction_count = read_bounded_len_fast(&mut cursor, MAX_SHORT_VEC_ITEMS, 1)?;
    let (ix_cnt_buf, ix_cnt_len) = encode_short_vec_u16(instruction_count)?;
    sink.write_bytes(&ix_cnt_buf[..ix_cnt_len]);

    let mut max_account_index: u8 = 0;
    let mut had_any_account_index = false;
    let mut tower_sync_count = 0usize;

    for _ in 0..instruction_count {
        let program_id_index = read_u8_fast(&mut cursor)?;
        if program_id_index == 0 || usize::from(program_id_index) >= static_count {
            return Err(SignedMessageStreamError::Wire(
                "instruction program_id_index out of bounds or fee payer",
            ));
        }
        sink.write_byte(program_id_index);

        let accounts = read_bytes_bounded_fast(&mut cursor, MAX_SHORT_VEC_ITEMS)?;
        for &acc_idx in accounts {
            max_account_index = max_account_index.max(acc_idx);
            had_any_account_index = true;
        }
        let (acc_len_buf, acc_len_sz) = encode_short_vec_u16(accounts.len())?;
        sink.write_bytes(&acc_len_buf[..acc_len_sz]);
        sink.write_bytes(accounts);

        let tag = read_leb128_u32_fast(&mut cursor)?;
        if let Some(raw_data) = try_read_raw_instruction_data::<MAY24>(&mut cursor, tag)? {
            let (d_len_buf, d_len_sz) = encode_short_vec_u16(raw_data.len())?;
            sink.write_bytes(&d_len_buf[..d_len_sz]);
            sink.write_bytes(raw_data);
        } else {
            let is_tower = is_tower_sync_tag::<MAY24>(tag);
            if is_tower {
                match mode {
                    SignedMessageStreamMode::FastUnambiguous => {
                        return Ok(SignedMessageStreamOutcome::NeedsTowerSync);
                    }
                    SignedMessageStreamMode::SingleTowerSync { .. } => {
                        tower_sync_count += 1;
                        if tower_sync_count > 1 {
                            return Ok(SignedMessageStreamOutcome::MultiTowerSync);
                        }
                    }
                    SignedMessageStreamMode::CanonicalTowerSync => {
                        tower_sync_count += 1;
                    }
                }
            }
            let historical = match mode {
                SignedMessageStreamMode::FastUnambiguous
                | SignedMessageStreamMode::CanonicalTowerSync => false,
                SignedMessageStreamMode::SingleTowerSync { historical } => historical,
            };
            let mut stack_buf = [0u8; 64];
            if let Some(len) =
                try_encode_fixed_instruction_to_stack::<MAY24>(&mut cursor, tag, &mut stack_buf)?
            {
                let (d_len_buf, d_len_sz) = encode_short_vec_u16(len)?;
                sink.write_bytes(&d_len_buf[..d_len_sz]);
                sink.write_bytes(&stack_buf[..len]);
            } else {
                scratch.ix_buf.clear();
                encode_variable_typed_instruction::<MAY24>(
                    &mut cursor,
                    tag,
                    vote_hashes,
                    historical,
                    &mut scratch.ix_buf,
                )?;
                let (d_len_buf, d_len_sz) = encode_short_vec_u16(scratch.ix_buf.len())?;
                sink.write_bytes(&d_len_buf[..d_len_sz]);
                sink.write_bytes(&scratch.ix_buf);
            }
        }
    }

    let mut expected_loaded_writable = 0usize;
    let mut expected_loaded_readonly = 0usize;
    if kind == MsgKind::V0 {
        let lookup_count = read_bounded_len_fast(&mut cursor, MAX_MESSAGE_ACCOUNTS, 1)?;
        let (l_cnt_buf, l_cnt_len) = encode_short_vec_u16(lookup_count)?;
        sink.write_bytes(&l_cnt_buf[..l_cnt_len]);
        for _ in 0..lookup_count {
            let (table_key, _) = read_and_resolve_pubkey(&mut cursor, registry)?;
            let writable = read_bytes_bounded_fast(&mut cursor, MAX_MESSAGE_ACCOUNTS)?;
            let readonly = read_bytes_bounded_fast(&mut cursor, MAX_MESSAGE_ACCOUNTS)?;
            if writable.is_empty() && readonly.is_empty() {
                return Err(SignedMessageStreamError::Wire(
                    "V0 address table lookup must load at least one account",
                ));
            }
            expected_loaded_writable += writable.len();
            expected_loaded_readonly += readonly.len();
            sink.write_bytes(table_key);
            let (w_len_buf, w_len_sz) = encode_short_vec_u16(writable.len())?;
            sink.write_bytes(&w_len_buf[..w_len_sz]);
            sink.write_bytes(writable);
            let (r_len_buf, r_len_sz) = encode_short_vec_u16(readonly.len())?;
            sink.write_bytes(&r_len_buf[..r_len_sz]);
            sink.write_bytes(readonly);
        }
    }

    if !cursor.is_empty() {
        return Err(SignedMessageStreamError::Wire(
            "trailing bytes in Compact V2 message",
        ));
    }

    let total_accounts = static_count
        .checked_add(expected_loaded_writable)
        .and_then(|c| c.checked_add(expected_loaded_readonly))
        .ok_or(SignedMessageStreamError::Wire("account count overflow"))?;
    if total_accounts > MAX_MESSAGE_ACCOUNTS {
        return Err(SignedMessageStreamError::Wire("total accounts exceeds 256"));
    }
    if had_any_account_index && usize::from(max_account_index) >= total_accounts {
        return Err(SignedMessageStreamError::Wire(
            "instruction account index out of bounds",
        ));
    }

    Ok(SignedMessageStreamOutcome::Emitted {
        first_signer,
        first_signer_registry_id: first_signer_reg_id,
        num_required_signatures: header[0],
        had_tower_sync: tower_sync_count > 0,
        is_v1: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn stream_v1<'a, const MAY24: bool, R: PubkeySliceResolver, S: SignedMessageSink>(
    cursor: &mut &'a [u8],
    header: [u8; 3],
    registry: &'a R,
    blockhashes: &'a BlockhashResolver,
    vote_hashes: Option<&dyn VoteHashResolver>,
    mode: SignedMessageStreamMode,
    capture_all_signers: bool,
    scratch: &mut SignedMessageStreamScratch,
    sink: &mut S,
) -> SignedMessageStreamResult<SignedMessageStreamOutcome> {
    let priority_fee = read_option_leb128_u64(cursor)?;
    let compute_unit_limit = read_option_leb128_u32(cursor)?;
    let loaded_accounts_data_size_limit = read_option_leb128_u32(cursor)?;
    let heap_size = read_option_leb128_u32(cursor)?;

    let static_count = read_bounded_len_fast(cursor, V1_MAX_ADDRESSES, 1)?;
    let num_required = usize::from(header[0]);
    let readonly_signed = usize::from(header[1]);
    let readonly_unsigned = usize::from(header[2]);
    validate_header_partitions(
        false,
        header,
        static_count,
        num_required,
        readonly_signed,
        readonly_unsigned,
    )?;

    scratch.v1_header_buf.clear();
    scratch
        .v1_header_buf
        .push(VERSIONED_MESSAGE_PREFIX | V1_MESSAGE_VERSION);
    scratch.v1_header_buf.extend_from_slice(&header);

    let mut mask = 0u32;
    if priority_fee.is_some() {
        mask |= V1_CONFIG_PRIORITY_FEE;
    }
    if compute_unit_limit.is_some() {
        mask |= V1_CONFIG_COMPUTE_UNIT_LIMIT;
    }
    if loaded_accounts_data_size_limit.is_some() {
        mask |= V1_CONFIG_LOADED_ACCOUNTS_DATA_SIZE;
    }
    if heap_size.is_some() {
        mask |= V1_CONFIG_HEAP_SIZE;
    }
    scratch.v1_header_buf.extend_from_slice(&mask.to_le_bytes());

    let keys_start = scratch.v1_header_buf.len();
    scratch.v1_header_buf.resize(keys_start + 34, 0);

    let mut first_signer = [0u8; 32];
    let mut first_signer_reg_id = None;
    for idx in 0..static_count {
        let (key, reg_id) = read_and_resolve_pubkey(cursor, registry)?;
        if idx == 0 {
            first_signer = *key;
            first_signer_reg_id = reg_id;
        }
        if capture_all_signers && idx < num_required {
            scratch.captured_signers.push((*key, reg_id));
        }
        scratch.v1_header_buf.extend_from_slice(key);
    }

    let blockhash = read_recent_blockhash(cursor, blockhashes)?;
    scratch.v1_header_buf[keys_start..keys_start + 32].copy_from_slice(blockhash);

    let instruction_count = read_bounded_len_fast(cursor, V1_MAX_INSTRUCTIONS, 1)?;
    scratch.v1_header_buf[keys_start + 32] = u8::try_from(instruction_count)
        .map_err(|_| SignedMessageStreamError::Wire("v1 ix count"))?;
    scratch.v1_header_buf[keys_start + 33] =
        u8::try_from(static_count).map_err(|_| SignedMessageStreamError::Wire("v1 addr count"))?;

    if let Some(pf) = priority_fee {
        scratch.v1_header_buf.extend_from_slice(&pf.to_le_bytes());
    }
    if let Some(cu) = compute_unit_limit {
        scratch.v1_header_buf.extend_from_slice(&cu.to_le_bytes());
    }
    if let Some(ld) = loaded_accounts_data_size_limit {
        scratch.v1_header_buf.extend_from_slice(&ld.to_le_bytes());
    }
    if let Some(hs) = heap_size {
        scratch.v1_header_buf.extend_from_slice(&hs.to_le_bytes());
    }

    scratch.v1_payload_buf.clear();
    let mut tower_sync_count = 0usize;

    for _ in 0..instruction_count {
        let program_id_index = read_u8_fast(cursor)?;
        if program_id_index == 0 || usize::from(program_id_index) >= static_count {
            return Err(SignedMessageStreamError::Wire(
                "V1 instruction program_id_index out of bounds or fee payer",
            ));
        }
        let accounts = read_bytes_bounded_fast(cursor, u8::MAX as usize)?;
        for &acc_idx in accounts {
            if usize::from(acc_idx) >= static_count {
                return Err(SignedMessageStreamError::Wire(
                    "V1 instruction account index out of bounds",
                ));
            }
        }

        let tag = read_leb128_u32_fast(cursor)?;
        let mut stack_buf = [0u8; 64];
        let data_slice: &[u8] =
            if let Some(raw_data) = try_read_raw_instruction_data::<MAY24>(cursor, tag)? {
                raw_data
            } else {
                let is_tower = is_tower_sync_tag::<MAY24>(tag);
                if is_tower {
                    match mode {
                        SignedMessageStreamMode::FastUnambiguous => {
                            return Ok(SignedMessageStreamOutcome::NeedsTowerSync);
                        }
                        SignedMessageStreamMode::SingleTowerSync { .. } => {
                            tower_sync_count += 1;
                            if tower_sync_count > 1 {
                                return Ok(SignedMessageStreamOutcome::MultiTowerSync);
                            }
                        }
                        SignedMessageStreamMode::CanonicalTowerSync => {
                            tower_sync_count += 1;
                        }
                    }
                }
                let historical = match mode {
                    SignedMessageStreamMode::FastUnambiguous
                    | SignedMessageStreamMode::CanonicalTowerSync => false,
                    SignedMessageStreamMode::SingleTowerSync { historical } => historical,
                };
                if let Some(len) =
                    try_encode_fixed_instruction_to_stack::<MAY24>(cursor, tag, &mut stack_buf)?
                {
                    &stack_buf[..len]
                } else {
                    scratch.ix_buf.clear();
                    encode_variable_typed_instruction::<MAY24>(
                        cursor,
                        tag,
                        vote_hashes,
                        historical,
                        &mut scratch.ix_buf,
                    )?;
                    scratch.ix_buf.as_slice()
                }
            };

        let num_accounts = u8::try_from(accounts.len())
            .map_err(|_| SignedMessageStreamError::Wire("v1 accounts exceed u8"))?;
        let data_len = u16::try_from(data_slice.len())
            .map_err(|_| SignedMessageStreamError::Wire("v1 instruction data exceeds u16"))?;
        scratch.v1_header_buf.push(program_id_index);
        scratch.v1_header_buf.push(num_accounts);
        scratch
            .v1_header_buf
            .extend_from_slice(&data_len.to_le_bytes());

        scratch.v1_payload_buf.extend_from_slice(accounts);
        scratch.v1_payload_buf.extend_from_slice(data_slice);
    }

    if !cursor.is_empty() {
        return Err(SignedMessageStreamError::Wire(
            "trailing bytes in Compact V2 V1 message",
        ));
    }

    // Stream directly to `sink` in two slices without concatenating `v1_payload_buf` onto
    // `v1_header_buf`.
    sink.write_bytes(&scratch.v1_header_buf);
    sink.write_bytes(&scratch.v1_payload_buf);

    Ok(SignedMessageStreamOutcome::Emitted {
        first_signer,
        first_signer_registry_id: first_signer_reg_id,
        num_required_signatures: header[0],
        had_tower_sync: tower_sync_count > 0,
        is_v1: true,
    })
}

#[inline(always)]
fn validate_header_partitions(
    is_legacy: bool,
    header: [u8; 3],
    static_count: usize,
    num_required: usize,
    readonly_signed: usize,
    readonly_unsigned: usize,
) -> SignedMessageStreamResult<()> {
    if is_legacy && (header[0] & VERSIONED_MESSAGE_PREFIX) != 0 {
        return Err(SignedMessageError::LegacyRequiredSignaturesSetVersionBit {
            required: header[0],
        }
        .into());
    }
    if num_required > static_count {
        return Err(SignedMessageError::RequiredSignaturesExceedStaticKeys {
            required: header[0],
            static_keys: static_count,
        }
        .into());
    }
    if num_required == 0 || readonly_signed == num_required {
        return Err(SignedMessageError::NoWritableFeePayer {
            readonly: header[1],
            required: header[0],
        }
        .into());
    }
    if readonly_signed > num_required {
        return Err(SignedMessageError::ReadonlySignedExceedRequired {
            readonly: header[1],
            required: header[0],
        }
        .into());
    }
    let unsigned_static = static_count.saturating_sub(num_required);
    if readonly_unsigned > unsigned_static {
        return Err(SignedMessageError::ReadonlyUnsignedExceedUnsignedStatic {
            readonly: header[2],
            unsigned_static,
        }
        .into());
    }
    Ok(())
}

#[inline(always)]
fn is_tower_sync_tag<const MAY24: bool>(tag: u32) -> bool {
    if MAY24 {
        tag == 5 || tag == 6
    } else {
        tag == 7 || tag == 8
    }
}

#[inline(always)]
fn try_read_raw_instruction_data<'de, const MAY24: bool>(
    cursor: &mut &'de [u8],
    tag: u32,
) -> SignedMessageStreamResult<Option<&'de [u8]>> {
    let is_raw = if MAY24 { tag == 0 } else { tag <= 2 };
    if is_raw {
        Ok(Some(read_bytes_bounded_fast(cursor, MAX_SHORT_VEC_ITEMS)?))
    } else {
        Ok(None)
    }
}

#[inline(always)]
fn normalize_typed_tag<const MAY24: bool>(tag: u32) -> SignedMessageStreamResult<u32> {
    if MAY24 {
        match tag {
            1 => Ok(3), // ComputeBudget
            2 => Ok(4), // System
            3 => Ok(5), // VoteCompactUpdateVoteState
            4 => Ok(6), // VoteCompactUpdateVoteStateSwitch
            5 => Ok(7), // VoteTowerSync
            6 => Ok(8), // VoteTowerSyncSwitch
            _ => Err(SignedMessageStreamError::Wire(
                "invalid MAY24 instruction tag",
            )),
        }
    } else {
        Ok(tag)
    }
}

/// Fast path for fixed-size `ComputeBudget` (<= 9B) and non-seed `System` (<= 52B) instructions
/// directly onto a stack `[u8; 64]`, avoiding `ix_buf` clears/extends entirely.
#[inline]
fn try_encode_fixed_instruction_to_stack<const MAY24: bool>(
    cursor: &mut &[u8],
    tag: u32,
    buf: &mut [u8; 64],
) -> SignedMessageStreamResult<Option<usize>> {
    let norm = normalize_typed_tag::<MAY24>(tag)?;
    match norm {
        3 => {
            let sub = read_leb128_u32_fast(cursor)?;
            match sub {
                0 => {
                    buf[0] = 0;
                    Ok(Some(1))
                }
                1 | 2 | 4 => {
                    let v = read_leb128_u32_fast(cursor)?;
                    buf[0] = sub as u8;
                    buf[1..5].copy_from_slice(&v.to_le_bytes());
                    Ok(Some(5))
                }
                3 => {
                    let v = read_leb128_u64_fast(cursor)?;
                    buf[0] = 3;
                    buf[1..9].copy_from_slice(&v.to_le_bytes());
                    Ok(Some(9))
                }
                _ => Err(SignedMessageStreamError::Wire("invalid ComputeBudget tag")),
            }
        }
        4 => {
            let saved = *cursor;
            let variant = read_leb128_u32_fast(cursor)?;
            match variant {
                0 | 13 => {
                    let lamports = read_leb128_u64_fast(cursor)?;
                    let space = read_leb128_u64_fast(cursor)?;
                    let owner = read_fixed_32(cursor)?;
                    buf[0..4].copy_from_slice(&variant.to_le_bytes());
                    buf[4..12].copy_from_slice(&lamports.to_le_bytes());
                    buf[12..20].copy_from_slice(&space.to_le_bytes());
                    buf[20..52].copy_from_slice(owner);
                    Ok(Some(52))
                }
                1 | 6 | 7 => {
                    let key = read_fixed_32(cursor)?;
                    buf[0..4].copy_from_slice(&variant.to_le_bytes());
                    buf[4..36].copy_from_slice(key);
                    Ok(Some(36))
                }
                2 | 5 | 8 => {
                    let v = read_leb128_u64_fast(cursor)?;
                    buf[0..4].copy_from_slice(&variant.to_le_bytes());
                    buf[4..12].copy_from_slice(&v.to_le_bytes());
                    Ok(Some(12))
                }
                4 | 12 => {
                    buf[0..4].copy_from_slice(&variant.to_le_bytes());
                    Ok(Some(4))
                }
                _ => {
                    // Seeded variants (3, 9, 10, 11) rewind cleanly to variable encoder.
                    *cursor = saved;
                    Ok(None)
                }
            }
        }
        _ => Ok(None),
    }
}

fn encode_variable_typed_instruction<const MAY24: bool>(
    cursor: &mut &[u8],
    tag: u32,
    vote_hashes: Option<&dyn VoteHashResolver>,
    historical_tower_sync: bool,
    out: &mut Vec<u8>,
) -> SignedMessageStreamResult<()> {
    let norm = normalize_typed_tag::<MAY24>(tag)?;
    match norm {
        4 => encode_system_seed_instruction(cursor, out),
        5 => encode_vote_state_update(cursor, 12, vote_hashes, out),
        6 => {
            encode_vote_state_update(cursor, 13, vote_hashes, out)?;
            let switch_hash = read_aux_vote_hash(cursor)?;
            out.extend_from_slice(&switch_hash);
            Ok(())
        }
        7 => {
            if historical_tower_sync {
                encode_historical_tower_sync(cursor, 14, vote_hashes, out)
            } else {
                encode_canonical_tower_sync(cursor, 14, vote_hashes, out)
            }
        }
        8 => {
            if historical_tower_sync {
                encode_historical_tower_sync(cursor, 15, vote_hashes, out)?;
            } else {
                encode_canonical_tower_sync(cursor, 15, vote_hashes, out)?;
            }
            let switch_hash = read_aux_vote_hash(cursor)?;
            out.extend_from_slice(&switch_hash);
            Ok(())
        }
        _ => Err(SignedMessageStreamError::Wire("invalid instruction tag")),
    }
}

fn encode_system_seed_instruction(
    cursor: &mut &[u8],
    out: &mut Vec<u8>,
) -> SignedMessageStreamResult<()> {
    let variant = read_leb128_u32_fast(cursor)?;
    match variant {
        3 => {
            let base = read_fixed_32(cursor)?;
            let seed = read_utf8_bytes_bounded(cursor, MAX_CREATE_ACCOUNT_WITH_SEED_BYTES)?;
            let lamports = read_leb128_u64_fast(cursor)?;
            let space = read_leb128_u64_fast(cursor)?;
            let owner = read_fixed_32(cursor)?;
            out.extend_from_slice(&3u32.to_le_bytes());
            out.extend_from_slice(base);
            out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
            out.extend_from_slice(seed);
            out.extend_from_slice(&lamports.to_le_bytes());
            out.extend_from_slice(&space.to_le_bytes());
            out.extend_from_slice(owner);
        }
        9 => {
            let base = read_fixed_32(cursor)?;
            let seed = read_utf8_bytes_bounded(cursor, MAX_ALLOCATE_WITH_SEED_BYTES)?;
            let space = read_leb128_u64_fast(cursor)?;
            let owner = read_fixed_32(cursor)?;
            out.extend_from_slice(&9u32.to_le_bytes());
            out.extend_from_slice(base);
            out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
            out.extend_from_slice(seed);
            out.extend_from_slice(&space.to_le_bytes());
            out.extend_from_slice(owner);
        }
        10 => {
            let base = read_fixed_32(cursor)?;
            let seed = read_utf8_bytes_bounded(cursor, MAX_ASSIGN_WITH_SEED_BYTES)?;
            let owner = read_fixed_32(cursor)?;
            out.extend_from_slice(&10u32.to_le_bytes());
            out.extend_from_slice(base);
            out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
            out.extend_from_slice(seed);
            out.extend_from_slice(owner);
        }
        11 => {
            let lamports = read_leb128_u64_fast(cursor)?;
            let seed = read_utf8_bytes_bounded(cursor, MAX_TRANSFER_WITH_SEED_BYTES)?;
            let owner = read_fixed_32(cursor)?;
            out.extend_from_slice(&11u32.to_le_bytes());
            out.extend_from_slice(&lamports.to_le_bytes());
            out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
            out.extend_from_slice(seed);
            out.extend_from_slice(owner);
        }
        _ => {
            return Err(SignedMessageStreamError::Wire(
                "invalid System instruction tag",
            ));
        }
    }
    Ok(())
}

fn encode_vote_state_update(
    cursor: &mut &[u8],
    variant: u32,
    vote_hashes: Option<&dyn VoteHashResolver>,
    out: &mut Vec<u8>,
) -> SignedMessageStreamResult<()> {
    let root = read_option_leb128_u64(cursor)?;
    let lockout_count = read_bounded_len_fast(cursor, MAX_SHORT_VEC_ITEMS, 2)?;

    out.extend_from_slice(&variant.to_le_bytes());
    out.extend_from_slice(&root.unwrap_or(u64::MAX).to_le_bytes());
    let (cnt_buf, cnt_len) = encode_short_vec_u16(lockout_count)?;
    out.extend_from_slice(&cnt_buf[..cnt_len]);

    for _ in 0..lockout_count {
        let offset = read_leb128_u64_fast(cursor)?;
        let conf = read_u8_fast(cursor)?;
        push_var_u64(out, offset);
        out.push(conf);
    }

    let bank_hash = read_vote_hash_ref(cursor, VoteHashKind::Bank, vote_hashes)?;
    out.extend_from_slice(&bank_hash);

    let timestamp = read_option_leb128_i64(cursor)?;
    match timestamp {
        Some(ts) => {
            out.push(1);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        None => out.push(0),
    }
    Ok(())
}

fn encode_canonical_tower_sync(
    cursor: &mut &[u8],
    variant: u32,
    vote_hashes: Option<&dyn VoteHashResolver>,
    out: &mut Vec<u8>,
) -> SignedMessageStreamResult<()> {
    encode_vote_state_update(cursor, variant, vote_hashes, out)?;
    let block_id_hash = read_vote_hash_ref(cursor, VoteHashKind::BlockId, vote_hashes)?;
    out.extend_from_slice(&block_id_hash);
    Ok(())
}

fn encode_historical_tower_sync(
    cursor: &mut &[u8],
    variant: u32,
    vote_hashes: Option<&dyn VoteHashResolver>,
    out: &mut Vec<u8>,
) -> SignedMessageStreamResult<()> {
    let root = read_option_leb128_u64(cursor)?;
    let lockout_count = read_bounded_len_fast(cursor, MAX_SHORT_VEC_ITEMS, 2)?;

    out.extend_from_slice(&variant.to_le_bytes());
    out.extend_from_slice(&(lockout_count as u64).to_le_bytes());

    let mut slot = root.unwrap_or(0);
    for _ in 0..lockout_count {
        let offset = read_leb128_u64_fast(cursor)?;
        let conf = read_u8_fast(cursor)?;
        slot = slot
            .checked_add(offset)
            .ok_or(SignedMessageError::VoteLockoutSlotOverflow {
                previous: slot,
                offset,
            })?;
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(&u32::from(conf).to_le_bytes());
    }

    match root {
        Some(r) => {
            out.push(1);
            out.extend_from_slice(&r.to_le_bytes());
        }
        None => out.push(0),
    }

    let bank_hash = read_vote_hash_ref(cursor, VoteHashKind::Bank, vote_hashes)?;
    out.extend_from_slice(&bank_hash);

    let timestamp = read_option_leb128_i64(cursor)?;
    match timestamp {
        Some(ts) => {
            out.push(1);
            out.extend_from_slice(&ts.to_le_bytes());
        }
        None => out.push(0),
    }

    let block_id_hash = read_vote_hash_ref(cursor, VoteHashKind::BlockId, vote_hashes)?;
    out.extend_from_slice(&block_id_hash);
    Ok(())
}

#[inline]
fn read_vote_hash_ref(
    cursor: &mut &[u8],
    kind: VoteHashKind,
    vote_hashes: Option<&dyn VoteHashResolver>,
) -> SignedMessageStreamResult<[u8; 32]> {
    match read_leb128_u32_fast(cursor)? {
        0 => Ok([0u8; 32]),
        1 => {
            let block_id = read_leb128_u32_fast(cursor)?;
            let resolver = vote_hashes
                .ok_or(SignedMessageError::MissingVoteHashResolver { block_id, kind })?;
            Ok(resolver.resolve_vote_hash(block_id, kind)?)
        }
        2 => Ok(*read_fixed_32(cursor)?),
        _ => Err(SignedMessageStreamError::Wire(
            "invalid ArchiveV2VoteHashRef tag",
        )),
    }
}

#[inline]
fn read_aux_vote_hash(cursor: &mut &[u8]) -> SignedMessageStreamResult<[u8; 32]> {
    match read_leb128_u32_fast(cursor)? {
        0 => Ok([0u8; 32]),
        1 => {
            let block_id = read_leb128_u32_fast(cursor)?;
            Err(SignedMessageError::AuxiliaryVoteHashBlockReference { block_id }.into())
        }
        2 => Ok(*read_fixed_32(cursor)?),
        _ => Err(SignedMessageStreamError::Wire(
            "invalid auxiliary VoteHashRef tag",
        )),
    }
}

#[inline(always)]
fn read_and_resolve_pubkey<'a, R: PubkeySliceResolver>(
    cursor: &mut &'a [u8],
    registry: &'a R,
) -> SignedMessageStreamResult<(&'a [u8; 32], Option<u32>)> {
    let id = read_leb128_u32_fast(cursor)?;
    if id != 0 {
        let key = registry.resolve_pubkey_ref(id).ok_or(
            SignedMessageStreamError::PubkeyIdOutOfRange {
                id,
                entries: registry.registry_entries(),
            },
        )?;
        return Ok((key, Some(id)));
    }
    Ok((read_fixed_32(cursor)?, None))
}

#[inline(always)]
fn read_recent_blockhash<'a>(
    cursor: &mut &'a [u8],
    resolver: &'a BlockhashResolver,
) -> SignedMessageStreamResult<&'a [u8; 32]> {
    match read_leb128_u32_fast(cursor)? {
        0 => {
            let raw = read_leb128_u32_fast(cursor)?;
            let id = unzigzag_i32(raw);
            Ok(resolver.resolve_ref(id)?)
        }
        1 => Ok(read_fixed_32(cursor)?),
        _ => Err(SignedMessageStreamError::Wire(
            "invalid CompactRecentBlockhash tag",
        )),
    }
}

#[inline(always)]
fn encode_short_vec_u16(len: usize) -> SignedMessageStreamResult<([u8; 3], usize)> {
    if len > MAX_SHORT_VEC_ITEMS {
        return Err(SignedMessageError::ShortVecLengthTooLarge {
            field: "short_vec",
            actual: len,
        }
        .into());
    }
    let mut v = len;
    let mut buf = [0u8; 3];
    let mut i = 0;
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf[i] = byte;
        i += 1;
        if v == 0 {
            return Ok((buf, i));
        }
    }
}

#[inline(always)]
fn push_var_u64(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            return;
        }
    }
}

#[inline(always)]
fn read_u8_fast(cursor: &mut &[u8]) -> SignedMessageStreamResult<u8> {
    let (&b, rest) = cursor
        .split_first()
        .ok_or(SignedMessageStreamError::Wire("unexpected EOF reading u8"))?;
    *cursor = rest;
    Ok(b)
}

#[inline(always)]
fn read_fixed_32<'a>(cursor: &mut &'a [u8]) -> SignedMessageStreamResult<&'a [u8; 32]> {
    if cursor.len() < 32 {
        return Err(SignedMessageStreamError::Wire(
            "unexpected EOF reading 32-byte array",
        ));
    }
    let (head, tail) = cursor.split_at(32);
    *cursor = tail;
    Ok(head.try_into().expect("split_at(32) guarantees 32 bytes"))
}

#[inline(always)]
fn read_bytes_bounded_fast<'de>(
    cursor: &mut &'de [u8],
    maximum: usize,
) -> SignedMessageStreamResult<&'de [u8]> {
    let len = read_bounded_len_fast(cursor, maximum, 1)?;
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_utf8_bytes_bounded<'de>(
    cursor: &mut &'de [u8],
    maximum: usize,
) -> SignedMessageStreamResult<&'de [u8]> {
    let bytes = read_bytes_bounded_fast(cursor, maximum)?;
    if std::str::from_utf8(bytes).is_err() {
        return Err(SignedMessageStreamError::Wire("invalid UTF-8 system seed"));
    }
    Ok(bytes)
}

#[inline(always)]
fn read_bounded_len_fast(
    cursor: &mut &[u8],
    maximum: usize,
    min_item_bytes: usize,
) -> SignedMessageStreamResult<usize> {
    let len = read_leb128_u64_fast(cursor)?;
    let len =
        usize::try_from(len).map_err(|_| SignedMessageStreamError::Wire("length exceeds usize"))?;
    let max_cap = maximum.min(cursor.len() / min_item_bytes);
    if len > max_cap {
        return Err(SignedMessageStreamError::Wire(
            "length exceeds bounded message bytes",
        ));
    }
    Ok(len)
}

#[inline(always)]
fn read_leb128_u32_fast(cursor: &mut &[u8]) -> SignedMessageStreamResult<u32> {
    let s = *cursor;
    if let Some(&b0) = s.first() {
        if b0 < 0x80 {
            *cursor = &s[1..];
            return Ok(u32::from(b0));
        }
        if s.len() >= 4 {
            let b1 = s[1];
            let v = u32::from(b0 & 0x7f) | (u32::from(b1 & 0x7f) << 7);
            if b1 < 0x80 {
                *cursor = &s[2..];
                return Ok(v);
            }
            let b2 = s[2];
            let v = v | (u32::from(b2 & 0x7f) << 14);
            if b2 < 0x80 {
                *cursor = &s[3..];
                return Ok(v);
            }
            let b3 = s[3];
            let v = v | (u32::from(b3 & 0x7f) << 21);
            if b3 < 0x80 {
                *cursor = &s[4..];
                return Ok(v);
            }
        }
    }
    read_leb128_u32_cold(cursor)
}

#[cold]
fn read_leb128_u32_cold(cursor: &mut &[u8]) -> SignedMessageStreamResult<u32> {
    let val = read_leb128_bounded(cursor, 32)?;
    Ok(val as u32)
}

#[inline(always)]
fn read_leb128_u64_fast(cursor: &mut &[u8]) -> SignedMessageStreamResult<u64> {
    let s = *cursor;
    if let Some(&b0) = s.first() {
        if b0 < 0x80 {
            *cursor = &s[1..];
            return Ok(u64::from(b0));
        }
        if s.len() >= 2 {
            let b1 = s[1];
            if b1 < 0x80 {
                *cursor = &s[2..];
                return Ok(u64::from(b0 & 0x7f) | (u64::from(b1) << 7));
            }
        }
    }
    read_leb128_u64_cold(cursor)
}

#[cold]
fn read_leb128_u64_cold(cursor: &mut &[u8]) -> SignedMessageStreamResult<u64> {
    read_leb128_bounded(cursor, 64)
}

fn read_leb128_bounded(cursor: &mut &[u8], bits: u32) -> SignedMessageStreamResult<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let byte = read_u8_fast(cursor)?;
        let low = u64::from(byte & 0x7f);
        if bits - shift < 7 && low >= (1u64 << (bits - shift)) {
            return Err(SignedMessageStreamError::Wire("LEB128 integer overflow"));
        }
        result |= low << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= bits {
            return Err(SignedMessageStreamError::Wire(
                "LEB128 integer exceeds bit width",
            ));
        }
    }
}

#[inline(always)]
fn read_option_leb128_u64(cursor: &mut &[u8]) -> SignedMessageStreamResult<Option<u64>> {
    match read_u8_fast(cursor)? {
        0 => Ok(None),
        1 => Ok(Some(read_leb128_u64_fast(cursor)?)),
        _ => Err(SignedMessageStreamError::Wire("invalid Option tag")),
    }
}

#[inline(always)]
fn read_option_leb128_i64(cursor: &mut &[u8]) -> SignedMessageStreamResult<Option<i64>> {
    match read_u8_fast(cursor)? {
        0 => Ok(None),
        1 => Ok(Some(unzigzag_i64(read_leb128_u64_fast(cursor)?))),
        _ => Err(SignedMessageStreamError::Wire("invalid Option tag")),
    }
}

#[inline(always)]
fn read_option_leb128_u32(cursor: &mut &[u8]) -> SignedMessageStreamResult<Option<u32>> {
    match read_u8_fast(cursor)? {
        0 => Ok(None),
        1 => Ok(Some(read_leb128_u32_fast(cursor)?)),
        _ => Err(SignedMessageStreamError::Wire("invalid Option tag")),
    }
}

#[inline(always)]
const fn unzigzag_i32(v: u32) -> i32 {
    ((v >> 1) as i32) ^ (-((v & 1) as i32))
}

#[inline(always)]
const fn unzigzag_i64(v: u64) -> i64 {
    ((v >> 1) as i64) ^ (-((v & 1) as i64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MmapPubkeyRegistry, PreviousBlockhash, PreviousBlockhashTail, PreviousBlockhashTailSchema,
        reconstruct_instruction_data_candidates, serialize_signed_message,
        signed_message::{
            ResolvedAddressTableLookup, SignedInstruction, SignedMessage, SignedMessageVersion,
            SignedTransactionConfig,
        },
    };
    use blockzilla_archive_v2::{
        ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstruction,
        ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage, ArchiveV2HotMessagePayload,
        ArchiveV2HotV0Message, ArchiveV2HotV1Message, ArchiveV2SystemInstructionData,
        ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset, ArchiveV2VoteStateUpdate,
        ArchiveV2VoteTowerSync,
    };
    use blockzilla_compact::{
        CompactMessageHeader, CompactTransactionConfig, OwnedCompactAddressTableLookup,
        OwnedCompactRecentBlockhash,
    };
    use blockzilla_primitives::{CompactPubkey, wincode_leb128_config};

    struct DummyVoteHashes;
    impl VoteHashResolver for DummyVoteHashes {
        fn resolve_vote_hash(
            &self,
            block_id: u32,
            kind: VoteHashKind,
        ) -> std::result::Result<[u8; 32], SignedMessageError> {
            let tag = match kind {
                VoteHashKind::Bank => 0xAAu8,
                VoteHashKind::BlockId => 0xBBu8,
            };
            let mut h = [tag; 32];
            h[0] = block_id as u8;
            Ok(h)
        }
    }

    fn make_test_registry_and_blockhashes() -> (MmapPubkeyRegistry, BlockhashResolver) {
        let mut reg_bytes = Vec::new();
        for i in 1u8..=8 {
            reg_bytes.extend_from_slice(&[i; 32]);
        }
        let registry = MmapPubkeyRegistry::from_bytes_owned(reg_bytes).unwrap();
        let mut bh_bytes = Vec::new();
        bh_bytes.extend_from_slice(&[0x50; 32]);
        bh_bytes.extend_from_slice(&[0x51; 32]);
        let resolver = BlockhashResolver::from_bytes(
            &bh_bytes,
            PreviousBlockhashTail {
                schema: PreviousBlockhashTailSchema::CurrentHashAndSlot,
                entries: vec![PreviousBlockhash {
                    hash: [0x99; 32],
                    slot: Some(9),
                }],
            },
        )
        .unwrap();
        (registry, resolver)
    }

    fn reference_wire(
        payload: &ArchiveV2HotMessagePayload,
        reg: &MmapPubkeyRegistry,
        bh: &BlockhashResolver,
        vh: &dyn VoteHashResolver,
        historical_tower: bool,
    ) -> Vec<u8> {
        let resolve_k = |k: &CompactPubkey| match k {
            CompactPubkey::Raw(r) => *r,
            CompactPubkey::Id(id) => *reg.resolve_id(*id).unwrap(),
        };
        let resolve_bh = |r: &OwnedCompactRecentBlockhash| match r {
            OwnedCompactRecentBlockhash::Id(id) => bh.resolve(*id).unwrap(),
            OwnedCompactRecentBlockhash::Nonce(h) => *h,
        };
        let (header, keys, recent, ixs, lookups, cfg) = match payload {
            ArchiveV2HotMessagePayload::Legacy(m) => (
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                None,
                None,
            ),
            ArchiveV2HotMessagePayload::V0(m) => (
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                Some(&m.address_table_lookups),
                None,
            ),
            ArchiveV2HotMessagePayload::V1(m) => (
                m.header,
                &m.account_keys,
                &m.recent_blockhash,
                &m.instructions,
                None,
                Some(m.config),
            ),
        };
        let static_keys: Vec<[u8; 32]> = keys.iter().map(resolve_k).collect();
        let ix_data: Vec<Vec<u8>> = ixs
            .iter()
            .map(|ix| {
                let cands = reconstruct_instruction_data_candidates(&ix.data, Some(vh)).unwrap();
                if cands.len() == 2 && historical_tower {
                    cands[1].bytes.to_vec()
                } else {
                    cands[0].bytes.to_vec()
                }
            })
            .collect();
        let signed_ix: Vec<SignedInstruction<'_>> = ixs
            .iter()
            .zip(&ix_data)
            .map(|(ix, d)| SignedInstruction {
                program_id_index: ix.program_id_index,
                accounts: &ix.accounts,
                data: d,
            })
            .collect();
        let lu_vec = lookups.map(|ls| {
            ls.iter()
                .map(|l| ResolvedAddressTableLookup {
                    account_key: resolve_k(&l.account_key),
                    writable_indexes: &l.writable_indexes,
                    readonly_indexes: &l.readonly_indexes,
                })
                .collect::<Vec<_>>()
        });
        let version = if let Some(c) = cfg {
            SignedMessageVersion::V1 {
                config: SignedTransactionConfig {
                    priority_fee: c.priority_fee,
                    compute_unit_limit: c.compute_unit_limit,
                    loaded_accounts_data_size_limit: c.loaded_accounts_data_size_limit,
                    heap_size: c.heap_size,
                },
            }
        } else if let Some(ls) = &lu_vec {
            SignedMessageVersion::V0 {
                address_table_lookups: ls,
            }
        } else {
            SignedMessageVersion::Legacy
        };
        serialize_signed_message(&SignedMessage {
            version,
            header,
            static_account_keys: &static_keys,
            recent_blockhash: resolve_bh(recent),
            instructions: &signed_ix,
        })
        .unwrap()
    }

    #[test]
    fn streaming_emitter_matches_reference_wire_and_stabilizes_capacities() {
        let (reg, bh) = make_test_registry_and_blockhashes();
        let vh = DummyVoteHashes;

        let system_ixs = vec![
            ArchiveV2HotInstructionData::Raw(vec![1, 2, 3]),
            ArchiveV2HotInstructionData::UnknownSystem(vec![9, 9]),
            ArchiveV2HotInstructionData::UnknownVote(vec![8, 7]),
            ArchiveV2HotInstructionData::ComputeBudget(
                ArchiveV2ComputeBudgetInstructionData::Unused,
            ),
            ArchiveV2HotInstructionData::ComputeBudget(
                ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(65536),
            ),
            ArchiveV2HotInstructionData::ComputeBudget(
                ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(400_000),
            ),
            ArchiveV2HotInstructionData::ComputeBudget(
                ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(12_345),
            ),
            ArchiveV2HotInstructionData::ComputeBudget(
                ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(1_000_000),
            ),
            ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::CreateAccount {
                lamports: 1_000_000,
                space: 165,
                owner: [7u8; 32],
            }),
            ArchiveV2HotInstructionData::System(ArchiveV2SystemInstructionData::Transfer {
                lamports: 42_000,
            }),
            ArchiveV2HotInstructionData::System(
                ArchiveV2SystemInstructionData::CreateAccountWithSeed {
                    base: [3u8; 32],
                    seed: "my-seed".into(),
                    lamports: 500,
                    space: 64,
                    owner: [4u8; 32],
                },
            ),
            ArchiveV2HotInstructionData::System(
                ArchiveV2SystemInstructionData::AdvanceNonceAccount,
            ),
            ArchiveV2HotInstructionData::System(
                ArchiveV2SystemInstructionData::CreateAccountAllowPrefund {
                    lamports: 777,
                    space: 32,
                    owner: [5u8; 32],
                },
            ),
            ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(ArchiveV2VoteStateUpdate {
                root: Some(12345),
                lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                    offset: 2,
                    confirmation_count: 1,
                }],
                hash: ArchiveV2VoteHashRef::Block(3),
                timestamp: Some(-1_700_000_000),
            }),
            ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                update: ArchiveV2VoteStateUpdate {
                    root: None,
                    lockout_offsets: vec![],
                    hash: ArchiveV2VoteHashRef::Raw([0x33; 32]),
                    timestamp: None,
                },
                switch_proof_hash: ArchiveV2VoteHashRef::Zero,
            },
        ];

        let legacy = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(1), CompactPubkey::Raw([0x77; 32])],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(-1),
            instructions: system_ixs
                .into_iter()
                .map(|data| ArchiveV2HotInstruction {
                    program_id_index: 1,
                    accounts: vec![0, 1],
                    data,
                })
                .collect(),
        });

        let v0 = ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(2), CompactPubkey::Id(3)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(1),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 2, 3],
                data: ArchiveV2HotInstructionData::Raw(vec![42, 43]),
            }],
            address_table_lookups: vec![OwnedCompactAddressTableLookup {
                account_key: CompactPubkey::Id(4),
                writable_indexes: vec![1, 2],
                readonly_indexes: vec![3],
            }],
        });

        let v1 = ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            config: CompactTransactionConfig {
                priority_fee: Some(5000),
                compute_unit_limit: None,
                loaded_accounts_data_size_limit: Some(64_000),
                heap_size: Some(32_768),
            },
            account_keys: vec![CompactPubkey::Id(5), CompactPubkey::Raw([0x22; 32])],
            recent_blockhash: OwnedCompactRecentBlockhash::Nonce([0x66; 32]),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0],
                data: ArchiveV2HotInstructionData::Raw(vec![7, 8, 9]),
            }],
        });

        let tower = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(6), CompactPubkey::Id(7)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![ArchiveV2HotInstruction {
                program_id_index: 1,
                accounts: vec![0, 1],
                data: ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                    tower: ArchiveV2VoteTowerSync {
                        update: ArchiveV2VoteStateUpdate {
                            root: Some(100),
                            lockout_offsets: vec![
                                ArchiveV2VoteLockoutOffset {
                                    offset: 1,
                                    confirmation_count: 2,
                                },
                                ArchiveV2VoteLockoutOffset {
                                    offset: 3,
                                    confirmation_count: 1,
                                },
                            ],
                            hash: ArchiveV2VoteHashRef::Block(5),
                            timestamp: Some(1_700_000_001),
                        },
                        block_id_hash: ArchiveV2VoteHashRef::Block(5),
                    },
                    switch_proof_hash: ArchiveV2VoteHashRef::Raw([0x44; 32]),
                },
            }],
        });

        let mut scratch = SignedMessageStreamScratch::default();
        let mut sink_buf = Vec::with_capacity(4096);

        let encoded_items: Vec<(Vec<u8>, Vec<u8>)> = [&legacy, &v0, &v1]
            .iter()
            .map(|p| {
                (
                    wincode::config::serialize(*p, wincode_leb128_config()).unwrap(),
                    reference_wire(p, &reg, &bh, &vh, false),
                )
            })
            .collect();

        // Warmup call then check zero capacity growth across 50 iterations.
        for (enc, expected) in &encoded_items {
            sink_buf.clear();
            let out = stream_compact_v2_signed_message(
                CompactV2MessageSchema::Current,
                enc,
                &reg,
                &bh,
                Some(&vh),
                SignedMessageStreamMode::FastUnambiguous,
                true,
                &mut scratch,
                &mut sink_buf,
            )
            .unwrap();
            assert_eq!(&sink_buf, expected);
            assert!(matches!(out, SignedMessageStreamOutcome::Emitted { .. }));
            assert!(!scratch.captured_signers.spilled());
        }
        let steady_caps = (
            scratch.ix_buf.capacity(),
            scratch.v1_header_buf.capacity(),
            scratch.v1_payload_buf.capacity(),
            sink_buf.capacity(),
        );
        for _ in 0..50 {
            for (enc, expected) in &encoded_items {
                sink_buf.clear();
                stream_compact_v2_signed_message(
                    CompactV2MessageSchema::Current,
                    enc,
                    &reg,
                    &bh,
                    Some(&vh),
                    SignedMessageStreamMode::FastUnambiguous,
                    true,
                    &mut scratch,
                    &mut sink_buf,
                )
                .unwrap();
                assert_eq!(&sink_buf, expected);
            }
        }
        assert_eq!(
            steady_caps,
            (
                scratch.ix_buf.capacity(),
                scratch.v1_header_buf.capacity(),
                scratch.v1_payload_buf.capacity(),
                sink_buf.capacity(),
            )
        );

        // TowerSync canonical & historical parity.
        let tower_encoded = wincode::config::serialize(&tower, wincode_leb128_config()).unwrap();
        sink_buf.clear();
        assert_eq!(
            stream_compact_v2_signed_message(
                CompactV2MessageSchema::Current,
                &tower_encoded,
                &reg,
                &bh,
                Some(&vh),
                SignedMessageStreamMode::FastUnambiguous,
                false,
                &mut scratch,
                &mut sink_buf,
            )
            .unwrap(),
            SignedMessageStreamOutcome::NeedsTowerSync
        );

        for historical in [false, true] {
            let expected = reference_wire(&tower, &reg, &bh, &vh, historical);
            sink_buf.clear();
            let out = stream_compact_v2_signed_message(
                CompactV2MessageSchema::Current,
                &tower_encoded,
                &reg,
                &bh,
                Some(&vh),
                SignedMessageStreamMode::SingleTowerSync { historical },
                true,
                &mut scratch,
                &mut sink_buf,
            )
            .unwrap();
            assert_eq!(sink_buf, expected);
            assert!(matches!(
                out,
                SignedMessageStreamOutcome::Emitted {
                    had_tower_sync: true,
                    ..
                }
            ));
        }

        // CanonicalTowerSync emits canonical bytes for 1 and 2+ TowerSync instructions across Legacy/V0/V1.
        let canonical_expected = reference_wire(&tower, &reg, &bh, &vh, false);
        sink_buf.clear();
        let out = stream_compact_v2_signed_message(
            CompactV2MessageSchema::Current,
            &tower_encoded,
            &reg,
            &bh,
            Some(&vh),
            SignedMessageStreamMode::CanonicalTowerSync,
            true,
            &mut scratch,
            &mut sink_buf,
        )
        .unwrap();
        assert_eq!(sink_buf, canonical_expected);
        assert!(matches!(
            out,
            SignedMessageStreamOutcome::Emitted {
                had_tower_sync: true,
                is_v1: false,
                ..
            }
        ));

        let make_tower_ix = || ArchiveV2HotInstruction {
            program_id_index: 1,
            accounts: vec![0, 1],
            data: ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                tower: ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: Some(100),
                        lockout_offsets: vec![
                            ArchiveV2VoteLockoutOffset {
                                offset: 1,
                                confirmation_count: 2,
                            },
                            ArchiveV2VoteLockoutOffset {
                                offset: 3,
                                confirmation_count: 1,
                            },
                        ],
                        hash: ArchiveV2VoteHashRef::Block(0),
                        timestamp: Some(1_700_000_000),
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Block(0),
                },
                switch_proof_hash: ArchiveV2VoteHashRef::Raw([0xaa; 32]),
            },
        };

        let multi_tower_legacy = ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
            header: CompactMessageHeader {
                num_required_signatures: 1,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 1,
            },
            account_keys: vec![CompactPubkey::Id(6), CompactPubkey::Id(7)],
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: vec![make_tower_ix(), make_tower_ix()],
        });
        let multi_encoded =
            wincode::config::serialize(&multi_tower_legacy, wincode_leb128_config()).unwrap();
        sink_buf.clear();
        assert_eq!(
            stream_compact_v2_signed_message(
                CompactV2MessageSchema::Current,
                &multi_encoded,
                &reg,
                &bh,
                Some(&vh),
                SignedMessageStreamMode::SingleTowerSync { historical: false },
                false,
                &mut scratch,
                &mut sink_buf,
            )
            .unwrap(),
            SignedMessageStreamOutcome::MultiTowerSync
        );
        sink_buf.clear();
        let multi_out = stream_compact_v2_signed_message(
            CompactV2MessageSchema::Current,
            &multi_encoded,
            &reg,
            &bh,
            Some(&vh),
            SignedMessageStreamMode::CanonicalTowerSync,
            true,
            &mut scratch,
            &mut sink_buf,
        )
        .unwrap();
        assert_eq!(
            sink_buf,
            reference_wire(&multi_tower_legacy, &reg, &bh, &vh, false)
        );
        assert!(matches!(
            multi_out,
            SignedMessageStreamOutcome::Emitted {
                had_tower_sync: true,
                ..
            }
        ));

        let v1_tower =
            ArchiveV2HotMessagePayload::V1(blockzilla_archive_v2::ArchiveV2HotV1Message {
                header: CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                config: blockzilla_compact::CompactTransactionConfig {
                    priority_fee: Some(42),
                    compute_unit_limit: None,
                    loaded_accounts_data_size_limit: None,
                    heap_size: None,
                },
                account_keys: vec![CompactPubkey::Id(6), CompactPubkey::Id(7)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
                instructions: vec![make_tower_ix(), make_tower_ix()],
            });
        let v1_encoded = wincode::config::serialize(&v1_tower, wincode_leb128_config()).unwrap();
        sink_buf.clear();
        let v1_out = stream_compact_v2_signed_message(
            CompactV2MessageSchema::Current,
            &v1_encoded,
            &reg,
            &bh,
            Some(&vh),
            SignedMessageStreamMode::CanonicalTowerSync,
            true,
            &mut scratch,
            &mut sink_buf,
        )
        .unwrap();
        assert_eq!(sink_buf, reference_wire(&v1_tower, &reg, &bh, &vh, false));
        assert!(matches!(
            v1_out,
            SignedMessageStreamOutcome::Emitted {
                had_tower_sync: true,
                is_v1: true,
                ..
            }
        ));
    }
}
