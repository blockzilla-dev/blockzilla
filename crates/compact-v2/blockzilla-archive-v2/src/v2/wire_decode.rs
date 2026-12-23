//! Zero-copy / reusable-scratch Compact V2 `Current` wire decoders and reference scanners.
//!
//! Reads the exact `BoundedHistoricalSourceWincodeLeb128Config<MAX_RECORD_BYTES>` wire grammar
//! directly off `&'de [u8]` slices so hot loops (`collect_borrowed`, `block_base64`, `lite` JSON)
//! never allocate 10–15 temporary `Vec`s per transaction.

/// Default maximum serialized record bytes accepted by the streaming decoders.
pub const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;
use super::{
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef,
    ArchiveV2VoteLockoutOffset,
};
use blockzilla_compact::{
    CompactLogStream, CompactMessageHeader, CompactReward, CompactTokenBalance,
    CompactTransactionConfig, CompactTransactionError, DataArray, LogEvent,
    OwnedCompactRecentBlockhash,
};
use blockzilla_primitives::{BoundedHistoricalSourceWincodeLeb128Config, CompactPubkey};
use wincode::SchemaRead;

type Cfg = BoundedHistoricalSourceWincodeLeb128Config<MAX_RECORD_BYTES>;

#[inline(always)]
fn read_val<'de, T: SchemaRead<'de, Cfg, Dst = T>>(r: &mut &'de [u8]) -> Result<T, String> {
    T::get(r).map_err(|e| e.to_string())
}

#[inline(always)]
fn read_u8<'de>(r: &mut &'de [u8]) -> Result<u8, String> {
    let (&b, tail) = r
        .split_first()
        .ok_or_else(|| "unexpected EOF reading u8".to_string())?;
    *r = tail;
    Ok(b)
}

#[inline(always)]
fn read_fixed32<'de>(r: &mut &'de [u8]) -> Result<[u8; 32], String> {
    let (head, tail) = r
        .split_at_checked(32)
        .ok_or_else(|| "unexpected EOF reading 32-byte array".to_string())?;
    *r = tail;
    Ok(head.try_into().expect("checked 32 bytes"))
}

#[inline(always)]
fn read_u32<'de>(r: &mut &'de [u8]) -> Result<u32, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u32".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u32::from(b0));
    }
    if s.len() >= 2 {
        let b1 = s[1];
        if b1 < 0x80 {
            *r = &s[2..];
            return Ok(u32::from(b0 & 0x7f) | (u32::from(b1) << 7));
        }
        if s.len() >= 3 {
            let b2 = s[2];
            if b2 < 0x80 {
                *r = &s[3..];
                return Ok(u32::from(b0 & 0x7f)
                    | (u32::from(b1 & 0x7f) << 7)
                    | (u32::from(b2) << 14));
            }
        }
    }
    read_u32_tail(r)
}

#[inline]
fn read_u32_tail<'de>(r: &mut &'de [u8]) -> Result<u32, String> {
    let s = *r;
    let mut val = 0u32;
    let max_i = s.len().min(5);
    for (i, &b) in s[..max_i].iter().enumerate() {
        let payload = u32::from(b & 0x7f);
        if i == 4 && payload > 0x0f {
            return Err("LEB128 u32 overflow".to_string());
        }
        val |= payload << (i * 7);
        if b < 0x80 {
            *r = &s[i + 1..];
            return Ok(val);
        }
    }
    if s.len() < 5 {
        Err("unexpected EOF reading u32".to_string())
    } else {
        Err("LEB128 u32 overflow".to_string())
    }
}

#[inline(always)]
fn read_u64<'de>(r: &mut &'de [u8]) -> Result<u64, String> {
    let s = *r;
    if s.is_empty() {
        return Err("unexpected EOF reading u64".to_string());
    }
    let b0 = s[0];
    if b0 < 0x80 {
        *r = &s[1..];
        return Ok(u64::from(b0));
    }
    read_u64_multi(r, b0)
}

#[inline]
fn read_u64_multi<'de>(r: &mut &'de [u8], b0: u8) -> Result<u64, String> {
    let s = *r;
    let mut val = u64::from(b0 & 0x7f);
    let max_i = s.len().min(10);
    let mut i = 1usize;
    while i < max_i {
        let b = s[i];
        let payload = u64::from(b & 0x7f);
        if i == 9 && payload > 1 {
            return Err("LEB128 u64 overflow".to_string());
        }
        val |= payload << (i * 7);
        if b < 0x80 {
            *r = &s[i + 1..];
            return Ok(val);
        }
        i += 1;
    }
    if s.len() < 10 {
        Err("unexpected EOF reading u64".to_string())
    } else {
        Err("LEB128 u64 overflow".to_string())
    }
}

#[inline(always)]
fn read_i32<'de>(r: &mut &'de [u8]) -> Result<i32, String> {
    let v = read_u32(r)?;
    Ok(((v >> 1) as i32) ^ (-((v & 1) as i32)))
}

#[inline(always)]
fn read_i64<'de>(r: &mut &'de [u8]) -> Result<i64, String> {
    let v = read_u64(r)?;
    Ok(((v >> 1) as i64) ^ (-((v & 1) as i64)))
}

#[inline(always)]
fn read_seq_len<'de, T>(r: &mut &'de [u8]) -> Result<usize, String> {
    let len_u64 = read_u64(r)?;
    let len = usize::try_from(len_u64).map_err(|_| "sequence length overflow".to_string())?;
    if len > r.len() {
        return Err(format!(
            "sequence length {len} exceeds remaining input {} bytes",
            r.len()
        ));
    }
    let elem_size = core::mem::size_of::<T>();
    if elem_size != 0 && len > MAX_RECORD_BYTES / elem_size {
        return Err(format!("sequence length {len} exceeds preallocation limit"));
    }
    Ok(len)
}

#[inline(always)]
fn read_byte_slice<'de>(r: &mut &'de [u8]) -> Result<&'de [u8], String> {
    let len = read_seq_len::<u8>(r)?;
    let (head, tail) = r
        .split_at_checked(len)
        .ok_or_else(|| "unexpected EOF reading byte slice".to_string())?;
    *r = tail;
    Ok(head)
}

#[inline(always)]
fn read_option_tag<'de>(r: &mut &'de [u8]) -> Result<bool, String> {
    match read_u8(r)? {
        0 => Ok(false),
        1 => Ok(true),
        tag => Err(format!("invalid Option discriminant {tag}")),
    }
}

#[allow(dead_code)]
#[inline(always)]
fn read_option_u8<'de>(r: &mut &'de [u8]) -> Result<Option<u8>, String> {
    if read_option_tag(r)? {
        Ok(Some(read_u8(r)?))
    } else {
        Ok(None)
    }
}

#[inline(always)]
fn read_option_u32<'de>(r: &mut &'de [u8]) -> Result<Option<u32>, String> {
    if read_option_tag(r)? {
        Ok(Some(read_u32(r)?))
    } else {
        Ok(None)
    }
}

#[inline(always)]
fn read_option_u64<'de>(r: &mut &'de [u8]) -> Result<Option<u64>, String> {
    if read_option_tag(r)? {
        Ok(Some(read_u64(r)?))
    } else {
        Ok(None)
    }
}

#[inline(always)]
fn read_option_i64<'de>(r: &mut &'de [u8]) -> Result<Option<i64>, String> {
    if read_option_tag(r)? {
        Ok(Some(read_i64(r)?))
    } else {
        Ok(None)
    }
}

#[inline(always)]
fn read_compact_pubkey<'de>(r: &mut &'de [u8]) -> Result<CompactPubkey, String> {
    let id = read_u32(r)?;
    if id != 0 {
        return Ok(CompactPubkey::Id(id));
    }
    Ok(CompactPubkey::Raw(read_fixed32(r)?))
}

#[inline(always)]
fn read_option_compact_pubkey<'de>(r: &mut &'de [u8]) -> Result<Option<CompactPubkey>, String> {
    if read_option_tag(r)? {
        Ok(Some(read_compact_pubkey(r)?))
    } else {
        Ok(None)
    }
}

#[inline(always)]
fn read_message_header<'de>(r: &mut &'de [u8]) -> Result<CompactMessageHeader, String> {
    let (head, tail) = r
        .split_at_checked(3)
        .ok_or_else(|| "unexpected EOF reading message header".to_string())?;
    *r = tail;
    Ok(CompactMessageHeader {
        num_required_signatures: head[0],
        num_readonly_signed_accounts: head[1],
        num_readonly_unsigned_accounts: head[2],
    })
}

#[inline(always)]
fn read_recent_blockhash<'de>(r: &mut &'de [u8]) -> Result<OwnedCompactRecentBlockhash, String> {
    match read_u32(r)? {
        0 => Ok(OwnedCompactRecentBlockhash::Id(read_i32(r)?)),
        1 => Ok(OwnedCompactRecentBlockhash::Nonce(read_fixed32(r)?)),
        other => Err(format!("invalid recent blockhash variant {other}")),
    }
}

#[inline(always)]
fn read_vote_hash_ref<'de>(r: &mut &'de [u8]) -> Result<ArchiveV2VoteHashRef, String> {
    match read_u32(r)? {
        0 => Ok(ArchiveV2VoteHashRef::Zero),
        1 => Ok(ArchiveV2VoteHashRef::Block(read_u32(r)?)),
        2 => Ok(ArchiveV2VoteHashRef::Raw(read_fixed32(r)?)),
        other => Err(format!("invalid vote hash ref variant {other}")),
    }
}

#[inline(always)]
fn read_compute_budget<'de>(
    r: &mut &'de [u8],
) -> Result<ArchiveV2ComputeBudgetInstructionData, String> {
    match read_u32(r)? {
        0 => Ok(ArchiveV2ComputeBudgetInstructionData::Unused),
        1 => Ok(ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(
            read_u32(r)?,
        )),
        2 => Ok(ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(
            read_u32(r)?,
        )),
        3 => Ok(ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(
            read_u64(r)?,
        )),
        4 => {
            Ok(ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(read_u32(r)?))
        }
        other => Err(format!("invalid compute budget variant {other}")),
    }
}

#[inline(always)]
pub(crate) fn read_token_balance<'de>(r: &mut &'de [u8]) -> Result<CompactTokenBalance, String> {
    let account_index = read_u32(r)?;
    let mint = read_option_compact_pubkey(r)?;
    let owner = read_option_compact_pubkey(r)?;
    let program_id = read_option_compact_pubkey(r)?;
    let amount = read_u64(r)?;
    let decimals = read_u8(r)?;
    Ok(CompactTokenBalance {
        account_index,
        mint,
        owner,
        program_id,
        amount,
        decimals,
    })
}

#[inline(always)]
pub(crate) fn read_reward<'de>(r: &mut &'de [u8]) -> Result<CompactReward, String> {
    let pubkey = read_compact_pubkey(r)?;
    let lamports = read_i64(r)?;
    let post_balance = read_u64(r)?;
    let reward_type = read_i32(r)?;
    let (commission, commission_bps) = match read_u8(r)? {
        0 => (None, None),
        1 => (Some(read_u8(r)?), None),
        2 => {
            let v = read_u32(r)?;
            let bps =
                u16::try_from(v).map_err(|_| format!("reward commission_bps overflow {v}"))?;
            (None, Some(bps))
        }
        3 => {
            let c = read_u8(r)?;
            let v = read_u32(r)?;
            let bps =
                u16::try_from(v).map_err(|_| format!("reward commission_bps overflow {v}"))?;
            (Some(c), Some(bps))
        }
        t => return Err(format!("invalid reward commission tag {t}")),
    };
    Ok(CompactReward {
        pubkey,
        lamports,
        post_balance,
        reward_type,
        commission,
        commission_bps,
    })
}

#[inline(always)]
pub(crate) fn read_tx_error<'de>(r: &mut &'de [u8]) -> Result<CompactTransactionError, String> {
    read_val::<CompactTransactionError>(r)
}

#[inline(always)]
fn read_log_event<'de>(r: &mut &'de [u8]) -> Result<LogEvent, String> {
    let before = *r;
    match read_u32(r)? {
        1 => Ok(LogEvent::LogTruncated),
        14 => Ok(LogEvent::Invoke {
            program: read_compact_pubkey(r)?,
            depth: read_u8(r)?,
        }),
        16 => Ok(LogEvent::Consumed {
            program: read_compact_pubkey(r)?,
            used: read_u32(r)?,
            limit: read_u32(r)?,
        }),
        18 => Ok(LogEvent::Success {
            program: read_compact_pubkey(r)?,
        }),
        20 => Ok(LogEvent::Failure {
            program: read_compact_pubkey(r)?,
            reason: read_u32(r)?,
        }),
        22 => Ok(LogEvent::FailureCustomProgramError {
            program: read_compact_pubkey(r)?,
            code: read_u32(r)?,
        }),
        30 => Ok(LogEvent::Return {
            program: read_compact_pubkey(r)?,
            data: read_u32(r)?,
        }),
        31 => Ok(LogEvent::Data { data: read_u32(r)? }),
        42 => Ok(LogEvent::RuntimeAccountOwnerBalanceVerificationFailed {
            account: read_compact_pubkey(r)?,
        }),
        43 => Ok(LogEvent::CloseContextState),
        44 => Ok(LogEvent::Plain { text: read_u32(r)? }),
        45 => Ok(LogEvent::Unparsed { text: read_u32(r)? }),
        _ => {
            *r = before;
            read_val::<LogEvent>(r)
        }
    }
}

#[inline(always)]
fn check_eof(r: &[u8]) -> Result<(), String> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(format!("trailing {} bytes in Compact V2 record", r.len()))
    }
}

#[inline(always)]
fn check_size(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() > MAX_RECORD_BYTES {
        Err(format!(
            "Compact V2 record exceeds {MAX_RECORD_BYTES} bytes"
        ))
    } else {
        Ok(())
    }
}

// ============================================================================
// 1. Zero-alloc Reference Scanners (for `slot_references::collect_borrowed`)
// ============================================================================

/// Reusable scratch for zero-allocation metadata reference scanning across an entire block.
pub struct RefScanScratch {
    pub log_stream: CompactLogStream,
}

impl Default for RefScanScratch {
    fn default() -> Self {
        Self {
            log_stream: CompactLogStream {
                events: Vec::new(),
                strings: Default::default(),
                data: Default::default(),
            },
        }
    }
}

/// Zero-allocation reference scanner for `MessageSchema::Current`.
/// Enforces the exact wire grammar and returns `header.num_required_signatures`.
pub fn scan_message_refs_current(
    bytes: &[u8],
    mut push_pubkey: impl FnMut(CompactPubkey) -> Result<(), String>,
    mut push_hash: impl FnMut(i32) -> Result<(), String>,
    mut push_vote: impl FnMut(ArchiveV2VoteHashRef, u8) -> Result<(), String>,
) -> Result<u8, String> {
    check_size(bytes)?;
    let mut r = bytes;
    let variant = read_u32(&mut r)?;
    let header = read_message_header(&mut r)?;
    if variant == 2 {
        let _cfg = read_val::<CompactTransactionConfig>(&mut r)?;
    } else if variant > 2 {
        return Err(format!("invalid message variant {variant}"));
    }

    let key_count = read_seq_len::<CompactPubkey>(&mut r)?;
    for _ in 0..key_count {
        push_pubkey(read_compact_pubkey(&mut r)?)?;
    }

    if let OwnedCompactRecentBlockhash::Id(id) = read_recent_blockhash(&mut r)? {
        push_hash(id)?;
    }

    let ix_count = read_seq_len::<u8>(&mut r)?;
    for _ in 0..ix_count {
        let _program_id_index = read_u8(&mut r)?;
        let _accounts = read_byte_slice(&mut r)?;
        let data_tag = read_u32(&mut r)?;
        match data_tag {
            0 | 1 | 2 => {
                // Raw / UnknownSystem / UnknownVote
                let _raw = read_byte_slice(&mut r)?;
            }
            3 => {
                let _cb = read_compute_budget(&mut r)?;
            }
            4 => {
                // System instruction: skip without allocating strings when possible
                skip_system_instruction(&mut r)?;
            }
            5 => {
                // VoteCompactUpdateVoteState
                let hash = skip_vote_state_update(&mut r)?;
                push_vote(hash, 1)?;
            }
            6 => {
                // VoteCompactUpdateVoteStateSwitch
                let hash = skip_vote_state_update(&mut r)?;
                let _switch = read_vote_hash_ref(&mut r)?;
                push_vote(hash, 1)?;
            }
            7 => {
                // VoteTowerSync
                let hash = skip_vote_state_update(&mut r)?;
                let block_id_hash = read_vote_hash_ref(&mut r)?;
                push_vote(hash, 1)?;
                push_vote(block_id_hash, 2)?;
            }
            8 => {
                // VoteTowerSyncSwitch
                let hash = skip_vote_state_update(&mut r)?;
                let block_id_hash = read_vote_hash_ref(&mut r)?;
                let _switch = read_vote_hash_ref(&mut r)?;
                push_vote(hash, 1)?;
                push_vote(block_id_hash, 2)?;
            }
            other => return Err(format!("invalid instruction data variant {other}")),
        }
    }

    if variant == 1 {
        let lookup_count = read_seq_len::<CompactPubkey>(&mut r)?;
        for _ in 0..lookup_count {
            push_pubkey(read_compact_pubkey(&mut r)?)?;
            let _w = read_byte_slice(&mut r)?;
            let _ro = read_byte_slice(&mut r)?;
        }
    }

    check_eof(r)?;
    Ok(header.num_required_signatures)
}

#[inline]
fn skip_vote_state_update<'de>(r: &mut &'de [u8]) -> Result<ArchiveV2VoteHashRef, String> {
    let _root = read_option_u64(r)?;
    let lockout_count = read_seq_len::<ArchiveV2VoteLockoutOffset>(r)?;
    for _ in 0..lockout_count {
        let _offset = read_u64(r)?;
        let _conf = read_u8(r)?;
    }
    let hash = read_vote_hash_ref(r)?;
    let _ts = read_option_i64(r)?;
    Ok(hash)
}

#[inline]
fn skip_utf8_str<'de>(r: &mut &'de [u8]) -> Result<(), String> {
    let slice = read_byte_slice(r)?;
    std::str::from_utf8(slice).map_err(|e| format!("invalid utf8 string: {e}"))?;
    Ok(())
}

fn skip_system_instruction<'de>(r: &mut &'de [u8]) -> Result<(), String> {
    let tag = read_u32(r)?;
    match tag {
        0 | 13 => {
            // CreateAccount / CreateAccountAllowPrefund
            let _ = read_u64(r)?;
            let _ = read_u64(r)?;
            let _ = read_fixed32(r)?;
        }
        1 | 6 | 7 => {
            // Assign / InitializeNonceAccount / AuthorizeNonceAccount
            let _ = read_fixed32(r)?;
        }
        2 | 5 | 8 => {
            // Transfer / WithdrawNonceAccount / Allocate
            let _ = read_u64(r)?;
        }
        3 => {
            // CreateAccountWithSeed
            let _ = read_fixed32(r)?;
            skip_utf8_str(r)?;
            let _ = read_u64(r)?;
            let _ = read_u64(r)?;
            let _ = read_fixed32(r)?;
        }
        4 | 12 => {
            // AdvanceNonceAccount / UpgradeNonceAccount
        }
        9 => {
            // AllocateWithSeed
            let _ = read_fixed32(r)?;
            skip_utf8_str(r)?;
            let _ = read_u64(r)?;
            let _ = read_fixed32(r)?;
        }
        10 => {
            // AssignWithSeed
            let _ = read_fixed32(r)?;
            skip_utf8_str(r)?;
            let _ = read_fixed32(r)?;
        }
        11 => {
            // TransferWithSeed
            let _ = read_u64(r)?;
            skip_utf8_str(r)?;
            let _ = read_fixed32(r)?;
        }
        other => return Err(format!("invalid system instruction variant {other}")),
    }
    Ok(())
}

/// Zero-allocation reference scanner for `MetadataSchema::Current`.
pub fn scan_metadata_refs_current(
    bytes: &[u8],
    scratch: &mut RefScanScratch,
    mut push_pubkey: impl FnMut(CompactPubkey) -> Result<(), String>,
) -> Result<(), String> {
    check_size(bytes)?;
    let mut r = bytes;

    // 1. err: Option<CompactTransactionError>
    if read_option_tag(&mut r)? {
        let _err = read_val::<CompactTransactionError>(&mut r)?;
    }
    // 2. fee: u64
    let _fee = read_u64(&mut r)?;
    // 3. pre_balances: Vec<u64>
    let pre_len = read_seq_len::<u64>(&mut r)?;
    for _ in 0..pre_len {
        let _ = read_u64(&mut r)?;
    }
    // 4. post_balances: Vec<u64>
    let post_len = read_seq_len::<u64>(&mut r)?;
    for _ in 0..post_len {
        let _ = read_u64(&mut r)?;
    }
    // 5. inner_instructions: Option<Vec<CompactInnerInstructions>>
    if read_option_tag(&mut r)? {
        let group_count = read_seq_len::<u32>(&mut r)?;
        for _ in 0..group_count {
            let _index = read_u32(&mut r)?;
            let ix_count = read_seq_len::<u32>(&mut r)?;
            for _ in 0..ix_count {
                let _prog = read_u32(&mut r)?;
                let _accts = read_byte_slice(&mut r)?;
                let _data = read_byte_slice(&mut r)?;
                let _stack = read_option_u32(&mut r)?;
            }
        }
    }
    // 6. logs: Option<CompactLogStream>
    scratch.log_stream.events.clear();
    if read_option_tag(&mut r)? {
        let ev_count = read_seq_len::<LogEvent>(&mut r)?;
        for _ in 0..ev_count {
            let before = r;
            match read_u32(&mut r)? {
                1 => {}
                14 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                    let _depth = read_u8(&mut r)?;
                }
                16 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                    let _used = read_u32(&mut r)?;
                    let _limit = read_u32(&mut r)?;
                }
                18 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                }
                20 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                    let _reason = read_u32(&mut r)?;
                }
                22 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                    let _code = read_u32(&mut r)?;
                }
                30 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                    let _data = read_u32(&mut r)?;
                }
                31 | 44 | 45 => {
                    let _id = read_u32(&mut r)?;
                }
                42 => {
                    push_pubkey(read_compact_pubkey(&mut r)?)?;
                }
                43 => {}
                _ => {
                    r = before;
                    scratch
                        .log_stream
                        .events
                        .push(read_val::<LogEvent>(&mut r)?);
                }
            }
        }
        // Skip StringTable (lengths: Vec<u32>, bytes: Vec<u8>)
        let str_lens = read_seq_len::<u32>(&mut r)?;
        for _ in 0..str_lens {
            let _ = read_u32(&mut r)?;
        }
        let _str_bytes = read_byte_slice(&mut r)?;
        // Skip DataTable (arrays: Vec<DataArray>, chunk_lengths: Vec<u32>, bytes: Vec<u8>)
        let arr_len = read_seq_len::<DataArray>(&mut r)?;
        for _ in 0..arr_len {
            let _ = read_u32(&mut r)?;
        }
        let chunk_len = read_seq_len::<u32>(&mut r)?;
        for _ in 0..chunk_len {
            let _ = read_u32(&mut r)?;
        }
        let _data_bytes = read_byte_slice(&mut r)?;
    }

    // 7. pre_token_balances & post_token_balances
    let pre_tb = read_seq_len::<CompactTokenBalance>(&mut r)?;
    for _ in 0..pre_tb {
        let _acct = read_u32(&mut r)?;
        if let Some(k) = read_option_compact_pubkey(&mut r)? {
            push_pubkey(k)?;
        }
        if let Some(k) = read_option_compact_pubkey(&mut r)? {
            push_pubkey(k)?;
        }
        if let Some(k) = read_option_compact_pubkey(&mut r)? {
            push_pubkey(k)?;
        }
        let _amt = read_u64(&mut r)?;
        let _dec = read_u8(&mut r)?;
    }
    let post_tb = read_seq_len::<CompactTokenBalance>(&mut r)?;
    for _ in 0..post_tb {
        let _acct = read_u32(&mut r)?;
        if let Some(k) = read_option_compact_pubkey(&mut r)? {
            push_pubkey(k)?;
        }
        if let Some(k) = read_option_compact_pubkey(&mut r)? {
            push_pubkey(k)?;
        }
        if let Some(k) = read_option_compact_pubkey(&mut r)? {
            push_pubkey(k)?;
        }
        let _amt = read_u64(&mut r)?;
        let _dec = read_u8(&mut r)?;
    }
    // 8. rewards
    let rew_len = read_seq_len::<CompactReward>(&mut r)?;
    for _ in 0..rew_len {
        push_pubkey(read_compact_pubkey(&mut r)?)?;
        let _lamports = read_i64(&mut r)?;
        let _post = read_u64(&mut r)?;
        let _rtype = read_i32(&mut r)?;
        match read_u8(&mut r)? {
            0 => {}
            1 => {
                let _ = read_u8(&mut r)?;
            }
            2 => {
                let bps = read_u32(&mut r)?;
                if bps > u32::from(u16::MAX) {
                    return Err(format!("invalid CompactReward commission_bps {bps}"));
                }
            }
            3 => {
                let _ = read_u8(&mut r)?;
                let bps = read_u32(&mut r)?;
                if bps > u32::from(u16::MAX) {
                    return Err(format!("invalid CompactReward commission_bps {bps}"));
                }
            }
            tag => return Err(format!("invalid CompactReward commission tag {tag}")),
        }
    }
    // 9. loaded_writable_addresses & loaded_readonly_addresses
    let lw_len = read_seq_len::<CompactPubkey>(&mut r)?;
    for _ in 0..lw_len {
        push_pubkey(read_compact_pubkey(&mut r)?)?;
    }
    let lr_len = read_seq_len::<CompactPubkey>(&mut r)?;
    for _ in 0..lr_len {
        push_pubkey(read_compact_pubkey(&mut r)?)?;
    }
    // 10. return_data: Option<CompactReturnData>
    if read_option_tag(&mut r)? {
        push_pubkey(read_compact_pubkey(&mut r)?)?;
        let _data = read_byte_slice(&mut r)?;
    }
    // 11. compute_units_consumed & cost_units
    let _cu = read_option_u64(&mut r)?;
    let _cost = read_option_u64(&mut r)?;
    check_eof(r)?;

    if !scratch.log_stream.events.is_empty() {
        scratch.log_stream.try_for_each_pubkey(&mut push_pubkey)?;
    }
    Ok(())
}

// ============================================================================
// 2. Zero-copy / Reusable-scratch Message & Metadata Decoders (Worker render)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Legacy,
    V0,
    V1,
}

#[derive(Debug, Clone, Copy)]
pub struct ScratchVoteUpdate {
    pub root: Option<u64>,
    pub lockout_start: u32,
    pub lockout_len: u32,
    pub hash: ArchiveV2VoteHashRef,
    pub timestamp: Option<i64>,
}

#[derive(Debug)]
pub enum ScratchIxData<'de> {
    Raw(&'de [u8]),
    UnknownSystem(&'de [u8]),
    UnknownVote(&'de [u8]),
    ComputeBudget(ArchiveV2ComputeBudgetInstructionData),
    System(ArchiveV2SystemInstructionData),
    VoteCompactUpdateVoteState(ScratchVoteUpdate),
    VoteCompactUpdateVoteStateSwitch {
        update: ScratchVoteUpdate,
        switch_proof_hash: ArchiveV2VoteHashRef,
    },
    VoteTowerSync {
        update: ScratchVoteUpdate,
        block_id_hash: ArchiveV2VoteHashRef,
    },
    VoteTowerSyncSwitch {
        update: ScratchVoteUpdate,
        block_id_hash: ArchiveV2VoteHashRef,
        switch_proof_hash: ArchiveV2VoteHashRef,
    },
}

#[derive(Debug)]
pub struct ScratchInstruction<'de> {
    pub program_id_index: u8,
    pub accounts: &'de [u8],
    pub data: ScratchIxData<'de>,
}

#[derive(Debug, Clone, Copy)]
pub struct ScratchLookup<'de> {
    pub account_key: CompactPubkey,
    pub writable_indexes: &'de [u8],
    pub readonly_indexes: &'de [u8],
}

/// Reusable decoded-message scratch buffer (zero per-tx heap allocs across an entire block!).
pub struct MessageScratch<'de> {
    pub kind: MessageKind,
    pub header: CompactMessageHeader,
    pub config: Option<CompactTransactionConfig>,
    pub account_keys: Vec<CompactPubkey>,
    pub recent_blockhash: OwnedCompactRecentBlockhash,
    pub instructions: Vec<ScratchInstruction<'de>>,
    pub lockouts: Vec<ArchiveV2VoteLockoutOffset>,
    pub lookups: Vec<ScratchLookup<'de>>,
}

impl Default for MessageScratch<'_> {
    fn default() -> Self {
        Self {
            kind: MessageKind::Legacy,
            header: CompactMessageHeader {
                num_required_signatures: 0,
                num_readonly_signed_accounts: 0,
                num_readonly_unsigned_accounts: 0,
            },
            config: None,
            account_keys: Vec::with_capacity(64),
            recent_blockhash: OwnedCompactRecentBlockhash::Id(0),
            instructions: Vec::with_capacity(16),
            lockouts: Vec::with_capacity(64),
            lookups: Vec::with_capacity(8),
        }
    }
}

impl<'de> MessageScratch<'de> {
    pub fn decode_current(&mut self, bytes: &'de [u8]) -> Result<(), String> {
        check_size(bytes)?;
        let mut r = bytes;
        self.decode_current_prefix(&mut r)?;
        check_eof(r)
    }

    pub fn decode_current_prefix(&mut self, r: &mut &'de [u8]) -> Result<(), String> {
        self.account_keys.clear();
        self.instructions.clear();
        self.lockouts.clear();
        self.lookups.clear();
        self.config = None;

        let variant = read_u32(r)?;
        self.kind = match variant {
            0 => MessageKind::Legacy,
            1 => MessageKind::V0,
            2 => MessageKind::V1,
            other => {
                return Err(format!(
                    "decode Current Compact V2 message: invalid variant {other}"
                ));
            }
        };
        self.header = read_message_header(r)?;
        if self.kind == MessageKind::V1 {
            self.config = Some(read_val::<CompactTransactionConfig>(r)?);
        }

        let key_count = read_seq_len::<CompactPubkey>(r)?;
        self.account_keys.reserve(key_count.min(4096));
        for _ in 0..key_count {
            self.account_keys.push(read_compact_pubkey(r)?);
        }

        self.recent_blockhash = read_recent_blockhash(r)?;

        let ix_count = read_seq_len::<ScratchInstruction<'_>>(r)?;
        if ix_count.saturating_mul(3) > r.len() {
            return Err(format!(
                "decode Current Compact V2 message: ix_count {ix_count} exceeds remaining {} bytes",
                r.len()
            ));
        }
        self.instructions.reserve(ix_count.min(1024));
        for _ in 0..ix_count {
            let program_id_index = read_u8(r)?;
            let accounts = read_byte_slice(r)?;
            let data_tag = read_u32(r)?;
            let data = match data_tag {
                0 => ScratchIxData::Raw(read_byte_slice(r)?),
                1 => ScratchIxData::UnknownSystem(read_byte_slice(r)?),
                2 => ScratchIxData::UnknownVote(read_byte_slice(r)?),
                3 => ScratchIxData::ComputeBudget(read_compute_budget(r)?),
                4 => ScratchIxData::System(read_val::<ArchiveV2SystemInstructionData>(r)?),
                5 => ScratchIxData::VoteCompactUpdateVoteState(read_vote_update_into(
                    r,
                    &mut self.lockouts,
                )?),
                6 => {
                    let update = read_vote_update_into(r, &mut self.lockouts)?;
                    let switch_proof_hash = read_vote_hash_ref(r)?;
                    ScratchIxData::VoteCompactUpdateVoteStateSwitch {
                        update,
                        switch_proof_hash,
                    }
                }
                7 => {
                    let update = read_vote_update_into(r, &mut self.lockouts)?;
                    let block_id_hash = read_vote_hash_ref(r)?;
                    ScratchIxData::VoteTowerSync {
                        update,
                        block_id_hash,
                    }
                }
                8 => {
                    let update = read_vote_update_into(r, &mut self.lockouts)?;
                    let block_id_hash = read_vote_hash_ref(r)?;
                    let switch_proof_hash = read_vote_hash_ref(r)?;
                    ScratchIxData::VoteTowerSyncSwitch {
                        update,
                        block_id_hash,
                        switch_proof_hash,
                    }
                }
                other => {
                    return Err(format!(
                        "decode Current Compact V2 message: invalid instruction data variant {other}"
                    ));
                }
            };
            self.instructions.push(ScratchInstruction {
                program_id_index,
                accounts,
                data,
            });
        }

        if self.kind == MessageKind::V0 {
            let lookup_count = read_seq_len::<ScratchLookup<'_>>(r)?;
            self.lookups.reserve(lookup_count.min(256));
            for _ in 0..lookup_count {
                let account_key = read_compact_pubkey(r)?;
                let writable_indexes = read_byte_slice(r)?;
                let readonly_indexes = read_byte_slice(r)?;
                self.lookups.push(ScratchLookup {
                    account_key,
                    writable_indexes,
                    readonly_indexes,
                });
            }
        }

        Ok(())
    }

    /// Decode the `F1b` body of a `BZV3 v5` split Frame 1 transaction into `self`.
    /// Callers must already have populated `self.kind`, `self.header`, `self.account_keys`,
    /// and (for V0) `self.lookups` from `F1a`, passing `outer_progs` (length == `ix_count`)
    /// and the `F1a` fee/CU metadata (`F3` / `P4`).
    ///
    /// Strictly verifies that `F1a` tag bits (`has_limit`, `has_price`, `cu_class`) and
    /// `cb_ix_count` match the decoded `F1b` instructions (`A1` point 10).
    pub fn decode_v5_split_body(
        &mut self,
        outer_progs: &[u8],
        fee_meta: crate::v3_v5::V5F1aFeeMeta,
        r: &mut &'de [u8],
    ) -> Result<(), String> {
        self.instructions.clear();
        self.lockouts.clear();
        self.config = None;

        if self.kind == MessageKind::V1 {
            // `A1` point 5: `F1a` holds `compute_unit_limit` & `priority_fee`; `F1b` carries a
            // 1-byte mask (`bit 0 = loaded_accounts_data_size_limit`, `bit 1 = heap_size`) plus
            // the present LEB128 `u32` values.
            let rem_mask = read_u8(r)?;
            if (rem_mask & !0x03) != 0 {
                return Err(format!(
                    "decode BZV3 v5 V1 remaining config mask {rem_mask:#x} has nonzero reserved bits"
                ));
            }
            let loaded_accounts_data_size_limit = if (rem_mask & 0x01) != 0 {
                Some(read_u32(r)?)
            } else {
                None
            };
            let heap_size = if (rem_mask & 0x02) != 0 {
                Some(read_u32(r)?)
            } else {
                None
            };
            self.config = Some(CompactTransactionConfig {
                priority_fee: fee_meta.price,
                compute_unit_limit: fee_meta.limit,
                loaded_accounts_data_size_limit,
                heap_size,
            });
        }

        self.recent_blockhash = read_recent_blockhash(r)?;

        let ix_count = outer_progs.len();
        self.instructions.reserve(ix_count.min(1024));
        let mut seen_first_limit = false;
        let mut seen_first_price = false;
        let mut cb_ix_count = 0u32;
        let mut non_cb_ix_count = 0u32;
        let mut vote_ix_count = 0u32;
        let mut system_ix_count = 0u32;
        let is_v1 = self.kind == MessageKind::V1;

        for &program_id_index in outer_progs {
            let accounts = read_byte_slice(r)?;
            let data_tag = read_u32(r)?;
            let data = match data_tag {
                0 => {
                    non_cb_ix_count += 1;
                    ScratchIxData::Raw(read_byte_slice(r)?)
                }
                1 => {
                    non_cb_ix_count += 1;
                    ScratchIxData::UnknownSystem(read_byte_slice(r)?)
                }
                2 => {
                    non_cb_ix_count += 1;
                    ScratchIxData::UnknownVote(read_byte_slice(r)?)
                }
                3 => {
                    cb_ix_count += 1;
                    let cb = match read_u32(r)? {
                        0 => ArchiveV2ComputeBudgetInstructionData::Unused,
                        1 => ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(read_u32(r)?),
                        2 => {
                            if !is_v1 && !seen_first_limit {
                                let lim = fee_meta.limit.ok_or_else(|| {
                                    "BZV3 v5 F1b has SetComputeUnitLimit without F1a has_limit bit"
                                        .to_string()
                                })?;
                                seen_first_limit = true;
                                ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(lim)
                            } else {
                                ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(
                                    read_u32(r)?,
                                )
                            }
                        }
                        3 => {
                            if !is_v1 && !seen_first_price {
                                let price = fee_meta.price.ok_or_else(|| {
                                    "BZV3 v5 F1b has SetComputeUnitPrice without F1a has_price bit"
                                        .to_string()
                                })?;
                                seen_first_price = true;
                                ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(price)
                            } else {
                                ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(
                                    read_u64(r)?,
                                )
                            }
                        }
                        4 => ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(
                            read_u32(r)?,
                        ),
                        other => {
                            return Err(format!("invalid compute budget variant {other}"));
                        }
                    };
                    ScratchIxData::ComputeBudget(cb)
                }
                4 => {
                    non_cb_ix_count += 1;
                    system_ix_count += 1;
                    ScratchIxData::System(read_val::<ArchiveV2SystemInstructionData>(r)?)
                }
                5 => {
                    non_cb_ix_count += 1;
                    vote_ix_count += 1;
                    ScratchIxData::VoteCompactUpdateVoteState(read_vote_update_into(
                        r,
                        &mut self.lockouts,
                    )?)
                }
                6 => {
                    non_cb_ix_count += 1;
                    vote_ix_count += 1;
                    let update = read_vote_update_into(r, &mut self.lockouts)?;
                    let switch_proof_hash = read_vote_hash_ref(r)?;
                    ScratchIxData::VoteCompactUpdateVoteStateSwitch {
                        update,
                        switch_proof_hash,
                    }
                }
                7 => {
                    non_cb_ix_count += 1;
                    vote_ix_count += 1;
                    let update = read_vote_update_into(r, &mut self.lockouts)?;
                    let block_id_hash = read_vote_hash_ref(r)?;
                    ScratchIxData::VoteTowerSync {
                        update,
                        block_id_hash,
                    }
                }
                8 => {
                    non_cb_ix_count += 1;
                    vote_ix_count += 1;
                    let update = read_vote_update_into(r, &mut self.lockouts)?;
                    let block_id_hash = read_vote_hash_ref(r)?;
                    let switch_proof_hash = read_vote_hash_ref(r)?;
                    ScratchIxData::VoteTowerSyncSwitch {
                        update,
                        block_id_hash,
                        switch_proof_hash,
                    }
                }
                other => {
                    return Err(format!(
                        "decode BZV3 v5 split message body: invalid instruction data variant {other}"
                    ));
                }
            };
            self.instructions.push(ScratchInstruction {
                program_id_index,
                accounts,
                data,
            });
        }

        fee_meta.verify_against_f1b(
            seen_first_limit,
            seen_first_price,
            cb_ix_count,
            non_cb_ix_count,
            vote_ix_count,
            system_ix_count,
        )?;
        Ok(())
    }

    /// Decode a `BZV3 v6` Main-Lane `F1b` body (`decode_v5_split_body` + strict `G1` guard
    /// forbidding `ArchiveV2VoteHashRef::Block(_)` inside Main Lane so `votes=false` never needs
    /// `vote_hash_registry.bin`).
    pub fn decode_v6_main_split_body(
        &mut self,
        outer_progs: &[u8],
        fee_meta: crate::v3_v5::V5F1aFeeMeta,
        r: &mut &'de [u8],
    ) -> Result<(), String> {
        self.decode_v5_split_body(outer_progs, fee_meta, r)?;
        for ix in &self.instructions {
            let has_block_ref = match &ix.data {
                ScratchIxData::VoteCompactUpdateVoteState(u) => {
                    matches!(u.hash, ArchiveV2VoteHashRef::Block(_))
                }
                ScratchIxData::VoteCompactUpdateVoteStateSwitch {
                    update,
                    switch_proof_hash,
                } => {
                    matches!(update.hash, ArchiveV2VoteHashRef::Block(_))
                        || matches!(switch_proof_hash, ArchiveV2VoteHashRef::Block(_))
                }
                ScratchIxData::VoteTowerSync {
                    update,
                    block_id_hash,
                } => {
                    matches!(update.hash, ArchiveV2VoteHashRef::Block(_))
                        || matches!(block_id_hash, ArchiveV2VoteHashRef::Block(_))
                }
                ScratchIxData::VoteTowerSyncSwitch {
                    update,
                    block_id_hash,
                    switch_proof_hash,
                } => {
                    matches!(update.hash, ArchiveV2VoteHashRef::Block(_))
                        || matches!(block_id_hash, ArchiveV2VoteHashRef::Block(_))
                        || matches!(switch_proof_hash, ArchiveV2VoteHashRef::Block(_))
                }
                _ => false,
            };
            if has_block_ref {
                return Err(
                    "BZV3 v6 Main Lane F1b forbids ArchiveV2VoteHashRef::Block references"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Zero-alloc decoder for a single `BZV3 v6` Frame `C` vote-lane transaction directly into
    /// `self` (`Legacy`, `1..=2` sigs from Frame 0 `vote_sig_counts`, `1` consensus vote ix).
    pub fn decode_v6_vote_tx(
        &mut self,
        sig_count: u8,
        max_vote_local_id: u32,
        r: &mut &'de [u8],
    ) -> Result<bool, String> {
        if !(1..=2).contains(&sig_count) {
            return Err(format!(
                "BZV3 v6 Frame C vote tx invalid sig_count {sig_count} (expected 1 or 2)"
            ));
        }
        self.kind = MessageKind::Legacy;
        self.config = None;
        self.account_keys.clear();
        self.instructions.clear();
        self.lookups.clear();
        self.lockouts.clear();

        let h1 = read_u8(r)?;
        let h2 = read_u8(r)?;
        self.header = CompactMessageHeader {
            num_required_signatures: sig_count,
            num_readonly_signed_accounts: h1,
            num_readonly_unsigned_accounts: h2,
        };
        let static_len = read_u32(r)? as usize;
        if static_len == 0 || static_len > 256 || usize::from(sig_count) > static_len {
            return Err(format!(
                "BZV3 v6 Frame C vote tx invalid static_len {static_len} for sig_count {sig_count}"
            ));
        }
        self.account_keys.reserve(static_len);
        for _ in 0..static_len {
            let lid = read_u32(r)?;
            if lid == 0 || lid > max_vote_local_id {
                return Err(format!(
                    "BZV3 v6 Frame C vote tx local pubkey id {lid} out of bounds 1..={max_vote_local_id}"
                ));
            }
            self.account_keys.push(CompactPubkey::Id(lid));
        }
        self.recent_blockhash = read_recent_blockhash(r)?;
        let program_id_index = read_u8(r)?;
        if usize::from(program_id_index) >= static_len {
            return Err(format!(
                "BZV3 v6 Frame C vote tx program_id_index {program_id_index} >= static_len {static_len}"
            ));
        }
        let accounts = read_byte_slice(r)?;
        let data_tag = read_u32(r)?;
        let (is_compact_vote, data) = match data_tag {
            0 => {
                let raw = read_byte_slice(r)?;
                if !crate::v2::is_consensus_vote_raw_bytes(raw) {
                    return Err(
                        "BZV3 v6 Frame C vote tx Raw instruction is not a consensus vote"
                            .to_string(),
                    );
                }
                (false, ScratchIxData::Raw(raw))
            }
            2 => {
                let raw = read_byte_slice(r)?;
                if !crate::v2::is_consensus_vote_raw_bytes(raw) {
                    return Err(
                        "BZV3 v6 Frame C vote tx UnknownVote instruction is not a consensus vote"
                            .to_string(),
                    );
                }
                (false, ScratchIxData::UnknownVote(raw))
            }
            5 => (
                true,
                ScratchIxData::VoteCompactUpdateVoteState(read_vote_update_into(
                    r,
                    &mut self.lockouts,
                )?),
            ),
            6 => {
                let update = read_vote_update_into(r, &mut self.lockouts)?;
                let switch_proof_hash = read_vote_hash_ref(r)?;
                (
                    true,
                    ScratchIxData::VoteCompactUpdateVoteStateSwitch {
                        update,
                        switch_proof_hash,
                    },
                )
            }
            7 => {
                let update = read_vote_update_into(r, &mut self.lockouts)?;
                let block_id_hash = read_vote_hash_ref(r)?;
                (
                    true,
                    ScratchIxData::VoteTowerSync {
                        update,
                        block_id_hash,
                    },
                )
            }
            8 => {
                let update = read_vote_update_into(r, &mut self.lockouts)?;
                let block_id_hash = read_vote_hash_ref(r)?;
                let switch_proof_hash = read_vote_hash_ref(r)?;
                (
                    true,
                    ScratchIxData::VoteTowerSyncSwitch {
                        update,
                        block_id_hash,
                        switch_proof_hash,
                    },
                )
            }
            other => {
                return Err(format!(
                    "BZV3 v6 Frame C vote tx invalid instruction tag {other}"
                ));
            }
        };
        self.instructions.push(ScratchInstruction {
            program_id_index,
            accounts,
            data,
        });
        Ok(is_compact_vote)
    }
}

#[inline]
fn read_vote_update_into<'de>(
    r: &mut &'de [u8],
    lockouts: &mut Vec<ArchiveV2VoteLockoutOffset>,
) -> Result<ScratchVoteUpdate, String> {
    let root = read_option_u64(r)?;
    let lockout_count = read_seq_len::<ArchiveV2VoteLockoutOffset>(r)?;
    let lockout_start = lockouts.len() as u32;
    lockouts.reserve(lockout_count);
    for _ in 0..lockout_count {
        let offset = read_u64(r)?;
        let confirmation_count = read_u8(r)?;
        lockouts.push(ArchiveV2VoteLockoutOffset {
            offset,
            confirmation_count,
        });
    }
    let hash = read_vote_hash_ref(r)?;
    let timestamp = read_option_i64(r)?;
    Ok(ScratchVoteUpdate {
        root,
        lockout_start,
        lockout_len: lockout_count as u32,
        hash,
        timestamp,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct ScratchInnerGroup {
    pub index: u32,
    pub ix_start: u32,
    pub ix_len: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ScratchInnerIx<'de> {
    pub program_id_index: u32,
    pub accounts: &'de [u8],
    pub data: &'de [u8],
    /// When `Some((start, len))`, instruction data was expanded from V5 key-patched storage into
    /// [`MetaScratch::expanded_inner_data`] at `start..start+len` instead of borrowing `data`.
    pub expanded_span: Option<(u32, u32)>,
    pub stack_height: Option<u32>,
}

/// Reusable decoded-metadata scratch buffer (zero per-tx heap allocs across an entire block!).
pub struct MetaScratch<'de> {
    pub err: Option<CompactTransactionError>,
    pub fee: u64,
    pub pre_balances: Vec<u64>,
    pub post_balances: Vec<u64>,
    pub has_inner_instructions: bool,
    pub inner_groups: Vec<ScratchInnerGroup>,
    pub inner_ixs: Vec<ScratchInnerIx<'de>>,
    pub expanded_inner_data: Vec<u8>,
    pub has_logs: bool,
    pub logs: CompactLogStream,
    pub pre_token_balances: Vec<CompactTokenBalance>,
    pub post_token_balances: Vec<CompactTokenBalance>,
    pub rewards: Vec<CompactReward>,
    pub loaded_writable_addresses: Vec<CompactPubkey>,
    pub loaded_readonly_addresses: Vec<CompactPubkey>,
    pub return_data: Option<(CompactPubkey, &'de [u8])>,
    pub compute_units_consumed: Option<u64>,
    pub cost_units: Option<u64>,
}

impl Default for MetaScratch<'_> {
    fn default() -> Self {
        Self {
            err: None,
            fee: 0,
            pre_balances: Vec::with_capacity(64),
            post_balances: Vec::with_capacity(64),
            has_inner_instructions: false,
            inner_groups: Vec::with_capacity(8),
            inner_ixs: Vec::with_capacity(32),
            expanded_inner_data: Vec::new(),
            has_logs: false,
            logs: CompactLogStream {
                events: Vec::with_capacity(32),
                strings: Default::default(),
                data: Default::default(),
            },
            pre_token_balances: Vec::with_capacity(16),
            post_token_balances: Vec::with_capacity(16),
            rewards: Vec::new(),
            loaded_writable_addresses: Vec::with_capacity(16),
            loaded_readonly_addresses: Vec::with_capacity(16),
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        }
    }
}

impl<'de> MetaScratch<'de> {
    #[inline(always)]
    pub fn inner_ix_data<'b>(&'b self, ix: &'b ScratchInnerIx<'de>) -> &'b [u8] {
        match ix.expanded_span {
            Some((start, len)) => {
                &self.expanded_inner_data[start as usize..(start as usize + len as usize)]
            }
            None => ix.data,
        }
    }

    pub fn clear_all(&mut self) {
        self.err = None;
        self.fee = 0;
        self.pre_balances.clear();
        self.post_balances.clear();
        self.has_inner_instructions = false;
        self.inner_groups.clear();
        self.inner_ixs.clear();
        self.expanded_inner_data.clear();
        self.has_logs = false;
        self.logs.events.clear();
        self.logs.strings.lengths.clear();
        self.logs.strings.bytes.clear();
        self.logs.data.arrays.clear();
        self.logs.data.chunk_lengths.clear();
        self.logs.data.bytes.clear();
        self.pre_token_balances.clear();
        self.post_token_balances.clear();
        self.rewards.clear();
        self.loaded_writable_addresses.clear();
        self.loaded_readonly_addresses.clear();
        self.return_data = None;
        self.compute_units_consumed = None;
        self.cost_units = None;
    }

    pub fn decode_trace_prefix(&mut self, r: &mut &'de [u8]) -> Result<(), String> {
        self.inner_groups.clear();
        self.inner_ixs.clear();
        self.expanded_inner_data.clear();
        self.logs.events.clear();
        self.logs.strings.lengths.clear();
        self.logs.strings.bytes.clear();
        self.logs.data.arrays.clear();
        self.logs.data.chunk_lengths.clear();
        self.logs.data.bytes.clear();

        self.has_inner_instructions = read_option_tag(r)?;
        if self.has_inner_instructions {
            let group_count = read_seq_len::<ScratchInnerGroup>(r)?;
            self.inner_groups.reserve(group_count.min(256));
            for _ in 0..group_count {
                let index = read_u32(r)?;
                let ix_count = read_seq_len::<ScratchInnerIx<'_>>(r)?;
                let ix_start = self.inner_ixs.len() as u32;
                self.inner_ixs.reserve(ix_count.min(1024));
                for _ in 0..ix_count {
                    let program_id_index = read_u32(r)?;
                    let accounts = read_byte_slice(r)?;
                    let data = read_byte_slice(r)?;
                    let stack_height = read_option_u32(r)?;
                    self.inner_ixs.push(ScratchInnerIx {
                        program_id_index,
                        accounts,
                        data,
                        expanded_span: None,
                        stack_height,
                    });
                }
                self.inner_groups.push(ScratchInnerGroup {
                    index,
                    ix_start,
                    ix_len: ix_count as u32,
                });
            }
        }

        self.has_logs = read_option_tag(r)?;
        if self.has_logs {
            let ev_count = read_seq_len::<LogEvent>(r)?;
            self.logs.events.reserve(ev_count.min(4096));
            for _ in 0..ev_count {
                self.logs.events.push(read_log_event(r)?);
            }
            let str_lens = read_seq_len::<u32>(r)?;
            self.logs.strings.lengths.reserve(str_lens.min(4096));
            for _ in 0..str_lens {
                self.logs.strings.lengths.push(read_u32(r)?);
            }
            let str_bytes = read_byte_slice(r)?;
            if !str_bytes.is_empty() {
                self.logs.strings.bytes.extend_from_slice(str_bytes);
            }
            let arr_len = read_seq_len::<DataArray>(r)?;
            self.logs.data.arrays.reserve(arr_len.min(4096));
            for _ in 0..arr_len {
                self.logs.data.arrays.push(DataArray {
                    chunk_count: read_u32(r)?,
                });
            }
            let chunk_len = read_seq_len::<u32>(r)?;
            self.logs.data.chunk_lengths.reserve(chunk_len.min(4096));
            for _ in 0..chunk_len {
                self.logs.data.chunk_lengths.push(read_u32(r)?);
            }
            let data_bytes = read_byte_slice(r)?;
            if !data_bytes.is_empty() {
                self.logs.data.bytes.extend_from_slice(data_bytes);
            }
            self.logs
                .validate_tables()
                .map_err(|e| format!("invalid CompactLogStream: {e}"))?;
        }
        Ok(())
    }

    pub fn decode_current(&mut self, bytes: &'de [u8]) -> Result<(), String> {
        check_size(bytes)?;
        self.clear_all();

        let mut r = bytes;
        self.err = if read_option_tag(&mut r)? {
            Some(read_val::<CompactTransactionError>(&mut r)?)
        } else {
            None
        };
        self.fee = read_u64(&mut r)?;

        let pre_len = read_seq_len::<u64>(&mut r)?;
        self.pre_balances.reserve(pre_len);
        for _ in 0..pre_len {
            self.pre_balances.push(read_u64(&mut r)?);
        }

        let post_len = read_seq_len::<u64>(&mut r)?;
        self.post_balances.reserve(post_len);
        for _ in 0..post_len {
            self.post_balances.push(read_u64(&mut r)?);
        }

        self.decode_trace_prefix(&mut r)?;

        let pre_tb = read_seq_len::<CompactTokenBalance>(&mut r)?;
        self.pre_token_balances.reserve(pre_tb);
        for _ in 0..pre_tb {
            self.pre_token_balances.push(read_token_balance(&mut r)?);
        }

        let post_tb = read_seq_len::<CompactTokenBalance>(&mut r)?;
        self.post_token_balances.reserve(post_tb);
        for _ in 0..post_tb {
            self.post_token_balances.push(read_token_balance(&mut r)?);
        }

        let rew_len = read_seq_len::<CompactReward>(&mut r)?;
        self.rewards.reserve(rew_len);
        for _ in 0..rew_len {
            self.rewards.push(read_reward(&mut r)?);
        }

        let lw_len = read_seq_len::<CompactPubkey>(&mut r)?;
        self.loaded_writable_addresses.reserve(lw_len);
        for _ in 0..lw_len {
            self.loaded_writable_addresses
                .push(read_compact_pubkey(&mut r)?);
        }

        let lr_len = read_seq_len::<CompactPubkey>(&mut r)?;
        self.loaded_readonly_addresses.reserve(lr_len);
        for _ in 0..lr_len {
            self.loaded_readonly_addresses
                .push(read_compact_pubkey(&mut r)?);
        }

        self.return_data = if read_option_tag(&mut r)? {
            let program_id = read_compact_pubkey(&mut r)?;
            let data = read_byte_slice(&mut r)?;
            Some((program_id, data))
        } else {
            None
        };

        self.compute_units_consumed = read_option_u64(&mut r)?;
        self.cost_units = read_option_u64(&mut r)?;
        check_eof(r)
    }
}

/// Zero-allocation stack-only scan of Current-schema `CompactMetaV1` returning
/// `(inner_instructions_non_empty, rewards_non_empty)` for consensus vote-lane eligibility.
/// Short-circuits immediately when `inner_instructions` is non-empty.
pub fn scan_meta_inner_and_rewards_non_empty_current(bytes: &[u8]) -> Result<(bool, bool), String> {
    check_size(bytes)?;
    let mut r = bytes;
    if read_option_tag(&mut r)? {
        let _ = read_val::<CompactTransactionError>(&mut r)?;
    }
    let _fee = read_u64(&mut r)?;

    let pre_len = read_seq_len::<u64>(&mut r)?;
    for _ in 0..pre_len {
        let _ = read_u64(&mut r)?;
    }

    let post_len = read_seq_len::<u64>(&mut r)?;
    for _ in 0..post_len {
        let _ = read_u64(&mut r)?;
    }

    if read_option_tag(&mut r)? {
        let group_count = read_seq_len::<ScratchInnerGroup>(&mut r)?;
        if group_count > 0 {
            return Ok((true, false));
        }
    }

    if read_option_tag(&mut r)? {
        let ev_count = read_seq_len::<LogEvent>(&mut r)?;
        for _ in 0..ev_count {
            let _ = read_log_event(&mut r)?;
        }
        let str_lens = read_seq_len::<u32>(&mut r)?;
        for _ in 0..str_lens {
            let _ = read_u32(&mut r)?;
        }
        let _str_bytes = read_byte_slice(&mut r)?;
        let arr_len = read_seq_len::<DataArray>(&mut r)?;
        for _ in 0..arr_len {
            let _ = read_u32(&mut r)?;
        }
        let chunk_len = read_seq_len::<u32>(&mut r)?;
        for _ in 0..chunk_len {
            let _ = read_u32(&mut r)?;
        }
        let _data_bytes = read_byte_slice(&mut r)?;
    }

    let pre_tb = read_seq_len::<CompactTokenBalance>(&mut r)?;
    for _ in 0..pre_tb {
        let _ = read_token_balance(&mut r)?;
    }

    let post_tb = read_seq_len::<CompactTokenBalance>(&mut r)?;
    for _ in 0..post_tb {
        let _ = read_token_balance(&mut r)?;
    }

    let rew_len = read_seq_len::<CompactReward>(&mut r)?;
    Ok((false, rew_len > 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ArchiveV2HotInstruction, ArchiveV2HotInstructionData, ArchiveV2HotLegacyMessage,
        ArchiveV2HotMessagePayload, ArchiveV2HotV0Message, ArchiveV2HotV1Message,
        ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync,
    };
    use blockzilla_compact::{
        CompactInnerInstruction, CompactInnerInstructions, CompactMetaV1, CompactReturnData,
        OwnedCompactAddressTableLookup,
    };
    use blockzilla_primitives::wincode_leb128_config;

    #[test]
    fn scratch_decoders_and_scanners_match_wincode_exact_all_variants() {
        let msgs = vec![
            ArchiveV2HotMessagePayload::Legacy(ArchiveV2HotLegacyMessage {
                header: CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![CompactPubkey::Id(10), CompactPubkey::Id(20)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(5),
                instructions: vec![
                    ArchiveV2HotInstruction {
                        program_id_index: 1,
                        accounts: vec![0, 1],
                        data: ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(
                            ArchiveV2VoteStateUpdate {
                                root: Some(100),
                                lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                                    offset: 2,
                                    confirmation_count: 3,
                                }],
                                hash: ArchiveV2VoteHashRef::Block(7),
                                timestamp: Some(1_700_000_000),
                            },
                        ),
                    },
                    ArchiveV2HotInstruction {
                        program_id_index: 1,
                        accounts: vec![0],
                        data: ArchiveV2HotInstructionData::System(
                            ArchiveV2SystemInstructionData::CreateAccountWithSeed {
                                base: [3u8; 32],
                                seed: "hello-seed".into(),
                                lamports: 1000,
                                space: 64,
                                owner: [4u8; 32],
                            },
                        ),
                    },
                ],
            }),
            ArchiveV2HotMessagePayload::V0(ArchiveV2HotV0Message {
                header: CompactMessageHeader {
                    num_required_signatures: 2,
                    num_readonly_signed_accounts: 1,
                    num_readonly_unsigned_accounts: 1,
                },
                account_keys: vec![CompactPubkey::Id(30), CompactPubkey::Raw([9u8; 32])],
                recent_blockhash: OwnedCompactRecentBlockhash::Nonce([8u8; 32]),
                instructions: vec![
                    ArchiveV2HotInstruction {
                        program_id_index: 1,
                        accounts: vec![0],
                        data: ArchiveV2HotInstructionData::ComputeBudget(
                            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(12345),
                        ),
                    },
                    ArchiveV2HotInstruction {
                        program_id_index: 1,
                        accounts: vec![0],
                        data: ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                            tower: ArchiveV2VoteTowerSync {
                                update: ArchiveV2VoteStateUpdate {
                                    root: None,
                                    lockout_offsets: vec![],
                                    hash: ArchiveV2VoteHashRef::Block(11),
                                    timestamp: None,
                                },
                                block_id_hash: ArchiveV2VoteHashRef::Block(12),
                            },
                            switch_proof_hash: ArchiveV2VoteHashRef::Raw([6u8; 32]),
                        },
                    },
                ],
                address_table_lookups: vec![OwnedCompactAddressTableLookup {
                    account_key: CompactPubkey::Id(40),
                    writable_indexes: vec![1, 2],
                    readonly_indexes: vec![3],
                }],
            }),
            ArchiveV2HotMessagePayload::V1(ArchiveV2HotV1Message {
                header: CompactMessageHeader {
                    num_required_signatures: 1,
                    num_readonly_signed_accounts: 0,
                    num_readonly_unsigned_accounts: 0,
                },
                config: CompactTransactionConfig {
                    priority_fee: Some(500),
                    compute_unit_limit: Some(200_000),
                    loaded_accounts_data_size_limit: None,
                    heap_size: Some(65536),
                },
                account_keys: vec![CompactPubkey::Id(50)],
                recent_blockhash: OwnedCompactRecentBlockhash::Id(-1),
                instructions: vec![ArchiveV2HotInstruction {
                    program_id_index: 0,
                    accounts: vec![],
                    data: ArchiveV2HotInstructionData::Raw(vec![1, 2, 3, 4]),
                }],
            }),
        ];

        for msg in &msgs {
            let wire = wincode::config::serialize(msg, wincode_leb128_config()).unwrap();
            let mut pks = Vec::new();
            let mut bhs = Vec::new();
            let mut votes = Vec::new();
            let sigs = scan_message_refs_current(
                &wire,
                |k| {
                    if let CompactPubkey::Id(id) = k {
                        pks.push(id);
                    }
                    Ok(())
                },
                |bh| {
                    bhs.push(bh);
                    Ok(())
                },
                |v, mask| {
                    if let ArchiveV2VoteHashRef::Block(id) = v {
                        votes.push((id, mask));
                    }
                    Ok(())
                },
            )
            .unwrap();
            let mut ms = MessageScratch::default();
            ms.decode_current(&wire).unwrap();
            assert_eq!(sigs, ms.header.num_required_signatures);
            // Trailing byte rejected
            let mut bad = wire.clone();
            bad.push(0);
            assert!(ms.decode_current(&bad).is_err());
        }

        let meta = CompactMetaV1 {
            err: Some(CompactTransactionError::InsufficientFundsForFee),
            fee: 5000,
            pre_balances: vec![100, 200],
            post_balances: vec![95, 200],
            inner_instructions: Some(vec![CompactInnerInstructions {
                index: 0,
                instructions: vec![CompactInnerInstruction {
                    program_id_index: 1,
                    accounts: vec![0, 1],
                    data: vec![9, 8, 7],
                    stack_height: Some(2),
                }],
            }]),
            logs: Some(CompactLogStream {
                events: vec![LogEvent::Invoke {
                    program: CompactPubkey::Id(99),
                    depth: 1,
                }],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![CompactTokenBalance {
                account_index: 1,
                mint: Some(CompactPubkey::Id(101)),
                owner: Some(CompactPubkey::Id(102)),
                program_id: Some(CompactPubkey::Id(103)),
                amount: 12345,
                decimals: 6,
            }],
            post_token_balances: vec![],
            rewards: vec![CompactReward {
                pubkey: CompactPubkey::Id(104),
                lamports: 10,
                post_balance: 20,
                reward_type: 1,
                commission: Some(5),
                commission_bps: None,
            }],
            loaded_writable_addresses: vec![CompactPubkey::Id(105)],
            loaded_readonly_addresses: vec![CompactPubkey::Id(106)],
            return_data: Some(CompactReturnData {
                program_id: CompactPubkey::Id(107),
                data: vec![0xaa, 0xbb],
            }),
            compute_units_consumed: Some(4200),
            cost_units: Some(5000),
        };
        let meta_wire = wincode::config::serialize(&meta, wincode_leb128_config()).unwrap();
        let mut ref_scratch = RefScanScratch::default();
        let mut scanned_pks = Vec::new();
        scan_metadata_refs_current(&meta_wire, &mut ref_scratch, |k| {
            if let CompactPubkey::Id(id) = k {
                scanned_pks.push(id);
            }
            Ok(())
        })
        .unwrap();
        scanned_pks.sort_unstable();
        assert_eq!(scanned_pks, vec![99, 101, 102, 103, 104, 105, 106, 107]);

        let mut meta_scratch = MetaScratch::default();
        meta_scratch.decode_current(&meta_wire).unwrap();
        assert_eq!(meta_scratch.fee, 5000);
        assert_eq!(meta_scratch.pre_balances, vec![100, 200]);
        assert_eq!(meta_scratch.inner_ixs.len(), 1);
        assert_eq!(meta_scratch.inner_ixs[0].data, &[9, 8, 7]);
        assert_eq!(
            meta_scratch.return_data,
            Some((CompactPubkey::Id(107), &[0xaa, 0xbb][..]))
        );
        assert_eq!(meta_scratch.compute_units_consumed, Some(4200));
        assert_eq!(meta_scratch.cost_units, Some(5000));
    }

    #[test]
    fn i7_all_46_log_event_variants_decode_and_scan_identically_to_wincode() {
        use blockzilla_program_logs::program_logs::{
            ProgramLog,
            system_program::{PubkeyOrString, SystemAddress, SystemProgramLog},
        };
        let mut strings = blockzilla_primitives::StringTable::default();
        let s0 = strings.push("sample text");
        let mut data = blockzilla_compact::DataTable::default();
        let mut scratch = Vec::new();
        let d0 = data.push_base64_chunks("AQID", &mut scratch).unwrap();
        let pk = CompactPubkey::Id(77);

        let all_events: Vec<LogEvent> = vec![
            LogEvent::System(SystemProgramLog::CreateAccountAlreadyInUse {
                addr: SystemAddress::Pubkey(PubkeyOrString::Pubkey(pk)),
            }),
            LogEvent::LogTruncated,
            LogEvent::StakeMergingAccounts,
            LogEvent::LoaderUpgradedProgram { program: pk },
            LogEvent::LoaderFinalizedAccount { account: pk },
            LogEvent::ProgramLog(ProgramLog::Empty),
            LogEvent::ProgramLogError { msg: s0 },
            LogEvent::ProgramIdLog {
                program: pk,
                log: ProgramLog::Empty,
            },
            LogEvent::ProgramPlainLog(ProgramLog::Empty),
            LogEvent::ProgramAccountNotWritable,
            LogEvent::ProgramIdMismatch,
            LogEvent::ProgramNotUpgradeable,
            LogEvent::ProgramAndProgramDataAccountMismatch,
            LogEvent::ProgramWasExtendedInThisBlockAlready,
            LogEvent::Invoke {
                program: pk,
                depth: 1,
            },
            LogEvent::BpfInvoke { program: pk },
            LogEvent::Consumed {
                program: pk,
                used: 100,
                limit: 200_000,
            },
            LogEvent::BpfConsumed {
                used: 50,
                limit: 100_000,
            },
            LogEvent::Success { program: pk },
            LogEvent::BpfSuccess { program: pk },
            LogEvent::Failure {
                program: pk,
                reason: s0,
            },
            LogEvent::BpfFailure {
                program: pk,
                reason: s0,
            },
            LogEvent::FailureCustomProgramError {
                program: pk,
                code: 0x1771,
            },
            LogEvent::BpfFailureCustomProgramError {
                program: pk,
                code: 0x1772,
            },
            LogEvent::FailureInvalidAccountData { program: pk },
            LogEvent::BpfFailureInvalidAccountData { program: pk },
            LogEvent::FailureInvalidProgramArgument { program: pk },
            LogEvent::BpfFailureInvalidProgramArgument { program: pk },
            LogEvent::FailedToComplete { reason: s0 },
            LogEvent::CustomProgramError { code: 42 },
            LogEvent::Return {
                program: pk,
                data: d0,
            },
            LogEvent::Data { data: d0 },
            LogEvent::Consumption { units: 500 },
            LogEvent::CbRequestUnits { units: 100_000 },
            LogEvent::ProgramNotDeployed { program: Some(pk) },
            LogEvent::ProgramNotCached { program: Some(pk) },
            LogEvent::UnknownProgram { program: s0 },
            LogEvent::UnknownAccount { account: s0 },
            LogEvent::VerifyEd25519,
            LogEvent::VerifySecp256k1,
            LogEvent::RuntimeWritablePrivilegeEscalated { account: pk },
            LogEvent::RuntimeSignerPrivilegeEscalated { account: pk },
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account: pk },
            LogEvent::CloseContextState,
            LogEvent::Plain { text: s0 },
            LogEvent::Unparsed { text: s0 },
        ];
        assert_eq!(all_events.len(), 46);

        let meta = CompactMetaV1 {
            err: None,
            fee: 5000,
            pre_balances: vec![100],
            post_balances: vec![95],
            inner_instructions: None,
            logs: Some(CompactLogStream {
                events: all_events,
                strings,
                data,
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![CompactReward {
                pubkey: CompactPubkey::Id(88),
                lamports: 10,
                post_balance: 20,
                reward_type: 2,
                commission: None,
                commission_bps: Some(500),
            }],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        };
        let wire = wincode::config::serialize(&meta, wincode_leb128_config()).unwrap();

        let mut meta_scratch = MetaScratch::default();
        meta_scratch.decode_current(&wire).unwrap();
        assert_eq!(meta_scratch.logs.events.len(), 46);
        assert!(matches!(
            meta_scratch.logs.events[42],
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed {
                account: CompactPubkey::Id(77)
            }
        ));
        assert!(matches!(
            meta_scratch.logs.events[43],
            LogEvent::CloseContextState
        ));
        assert!(matches!(
            meta_scratch.logs.events[44],
            LogEvent::Plain { text: 0 }
        ));
        assert!(matches!(
            meta_scratch.logs.events[45],
            LogEvent::Unparsed { text: 0 }
        ));
        assert_eq!(meta_scratch.rewards[0].commission_bps, Some(500));

        // Ensure scan_metadata_refs_current finds tag-42 pubkey and handles tag-43/44/45 + commission_bps
        let mut ref_scratch = RefScanScratch::default();
        let mut count_77 = 0usize;
        let mut saw_88 = false;
        scan_metadata_refs_current(&wire, &mut ref_scratch, |k| {
            if k == CompactPubkey::Id(77) {
                count_77 += 1;
            }
            if k == CompactPubkey::Id(88) {
                saw_88 = true;
            }
            Ok(())
        })
        .unwrap();
        assert!(saw_88);
        assert!(
            count_77 >= 20,
            "expected tag 42 and all pubkey log events to be scanned"
        );
    }

    #[test]
    fn i11_corrupt_ix_count_and_str_id_fail_closed_without_panic() {
        // Corrupt message with huge ix_count (32M) on tiny buffer must return Err, never OOM panic.
        let mut bad_msg = vec![
            0, // Legacy variant
            1, 0, 0, // header
            0, // 0 account_keys
            0, 0, // RecentBlockhash::Id(0)
        ];
        // LEB128 for 10_000_000 instructions
        bad_msg.extend_from_slice(&[0x80, 0xad, 0xe2, 0x04]);
        let mut ms = MessageScratch::default();
        assert!(ms.decode_current(&bad_msg).is_err());

        // Corrupt CompactLogStream with out-of-bounds StrId must fail closed inside decode_current.
        let bad_meta = CompactMetaV1 {
            err: None,
            fee: 5000,
            pre_balances: vec![],
            post_balances: vec![],
            inner_instructions: None,
            logs: Some(CompactLogStream {
                events: vec![LogEvent::Plain { text: 99 }],
                strings: Default::default(),
                data: Default::default(),
            }),
            pre_token_balances: vec![],
            post_token_balances: vec![],
            rewards: vec![],
            loaded_writable_addresses: vec![],
            loaded_readonly_addresses: vec![],
            return_data: None,
            compute_units_consumed: None,
            cost_units: None,
        };
        let wire = wincode::config::serialize(&bad_meta, wincode_leb128_config()).unwrap();
        let mut meta_scratch = MetaScratch::default();
        assert!(meta_scratch.decode_current(&wire).is_err());
    }
}
