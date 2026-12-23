//! Bijective, zero-allocation normalization of Solana `ComputeBudget`, `System`, and canonical
//! `Vote` (`12..=15`) instruction payloads into typed `ArchiveV2HotInstructionData` variants.
//!
//! Used both by live archive writers (`ledger-archive`, `blockzilla-finalized-chunks`) and by the
//! Canonical V3 (`BZV3 v5`) converter (`F2` / `S3`) so Frame 1b stays compact and Frame 2/3
//! fee/CU predictions fire accurately even on epochs whose V2 source stored `Raw` instructions.

use blockzilla_primitives::{
    COMPUTE_BUDGET_PROGRAM_ID, CompactPubkey, SYSTEM_PROGRAM_ID, VOTE_PROGRAM_ID,
};

use super::{
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstructionData, ArchiveV2HotMessagePayload,
    ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset,
    ArchiveV2VoteStateUpdate, ArchiveV2VoteTowerSync,
};

/// Maximum lockout entries in a Solana `CompactUpdateVoteState` / `TowerSync` vote update.
const MAX_VOTE_LOCKOUT_HISTORY: usize = 31;

/// Returns `true` iff `data` is one of the four compact vote variants (`tags 5..=8`).
#[inline]
pub const fn is_compact_vote_instruction_data(data: &ArchiveV2HotInstructionData) -> bool {
    matches!(
        data,
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
            | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
            | ArchiveV2HotInstructionData::VoteTowerSync(_)
            | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. }
    )
}

/// Returns `true` iff `data` is one of the 8 Solana TowerBFT consensus vote instruction
/// variants (`Vote=2`, `VoteSwitch=6`, `UpdateVoteState=8`, `UpdateVoteStateSwitch=9`,
/// `CompactUpdateVoteState=12`, `CompactUpdateVoteStateSwitch=13`, `TowerSync=14`,
/// `TowerSyncSwitch=15`).
///
/// Crucially returns `false` for administrative Vote-program instructions (`InitializeAccount=0`,
/// `Authorize=1/7/10/11`, `Withdraw=3`, `UpdateValidatorIdentity=4`, `UpdateCommission=5`, etc.)
/// so `VoteWithdraw` SOL movements stay in the Main Lane and are never hidden by `votes=false`.
#[inline]
pub fn is_consensus_vote_instruction_data(data: &ArchiveV2HotInstructionData) -> bool {
    match data {
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(_)
        | ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch { .. }
        | ArchiveV2HotInstructionData::VoteTowerSync(_)
        | ArchiveV2HotInstructionData::VoteTowerSyncSwitch { .. } => true,
        ArchiveV2HotInstructionData::UnknownVote(raw) | ArchiveV2HotInstructionData::Raw(raw) => {
            if raw.len() < 4 {
                return false;
            }
            let disc = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            matches!(disc, 2 | 6 | 8 | 9 | 12 | 13 | 14 | 15)
        }
        _ => false,
    }
}

/// Returns `true` iff the raw Solana Vote program instruction bytes begin with one of the
/// 8 consensus vote discriminants (`2, 6, 8, 9, 12, 13, 14, 15`).
#[inline]
pub fn is_consensus_vote_raw_bytes(raw: &[u8]) -> bool {
    if raw.len() < 4 {
        return false;
    }
    let disc = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    matches!(disc, 2 | 6 | 8 | 9 | 12 | 13 | 14 | 15)
}

/// Exact message-side predicate for routing a transaction into `BZV3 v6` Frame `C`'s vote lane:
/// Legacy message, 1 or 2 signatures, exactly 1 top-level instruction, program == `VOTE_PROGRAM_ID`,
/// and consensus vote instruction discriminant (`{2, 6, 8, 9, 12, 13, 14, 15}`).
#[inline]
pub fn is_consensus_vote_message_shape(
    is_legacy: bool,
    sig_count: u8,
    ix_count: usize,
    ix0_prog_is_vote: bool,
    ix0_data: &ArchiveV2HotInstructionData,
) -> bool {
    is_legacy
        && (1..=2).contains(&sig_count)
        && ix_count == 1
        && ix0_prog_is_vote
        && is_consensus_vote_instruction_data(ix0_data)
}

/// Exact metadata-side lossless eligibility check for `BZV3 v6` Frame `C`'s vote lane.
/// Ensures Frame `C` never carries loaded LUT addresses, token balances, return data,
/// tx-level rewards, or non-empty CPI inner instructions (so `main_program_lids` stays
/// strictly in `7a` and Frame `C`'s vote lane invokes strictly `VOTE_PROGRAM_ID`).
#[inline]
pub const fn is_consensus_vote_metadata_eligible(
    tx_flags: u32,
    inner_ix_non_empty: bool,
    tx_rewards_non_empty: bool,
) -> bool {
    use super::{
        ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES, ARCHIVE_V2_TX_FLAG_HAS_METADATA,
        ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA, ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES,
        ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK, ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK,
    };
    if (tx_flags & (ARCHIVE_V2_TX_FLAG_TX_RAW_FALLBACK | ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK))
        != 0
    {
        return false;
    }
    if (tx_flags & ARCHIVE_V2_TX_FLAG_HAS_METADATA) == 0 {
        return true;
    }
    (tx_flags
        & (ARCHIVE_V2_TX_FLAG_HAS_LOADED_ADDRESSES
            | ARCHIVE_V2_TX_FLAG_HAS_TOKEN_BALANCES
            | ARCHIVE_V2_TX_FLAG_HAS_RETURN_DATA))
        == 0
        && !inner_ix_non_empty
        && !tx_rewards_non_empty
}

/// Strictly parse a raw `ComputeBudget111111111111111111111111111111` instruction payload
/// (`tags 0..=4`, exact length, zero heap allocations).
#[inline]
pub fn try_compact_compute_budget_instruction_data(
    raw: &[u8],
) -> Option<ArchiveV2ComputeBudgetInstructionData> {
    let (&tag, rest) = raw.split_first()?;
    match tag {
        0 if rest.is_empty() => Some(ArchiveV2ComputeBudgetInstructionData::Unused),
        1 if rest.len() == 4 => Some(ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(
            u32::from_le_bytes(rest.try_into().ok()?),
        )),
        2 if rest.len() == 4 => Some(ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(
            u32::from_le_bytes(rest.try_into().ok()?),
        )),
        3 if rest.len() == 8 => Some(ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(
            u64::from_le_bytes(rest.try_into().ok()?),
        )),
        4 if rest.len() == 4 => Some(
            ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(
                u32::from_le_bytes(rest.try_into().ok()?),
            ),
        ),
        _ => None,
    }
}

/// Strictly parse a raw `11111111111111111111111111111111` (`System`) instruction payload
/// (`variants 0..=13`, exact EOF, valid UTF-8 seeds).
pub fn try_compact_system_instruction_data(raw: &[u8]) -> Option<ArchiveV2SystemInstructionData> {
    let mut c = WireCursor::new(raw);
    let variant = c.read_u32_le()?;
    let parsed = match variant {
        0 => {
            let lamports = c.read_u64_le()?;
            let space = c.read_u64_le()?;
            let owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::CreateAccount {
                lamports,
                space,
                owner,
            }
        }
        1 => {
            let owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::Assign { owner }
        }
        2 => {
            let lamports = c.read_u64_le()?;
            ArchiveV2SystemInstructionData::Transfer { lamports }
        }
        3 => {
            let base = c.read_array32()?;
            let seed = c.read_system_seed_str()?.to_owned();
            let lamports = c.read_u64_le()?;
            let space = c.read_u64_le()?;
            let owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::CreateAccountWithSeed {
                base,
                seed,
                lamports,
                space,
                owner,
            }
        }
        4 => ArchiveV2SystemInstructionData::AdvanceNonceAccount,
        5 => {
            let lamports = c.read_u64_le()?;
            ArchiveV2SystemInstructionData::WithdrawNonceAccount { lamports }
        }
        6 => {
            let authority = c.read_array32()?;
            ArchiveV2SystemInstructionData::InitializeNonceAccount { authority }
        }
        7 => {
            let authority = c.read_array32()?;
            ArchiveV2SystemInstructionData::AuthorizeNonceAccount { authority }
        }
        8 => {
            let space = c.read_u64_le()?;
            ArchiveV2SystemInstructionData::Allocate { space }
        }
        9 => {
            let base = c.read_array32()?;
            let seed = c.read_system_seed_str()?.to_owned();
            let space = c.read_u64_le()?;
            let owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::AllocateWithSeed {
                base,
                seed,
                space,
                owner,
            }
        }
        10 => {
            let base = c.read_array32()?;
            let seed = c.read_system_seed_str()?.to_owned();
            let owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::AssignWithSeed { base, seed, owner }
        }
        11 => {
            let lamports = c.read_u64_le()?;
            let from_seed = c.read_system_seed_str()?.to_owned();
            let from_owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::TransferWithSeed {
                lamports,
                from_seed,
                from_owner,
            }
        }
        12 => ArchiveV2SystemInstructionData::UpgradeNonceAccount,
        13 => {
            let lamports = c.read_u64_le()?;
            let space = c.read_u64_le()?;
            let owner = c.read_array32()?;
            ArchiveV2SystemInstructionData::CreateAccountAllowPrefund {
                lamports,
                space,
                owner,
            }
        }
        _ => return None,
    };
    c.is_eof().then_some(parsed)
}

#[inline]
fn vote_hash_ref_raw_or_zero(hash: [u8; 32]) -> ArchiveV2VoteHashRef {
    if hash == [0u8; 32] {
        ArchiveV2VoteHashRef::Zero
    } else {
        ArchiveV2VoteHashRef::Raw(hash)
    }
}

struct ParsedVoteUpdateStack {
    root: Option<u64>,
    lockout_len: usize,
    lockouts: [ArchiveV2VoteLockoutOffset; MAX_VOTE_LOCKOUT_HISTORY],
    hash: [u8; 32],
    timestamp: Option<i64>,
}

#[inline]
fn parse_canonical_vote_update_stack(c: &mut WireCursor<'_>) -> Option<ParsedVoteUpdateStack> {
    let raw_root = c.read_u64_le()?;
    let root = (raw_root != u64::MAX).then_some(raw_root);
    let lockout_len = c.read_canonical_short_vec_len()?;
    if lockout_len > MAX_VOTE_LOCKOUT_HISTORY {
        return None;
    }
    let mut lockouts = [ArchiveV2VoteLockoutOffset {
        offset: 0,
        confirmation_count: 0,
    }; MAX_VOTE_LOCKOUT_HISTORY];
    let mut slot = root.unwrap_or_default();
    for entry in lockouts.iter_mut().take(lockout_len) {
        let offset = c.read_canonical_var_u64()?;
        let confirmation_count = c.read_u8()?;
        slot = slot.checked_add(offset)?;
        *entry = ArchiveV2VoteLockoutOffset {
            offset,
            confirmation_count,
        };
    }
    let hash = c.read_array32()?;
    let timestamp = c.read_option_i64_le()?;
    Some(ParsedVoteUpdateStack {
        root,
        lockout_len,
        lockouts,
        hash,
        timestamp,
    })
}

/// Strictly parse a canonical `Vote111111111111111111111111111111111111111` instruction payload
/// (`variants 12..=15`) using inline `Zero` / `Raw` vote hash refs (requiring no
/// `vote_hash_registry.bin`). Strictly enforces minimal `short_vec`, minimal `var_u64`,
/// `lockout_len <= 31`, valid `Option<i64>` tags, slot overflow safety, and exact EOF so
/// reconstruction is 100% bijective.
pub fn try_compact_canonical_vote_instruction_data_raw_hashes(
    raw: &[u8],
) -> Option<ArchiveV2HotInstructionData> {
    let mut c = WireCursor::new(raw);
    let variant = c.read_u32_le()?;
    if !(12..=15).contains(&variant) {
        return None;
    }
    let stack = parse_canonical_vote_update_stack(&mut c)?;
    let update = ArchiveV2VoteStateUpdate {
        root: stack.root,
        lockout_offsets: stack.lockouts[..stack.lockout_len].to_vec(),
        hash: vote_hash_ref_raw_or_zero(stack.hash),
        timestamp: stack.timestamp,
    };
    let parsed = match variant {
        12 => ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(update),
        13 => {
            let switch_proof_hash = vote_hash_ref_raw_or_zero(c.read_array32()?);
            ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                update,
                switch_proof_hash,
            }
        }
        14 => {
            let block_id_hash = vote_hash_ref_raw_or_zero(c.read_array32()?);
            ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                update,
                block_id_hash,
            })
        }
        15 => {
            let block_id_hash = vote_hash_ref_raw_or_zero(c.read_array32()?);
            let switch_proof_hash = vote_hash_ref_raw_or_zero(c.read_array32()?);
            ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                tower: ArchiveV2VoteTowerSync {
                    update,
                    block_id_hash,
                },
                switch_proof_hash,
            }
        }
        _ => unreachable!(),
    };
    c.is_eof().then_some(parsed)
}

/// Vote hash field role when rendering typed `Vote*` instructions back to on-chain wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalVoteHashSlot {
    /// Primary bank hash (`update.hash` in variants 12..=15).
    Bank,
    /// Consensus block ID hash (`tower.block_id_hash` in variants 14..=15).
    BlockId,
    /// Auxiliary `switch_proof_hash` (variants 13 & 15; `Block` references are forbidden).
    AuxSwitch,
}

/// Error returned by canonical instruction byte rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalIxRenderError<E> {
    VoteLockoutCountTooLarge { actual: usize },
    AuxiliaryVoteHashBlockReference { block_id: u32 },
    InvalidWincode(String),
    Resolver(E),
}

#[inline(always)]
fn push_short_vec_len_u16(out: &mut Vec<u8>, mut len: usize) -> Result<(), usize> {
    if len > usize::from(u16::MAX) {
        return Err(len);
    }
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            return Ok(());
        }
    }
}

#[inline(always)]
fn resolve_canonical_vote_hash<E>(
    href: ArchiveV2VoteHashRef,
    slot: CanonicalVoteHashSlot,
    resolve_vote_hash: &mut impl FnMut(u32, CanonicalVoteHashSlot) -> Result<[u8; 32], E>,
) -> Result<[u8; 32], CanonicalIxRenderError<E>> {
    match href {
        ArchiveV2VoteHashRef::Zero => Ok([0u8; 32]),
        ArchiveV2VoteHashRef::Raw(b) => Ok(b),
        ArchiveV2VoteHashRef::Block(block_id) => {
            if slot == CanonicalVoteHashSlot::AuxSwitch {
                return Err(CanonicalIxRenderError::AuxiliaryVoteHashBlockReference { block_id });
            }
            resolve_vote_hash(block_id, slot).map_err(CanonicalIxRenderError::Resolver)
        }
    }
}

/// Production canonical instruction byte renderer: appends the exact on-chain Solana wire bytes
/// of `data` into `out` without per-instruction heap allocations.
///
/// Shared by `blockzilla-compact-v2-reader`, live V2 writers (`G2` round-trip proof), and the
/// Canonical V3 inline verifier (`N2`).
pub fn render_canonical_hot_instruction_data_into<E>(
    data: &ArchiveV2HotInstructionData,
    mut resolve_vote_hash: impl FnMut(u32, CanonicalVoteHashSlot) -> Result<[u8; 32], E>,
    out: &mut Vec<u8>,
) -> Result<(), CanonicalIxRenderError<E>> {
    let push_vote_update =
        |variant: u32,
         update: &ArchiveV2VoteStateUpdate,
         resolve_vote_hash: &mut dyn FnMut(u32, CanonicalVoteHashSlot) -> Result<[u8; 32], E>,
         out: &mut Vec<u8>|
         -> Result<(), CanonicalIxRenderError<E>> {
            out.extend_from_slice(&variant.to_le_bytes());
            out.extend_from_slice(&update.root.unwrap_or(u64::MAX).to_le_bytes());
            push_short_vec_len_u16(out, update.lockout_offsets.len())
                .map_err(|actual| CanonicalIxRenderError::VoteLockoutCountTooLarge { actual })?;
            for lockout in &update.lockout_offsets {
                push_leb_u64(out, lockout.offset);
                out.push(lockout.confirmation_count);
            }
            let bank = match update.hash {
                ArchiveV2VoteHashRef::Zero => [0u8; 32],
                ArchiveV2VoteHashRef::Raw(b) => b,
                ArchiveV2VoteHashRef::Block(block_id) => {
                    resolve_vote_hash(block_id, CanonicalVoteHashSlot::Bank)
                        .map_err(CanonicalIxRenderError::Resolver)?
                }
            };
            out.extend_from_slice(&bank);
            match update.timestamp {
                None => out.push(0),
                Some(ts) => {
                    out.push(1);
                    out.extend_from_slice(&ts.to_le_bytes());
                }
            }
            Ok(())
        };

    match data {
        ArchiveV2HotInstructionData::Raw(bytes)
        | ArchiveV2HotInstructionData::UnknownSystem(bytes)
        | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
            out.extend_from_slice(bytes);
        }
        ArchiveV2HotInstructionData::ComputeBudget(cb) => match *cb {
            ArchiveV2ComputeBudgetInstructionData::Unused => out.push(0),
            ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(v) => {
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(v) => {
                out.push(3);
                out.extend_from_slice(&v.to_le_bytes());
            }
            ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(v) => {
                out.push(4);
                out.extend_from_slice(&v.to_le_bytes());
            }
        },
        ArchiveV2HotInstructionData::System(sys) => match sys {
            ArchiveV2SystemInstructionData::CreateAccount {
                lamports,
                space,
                owner,
            } => {
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&lamports.to_le_bytes());
                out.extend_from_slice(&space.to_le_bytes());
                out.extend_from_slice(owner);
            }
            ArchiveV2SystemInstructionData::Assign { owner } => {
                out.extend_from_slice(&1u32.to_le_bytes());
                out.extend_from_slice(owner);
            }
            ArchiveV2SystemInstructionData::Transfer { lamports } => {
                out.extend_from_slice(&2u32.to_le_bytes());
                out.extend_from_slice(&lamports.to_le_bytes());
            }
            ArchiveV2SystemInstructionData::CreateAccountWithSeed {
                base,
                seed,
                lamports,
                space,
                owner,
            } => {
                out.extend_from_slice(&3u32.to_le_bytes());
                out.extend_from_slice(base);
                out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
                out.extend_from_slice(seed.as_bytes());
                out.extend_from_slice(&lamports.to_le_bytes());
                out.extend_from_slice(&space.to_le_bytes());
                out.extend_from_slice(owner);
            }
            ArchiveV2SystemInstructionData::AdvanceNonceAccount => {
                out.extend_from_slice(&4u32.to_le_bytes());
            }
            ArchiveV2SystemInstructionData::WithdrawNonceAccount { lamports } => {
                out.extend_from_slice(&5u32.to_le_bytes());
                out.extend_from_slice(&lamports.to_le_bytes());
            }
            ArchiveV2SystemInstructionData::InitializeNonceAccount { authority } => {
                out.extend_from_slice(&6u32.to_le_bytes());
                out.extend_from_slice(authority);
            }
            ArchiveV2SystemInstructionData::AuthorizeNonceAccount { authority } => {
                out.extend_from_slice(&7u32.to_le_bytes());
                out.extend_from_slice(authority);
            }
            ArchiveV2SystemInstructionData::Allocate { space } => {
                out.extend_from_slice(&8u32.to_le_bytes());
                out.extend_from_slice(&space.to_le_bytes());
            }
            ArchiveV2SystemInstructionData::AllocateWithSeed {
                base,
                seed,
                space,
                owner,
            } => {
                out.extend_from_slice(&9u32.to_le_bytes());
                out.extend_from_slice(base);
                out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
                out.extend_from_slice(seed.as_bytes());
                out.extend_from_slice(&space.to_le_bytes());
                out.extend_from_slice(owner);
            }
            ArchiveV2SystemInstructionData::AssignWithSeed { base, seed, owner } => {
                out.extend_from_slice(&10u32.to_le_bytes());
                out.extend_from_slice(base);
                out.extend_from_slice(&(seed.len() as u64).to_le_bytes());
                out.extend_from_slice(seed.as_bytes());
                out.extend_from_slice(owner);
            }
            ArchiveV2SystemInstructionData::TransferWithSeed {
                lamports,
                from_seed,
                from_owner,
            } => {
                out.extend_from_slice(&11u32.to_le_bytes());
                out.extend_from_slice(&lamports.to_le_bytes());
                out.extend_from_slice(&(from_seed.len() as u64).to_le_bytes());
                out.extend_from_slice(from_seed.as_bytes());
                out.extend_from_slice(from_owner);
            }
            ArchiveV2SystemInstructionData::UpgradeNonceAccount => {
                out.extend_from_slice(&12u32.to_le_bytes());
            }
            ArchiveV2SystemInstructionData::CreateAccountAllowPrefund {
                lamports,
                space,
                owner,
            } => {
                out.extend_from_slice(&13u32.to_le_bytes());
                out.extend_from_slice(&lamports.to_le_bytes());
                out.extend_from_slice(&space.to_le_bytes());
                out.extend_from_slice(owner);
            }
        },
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(u) => {
            push_vote_update(12, u, &mut resolve_vote_hash, out)?;
        }
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
            update,
            switch_proof_hash,
        } => {
            push_vote_update(13, update, &mut resolve_vote_hash, out)?;
            let sw = resolve_canonical_vote_hash(
                *switch_proof_hash,
                CanonicalVoteHashSlot::AuxSwitch,
                &mut resolve_vote_hash,
            )?;
            out.extend_from_slice(&sw);
        }
        ArchiveV2HotInstructionData::VoteTowerSync(t) => {
            push_vote_update(14, &t.update, &mut resolve_vote_hash, out)?;
            let bid = resolve_canonical_vote_hash(
                t.block_id_hash,
                CanonicalVoteHashSlot::BlockId,
                &mut resolve_vote_hash,
            )?;
            out.extend_from_slice(&bid);
        }
        ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
            tower,
            switch_proof_hash,
        } => {
            push_vote_update(15, &tower.update, &mut resolve_vote_hash, out)?;
            let bid = resolve_canonical_vote_hash(
                tower.block_id_hash,
                CanonicalVoteHashSlot::BlockId,
                &mut resolve_vote_hash,
            )?;
            out.extend_from_slice(&bid);
            let sw = resolve_canonical_vote_hash(
                *switch_proof_hash,
                CanonicalVoteHashSlot::AuxSwitch,
                &mut resolve_vote_hash,
            )?;
            out.extend_from_slice(&sw);
        }
    }
    Ok(())
}

/// Zero-allocation production renderer from canonical wincode-LEB128 `ArchiveV2HotInstructionData`
/// bytes directly to Solana on-chain instruction wire bytes (`N2` / `G1` verification).
pub fn render_canonical_wincode_hot_instruction_into<E>(
    wincode_ix_data: &[u8],
    mut resolve_vote_hash: impl FnMut(u32, CanonicalVoteHashSlot) -> Result<[u8; 32], E>,
    out: &mut Vec<u8>,
) -> Result<(), CanonicalIxRenderError<E>> {
    #[inline(always)]
    fn rd_u8<E>(r: &mut &[u8]) -> Result<u8, CanonicalIxRenderError<E>> {
        let (&b, rest) = r
            .split_first()
            .ok_or_else(|| CanonicalIxRenderError::InvalidWincode("unexpected EOF".into()))?;
        *r = rest;
        Ok(b)
    }

    #[inline(always)]
    fn rd_leb_u64<E>(r: &mut &[u8]) -> Result<u64, CanonicalIxRenderError<E>> {
        let mut val = 0u64;
        for i in 0..10 {
            let b = rd_u8(r)?;
            if i == 9 && b > 1 {
                return Err(CanonicalIxRenderError::InvalidWincode(
                    "LEB128 u64 overflow".into(),
                ));
            }
            val |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(val);
            }
        }
        Err(CanonicalIxRenderError::InvalidWincode(
            "LEB128 u64 too long".into(),
        ))
    }

    #[inline(always)]
    fn rd_leb_u32<E>(r: &mut &[u8]) -> Result<u32, CanonicalIxRenderError<E>> {
        let v = rd_leb_u64(r)?;
        u32::try_from(v)
            .map_err(|_| CanonicalIxRenderError::InvalidWincode("LEB128 u32 overflow".into()))
    }

    #[inline(always)]
    fn rd_zigzag_i64<E>(r: &mut &[u8]) -> Result<i64, CanonicalIxRenderError<E>> {
        let raw = rd_leb_u64(r)?;
        Ok(((raw >> 1) as i64) ^ -((raw & 1) as i64))
    }

    #[inline(always)]
    fn rd_slice<'a, E>(
        r: &mut &'a [u8],
        len: usize,
    ) -> Result<&'a [u8], CanonicalIxRenderError<E>> {
        if r.len() < len {
            return Err(CanonicalIxRenderError::InvalidWincode(
                "unexpected EOF in slice".into(),
            ));
        }
        let (head, tail) = r.split_at(len);
        *r = tail;
        Ok(head)
    }

    #[inline(always)]
    fn rd_vote_hash_ref<E>(
        r: &mut &[u8],
    ) -> Result<ArchiveV2VoteHashRef, CanonicalIxRenderError<E>> {
        match rd_leb_u32(r)? {
            0 => Ok(ArchiveV2VoteHashRef::Zero),
            1 => Ok(ArchiveV2VoteHashRef::Block(rd_leb_u32(r)?)),
            2 => {
                let s = rd_slice(r, 32)?;
                let mut h = [0u8; 32];
                h.copy_from_slice(s);
                Ok(ArchiveV2VoteHashRef::Raw(h))
            }
            tag => Err(CanonicalIxRenderError::InvalidWincode(format!(
                "invalid vote hash ref tag {tag}"
            ))),
        }
    }

    let mut r = wincode_ix_data;
    let outer = rd_leb_u32(&mut r)?;
    match outer {
        0..=2 => {
            let len = usize::try_from(rd_leb_u64(&mut r)?)
                .map_err(|_| CanonicalIxRenderError::InvalidWincode("raw len overflow".into()))?;
            let bytes = rd_slice(&mut r, len)?;
            out.extend_from_slice(bytes);
        }
        3 => match rd_leb_u32(&mut r)? {
            0 => out.push(0),
            1 => {
                let v = rd_leb_u32(&mut r)?;
                out.push(1);
                out.extend_from_slice(&v.to_le_bytes());
            }
            2 => {
                let v = rd_leb_u32(&mut r)?;
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
            3 => {
                let v = rd_leb_u64(&mut r)?;
                out.push(3);
                out.extend_from_slice(&v.to_le_bytes());
            }
            4 => {
                let v = rd_leb_u32(&mut r)?;
                out.push(4);
                out.extend_from_slice(&v.to_le_bytes());
            }
            t => {
                return Err(CanonicalIxRenderError::InvalidWincode(format!(
                    "invalid compute budget tag {t}"
                )));
            }
        },
        4 => {
            let sys_tag = rd_leb_u32(&mut r)?;
            out.extend_from_slice(&sys_tag.to_le_bytes());
            match sys_tag {
                0 | 13 => {
                    let lamports = rd_leb_u64(&mut r)?;
                    let space = rd_leb_u64(&mut r)?;
                    let owner = rd_slice(&mut r, 32)?;
                    out.extend_from_slice(&lamports.to_le_bytes());
                    out.extend_from_slice(&space.to_le_bytes());
                    out.extend_from_slice(owner);
                }
                1 | 6 | 7 => {
                    let pk = rd_slice(&mut r, 32)?;
                    out.extend_from_slice(pk);
                }
                2 | 5 | 8 => {
                    let val = rd_leb_u64(&mut r)?;
                    out.extend_from_slice(&val.to_le_bytes());
                }
                3 => {
                    let base = rd_slice(&mut r, 32)?;
                    let slen = usize::try_from(rd_leb_u64(&mut r)?).map_err(|_| {
                        CanonicalIxRenderError::InvalidWincode("seed len overflow".into())
                    })?;
                    let seed = rd_slice(&mut r, slen)?;
                    let lamports = rd_leb_u64(&mut r)?;
                    let space = rd_leb_u64(&mut r)?;
                    let owner = rd_slice(&mut r, 32)?;
                    out.extend_from_slice(base);
                    out.extend_from_slice(&(slen as u64).to_le_bytes());
                    out.extend_from_slice(seed);
                    out.extend_from_slice(&lamports.to_le_bytes());
                    out.extend_from_slice(&space.to_le_bytes());
                    out.extend_from_slice(owner);
                }
                4 | 12 => {}
                9 => {
                    let base = rd_slice(&mut r, 32)?;
                    let slen = usize::try_from(rd_leb_u64(&mut r)?).map_err(|_| {
                        CanonicalIxRenderError::InvalidWincode("seed len overflow".into())
                    })?;
                    let seed = rd_slice(&mut r, slen)?;
                    let space = rd_leb_u64(&mut r)?;
                    let owner = rd_slice(&mut r, 32)?;
                    out.extend_from_slice(base);
                    out.extend_from_slice(&(slen as u64).to_le_bytes());
                    out.extend_from_slice(seed);
                    out.extend_from_slice(&space.to_le_bytes());
                    out.extend_from_slice(owner);
                }
                10 => {
                    let base = rd_slice(&mut r, 32)?;
                    let slen = usize::try_from(rd_leb_u64(&mut r)?).map_err(|_| {
                        CanonicalIxRenderError::InvalidWincode("seed len overflow".into())
                    })?;
                    let seed = rd_slice(&mut r, slen)?;
                    let owner = rd_slice(&mut r, 32)?;
                    out.extend_from_slice(base);
                    out.extend_from_slice(&(slen as u64).to_le_bytes());
                    out.extend_from_slice(seed);
                    out.extend_from_slice(owner);
                }
                11 => {
                    let lamports = rd_leb_u64(&mut r)?;
                    let slen = usize::try_from(rd_leb_u64(&mut r)?).map_err(|_| {
                        CanonicalIxRenderError::InvalidWincode("seed len overflow".into())
                    })?;
                    let seed = rd_slice(&mut r, slen)?;
                    let owner = rd_slice(&mut r, 32)?;
                    out.extend_from_slice(&lamports.to_le_bytes());
                    out.extend_from_slice(&(slen as u64).to_le_bytes());
                    out.extend_from_slice(seed);
                    out.extend_from_slice(owner);
                }
                t => {
                    return Err(CanonicalIxRenderError::InvalidWincode(format!(
                        "invalid system tag {t}"
                    )));
                }
            }
        }
        5..=8 => {
            let variant: u32 = match outer {
                5 => 12,
                6 => 13,
                7 => 14,
                8 => 15,
                _ => unreachable!(),
            };
            out.extend_from_slice(&variant.to_le_bytes());
            let root = match rd_u8(&mut r)? {
                0 => u64::MAX,
                1 => rd_leb_u64(&mut r)?,
                t => {
                    return Err(CanonicalIxRenderError::InvalidWincode(format!(
                        "invalid vote root option tag {t}"
                    )));
                }
            };
            out.extend_from_slice(&root.to_le_bytes());
            let lockout_len = usize::try_from(rd_leb_u64(&mut r)?).map_err(|_| {
                CanonicalIxRenderError::InvalidWincode("lockout len overflow".into())
            })?;
            push_short_vec_len_u16(out, lockout_len)
                .map_err(|actual| CanonicalIxRenderError::VoteLockoutCountTooLarge { actual })?;
            for _ in 0..lockout_len {
                let offset = rd_leb_u64(&mut r)?;
                let conf = rd_u8(&mut r)?;
                push_leb_u64(out, offset);
                out.push(conf);
            }
            let bank_ref = rd_vote_hash_ref(&mut r)?;
            let bank = resolve_canonical_vote_hash(
                bank_ref,
                CanonicalVoteHashSlot::Bank,
                &mut resolve_vote_hash,
            )?;
            out.extend_from_slice(&bank);
            match rd_u8(&mut r)? {
                0 => out.push(0),
                1 => {
                    let ts = rd_zigzag_i64(&mut r)?;
                    out.push(1);
                    out.extend_from_slice(&ts.to_le_bytes());
                }
                t => {
                    return Err(CanonicalIxRenderError::InvalidWincode(format!(
                        "invalid vote timestamp option tag {t}"
                    )));
                }
            }
            if outer == 6 {
                let sw_ref = rd_vote_hash_ref(&mut r)?;
                let sw = resolve_canonical_vote_hash(
                    sw_ref,
                    CanonicalVoteHashSlot::AuxSwitch,
                    &mut resolve_vote_hash,
                )?;
                out.extend_from_slice(&sw);
            } else if outer == 7 {
                let bid_ref = rd_vote_hash_ref(&mut r)?;
                let bid = resolve_canonical_vote_hash(
                    bid_ref,
                    CanonicalVoteHashSlot::BlockId,
                    &mut resolve_vote_hash,
                )?;
                out.extend_from_slice(&bid);
            } else if outer == 8 {
                let bid_ref = rd_vote_hash_ref(&mut r)?;
                let bid = resolve_canonical_vote_hash(
                    bid_ref,
                    CanonicalVoteHashSlot::BlockId,
                    &mut resolve_vote_hash,
                )?;
                out.extend_from_slice(&bid);
                let sw_ref = rd_vote_hash_ref(&mut r)?;
                let sw = resolve_canonical_vote_hash(
                    sw_ref,
                    CanonicalVoteHashSlot::AuxSwitch,
                    &mut resolve_vote_hash,
                )?;
                out.extend_from_slice(&sw);
            }
        }
        tag => {
            return Err(CanonicalIxRenderError::InvalidWincode(format!(
                "invalid ArchiveV2HotInstructionData tag {tag}"
            )));
        }
    }
    if !r.is_empty() {
        return Err(CanonicalIxRenderError::InvalidWincode(format!(
            "trailing {} bytes in wincode instruction data",
            r.len()
        )));
    }
    Ok(())
}

/// Try to compact `raw` instruction data for `program_id` into a typed `ArchiveV2HotInstructionData`
/// (`ComputeBudget`, `System`, or canonical `Vote*` with inline `Zero`/`Raw` hashes).
///
/// Safe by construction (`G2` point 5 / `N2`): round-trip renders the compacted variant through
/// the production canonical renderer [`render_canonical_hot_instruction_data_into`] and returns
/// `None` (keeping `Raw`) if even a single byte differs from `raw`.
#[inline]
pub fn try_compact_hot_instruction_data(
    program_id: &[u8; 32],
    raw: &[u8],
) -> Option<ArchiveV2HotInstructionData> {
    let compacted = if *program_id == COMPUTE_BUDGET_PROGRAM_ID {
        try_compact_compute_budget_instruction_data(raw)
            .map(ArchiveV2HotInstructionData::ComputeBudget)
    } else if *program_id == SYSTEM_PROGRAM_ID {
        try_compact_system_instruction_data(raw).map(ArchiveV2HotInstructionData::System)
    } else if *program_id == VOTE_PROGRAM_ID {
        try_compact_canonical_vote_instruction_data_raw_hashes(raw)
    } else {
        None
    }?;
    let mut check = Vec::with_capacity(raw.len());
    let ok = render_canonical_hot_instruction_data_into(
        &compacted,
        |_block_id, _slot| Err(()),
        &mut check,
    )
    .is_ok();
    (ok && check.as_slice() == raw).then_some(compacted)
}

/// Compact `raw` instruction data for `program_id`, falling back to `ArchiveV2HotInstructionData::Raw`.
#[inline]
pub fn compact_hot_instruction_data(
    program_id: &[u8; 32],
    raw: &[u8],
) -> ArchiveV2HotInstructionData {
    try_compact_hot_instruction_data(program_id, raw)
        .unwrap_or_else(|| ArchiveV2HotInstructionData::Raw(raw.to_vec()))
}

/// Normalize any `ArchiveV2HotInstructionData::Raw` instructions targeting `ComputeBudget`,
/// `System`, or canonical `Vote` (`12..=15`) in `msg` in place. Returns `Ok(has_compact_vote)`.
pub fn compact_hot_message_raw_instructions_in_place(
    msg: &mut ArchiveV2HotMessagePayload,
    mut resolve_key: impl FnMut(CompactPubkey) -> Result<[u8; 32], String>,
) -> Result<bool, String> {
    let (account_keys, instructions) = match msg {
        ArchiveV2HotMessagePayload::Legacy(m) => (&m.account_keys[..], &mut m.instructions[..]),
        ArchiveV2HotMessagePayload::V0(m) => (&m.account_keys[..], &mut m.instructions[..]),
        ArchiveV2HotMessagePayload::V1(m) => (&m.account_keys[..], &mut m.instructions[..]),
    };
    let mut has_compact_vote = false;
    for ix in instructions.iter_mut() {
        if let ArchiveV2HotInstructionData::Raw(raw) = &ix.data
            && let Some(&prog_cpk) = account_keys.get(usize::from(ix.program_id_index))
        {
            let prog_id = resolve_key(prog_cpk)?;
            if let Some(compacted) = try_compact_hot_instruction_data(&prog_id, raw) {
                ix.data = compacted;
            }
        }
        if is_compact_vote_instruction_data(&ix.data) {
            has_compact_vote = true;
        }
    }
    Ok(has_compact_vote)
}

// ---- Zero-Allocation Direct Wincode-LEB128 Writers (Hot Path for `BZV3 v5` Encoder & Verifier) ----

#[inline(always)]
fn push_leb_u32(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline(always)]
fn push_leb_u64(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

#[inline(always)]
fn push_zigzag_i64(out: &mut Vec<u8>, v: i64) {
    let encoded = ((v << 1) ^ (v >> 63)) as u64;
    push_leb_u64(out, encoded);
}

#[inline(always)]
fn push_wincode_str(out: &mut Vec<u8>, s: &str) {
    push_leb_u64(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

#[inline(always)]
fn push_vote_hash_ref_raw_or_zero(out: &mut Vec<u8>, hash: &[u8; 32]) {
    if *hash == [0u8; 32] {
        out.push(0);
    } else {
        out.push(2);
        out.extend_from_slice(hash);
    }
}

/// Write `ArchiveV2HotInstructionData::ComputeBudget(cb)` directly in canonical wincode LEB128
/// with zero heap allocations.
#[inline]
pub fn write_compact_compute_budget_ix_wincode_leb128(
    cb: &ArchiveV2ComputeBudgetInstructionData,
    out: &mut Vec<u8>,
) {
    out.push(3); // ArchiveV2HotInstructionData::ComputeBudget
    match *cb {
        ArchiveV2ComputeBudgetInstructionData::Unused => {
            out.push(0);
        }
        ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(bytes) => {
            out.push(1);
            push_leb_u32(out, bytes);
        }
        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(units) => {
            out.push(2);
            push_leb_u32(out, units);
        }
        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(price) => {
            out.push(3);
            push_leb_u64(out, price);
        }
        ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(bytes) => {
            out.push(4);
            push_leb_u32(out, bytes);
        }
    }
}

/// Try to parse a raw `System` instruction (`0..=13`) and emit `ArchiveV2HotInstructionData::System`
/// directly in canonical wincode LEB128 into `out` with zero heap allocations.
/// On `false`, `out` is left unchanged.
pub fn try_write_compact_system_ix_wincode_leb128(raw: &[u8], out: &mut Vec<u8>) -> bool {
    let mut c = WireCursor::new(raw);
    let Some(variant) = c.read_u32_le() else {
        return false;
    };
    let mark = out.len();
    out.push(4); // ArchiveV2HotInstructionData::System
    match variant {
        0 => {
            let (Some(lamports), Some(space), Some(owner)) =
                (c.read_u64_le(), c.read_u64_le(), c.read_array32())
            else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(0);
            push_leb_u64(out, lamports);
            push_leb_u64(out, space);
            out.extend_from_slice(&owner);
        }
        1 => {
            let Some(owner) = c.read_array32() else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(1);
            out.extend_from_slice(&owner);
        }
        2 => {
            let Some(lamports) = c.read_u64_le() else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(2);
            push_leb_u64(out, lamports);
        }
        3 => {
            let (Some(base), Some(seed), Some(lamports), Some(space), Some(owner)) = (
                c.read_array32(),
                c.read_system_seed_str(),
                c.read_u64_le(),
                c.read_u64_le(),
                c.read_array32(),
            ) else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(3);
            out.extend_from_slice(&base);
            push_wincode_str(out, seed);
            push_leb_u64(out, lamports);
            push_leb_u64(out, space);
            out.extend_from_slice(&owner);
        }
        4 => {
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(4);
        }
        5 => {
            let Some(lamports) = c.read_u64_le() else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(5);
            push_leb_u64(out, lamports);
        }
        6 => {
            let Some(authority) = c.read_array32() else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(6);
            out.extend_from_slice(&authority);
        }
        7 => {
            let Some(authority) = c.read_array32() else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(7);
            out.extend_from_slice(&authority);
        }
        8 => {
            let Some(space) = c.read_u64_le() else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(8);
            push_leb_u64(out, space);
        }
        9 => {
            let (Some(base), Some(seed), Some(space), Some(owner)) = (
                c.read_array32(),
                c.read_system_seed_str(),
                c.read_u64_le(),
                c.read_array32(),
            ) else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(9);
            out.extend_from_slice(&base);
            push_wincode_str(out, seed);
            push_leb_u64(out, space);
            out.extend_from_slice(&owner);
        }
        10 => {
            let (Some(base), Some(seed), Some(owner)) =
                (c.read_array32(), c.read_system_seed_str(), c.read_array32())
            else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(10);
            out.extend_from_slice(&base);
            push_wincode_str(out, seed);
            out.extend_from_slice(&owner);
        }
        11 => {
            let (Some(lamports), Some(from_seed), Some(from_owner)) =
                (c.read_u64_le(), c.read_system_seed_str(), c.read_array32())
            else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(11);
            push_leb_u64(out, lamports);
            push_wincode_str(out, from_seed);
            out.extend_from_slice(&from_owner);
        }
        12 => {
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(12);
        }
        13 => {
            let (Some(lamports), Some(space), Some(owner)) =
                (c.read_u64_le(), c.read_u64_le(), c.read_array32())
            else {
                out.truncate(mark);
                return false;
            };
            if !c.is_eof() {
                out.truncate(mark);
                return false;
            }
            out.push(13);
            push_leb_u64(out, lamports);
            push_leb_u64(out, space);
            out.extend_from_slice(&owner);
        }
        _ => {
            out.truncate(mark);
            return false;
        }
    }
    true
}

/// Try to parse a canonical `Vote` instruction (`12..=15`) and emit `ArchiveV2HotInstructionData`
/// (`tags 5..=8`, inline `Zero`/`Raw` hashes) directly in canonical wincode LEB128 into `out` with
/// zero heap allocations. On `false`, `out` is left unchanged.
pub fn try_write_compact_vote_ix_wincode_leb128(raw: &[u8], out: &mut Vec<u8>) -> bool {
    let mut c = WireCursor::new(raw);
    let Some(variant) = c.read_u32_le() else {
        return false;
    };
    if !(12..=15).contains(&variant) {
        return false;
    }
    let Some(stack) = parse_canonical_vote_update_stack(&mut c) else {
        return false;
    };
    let extra1 = if variant >= 13 {
        let Some(h) = c.read_array32() else {
            return false;
        };
        Some(h)
    } else {
        None
    };
    let extra2 = if variant == 15 {
        let Some(h) = c.read_array32() else {
            return false;
        };
        Some(h)
    } else {
        None
    };
    if !c.is_eof() {
        return false;
    }

    let outer_tag = match variant {
        12 => 5u8,
        13 => 6u8,
        14 => 7u8,
        15 => 8u8,
        _ => unreachable!(),
    };
    out.push(outer_tag);
    match stack.root {
        None => out.push(0),
        Some(r) => {
            out.push(1);
            push_leb_u64(out, r);
        }
    }
    // `lockout_len <= 31`, so single-byte LEB128 always matches wincode SeqLen.
    out.push(stack.lockout_len as u8);
    for l in &stack.lockouts[..stack.lockout_len] {
        push_leb_u64(out, l.offset);
        out.push(l.confirmation_count);
    }
    push_vote_hash_ref_raw_or_zero(out, &stack.hash);
    match stack.timestamp {
        None => out.push(0),
        Some(ts) => {
            out.push(1);
            push_zigzag_i64(out, ts);
        }
    }
    if let Some(h1) = extra1 {
        push_vote_hash_ref_raw_or_zero(out, &h1);
    }
    if let Some(h2) = extra2 {
        push_vote_hash_ref_raw_or_zero(out, &h2);
    }
    true
}

// ---- Minimal Strict Binary Cursor ----

struct WireCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    #[inline]
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    #[inline]
    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    #[inline]
    fn read_u32_le(&mut self) -> Option<u32> {
        let end = self.pos.checked_add(4)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u32::from_le_bytes(s.try_into().ok()?))
    }

    #[inline]
    fn read_u64_le(&mut self) -> Option<u64> {
        let end = self.pos.checked_add(8)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }

    #[inline]
    fn read_i64_le(&mut self) -> Option<i64> {
        let end = self.pos.checked_add(8)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(i64::from_le_bytes(s.try_into().ok()?))
    }

    #[inline]
    fn read_array32(&mut self) -> Option<[u8; 32]> {
        let end = self.pos.checked_add(32)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        s.try_into().ok()
    }

    #[inline]
    fn read_system_seed_str(&mut self) -> Option<&'a str> {
        let len = usize::try_from(self.read_u64_le()?).ok()?;
        let end = self.pos.checked_add(len)?;
        let s = self.bytes.get(self.pos..end)?;
        self.pos = end;
        core::str::from_utf8(s).ok()
    }

    #[inline]
    fn read_option_i64_le(&mut self) -> Option<Option<i64>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(self.read_i64_le()?)),
            _ => None,
        }
    }

    #[inline]
    fn read_canonical_short_vec_len(&mut self) -> Option<usize> {
        let mut len = 0usize;
        for i in 0..3 {
            let byte = self.read_u8()?;
            if i == 2 && byte > 0x03 {
                return None;
            }
            if i > 0 && byte == 0 {
                return None;
            }
            len |= usize::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Some(len);
            }
        }
        None
    }

    #[inline]
    fn read_canonical_var_u64(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for i in 0..10 {
            let byte = self.read_u8()?;
            if i == 9 && byte > 1 {
                return None;
            }
            if i > 0 && byte == 0 {
                return None;
            }
            value |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use blockzilla_primitives::wincode_leb128_config;

    fn render_production(data: &ArchiveV2HotInstructionData) -> Vec<u8> {
        let mut out = Vec::new();
        render_canonical_hot_instruction_data_into(
            data,
            |_id, _slot| Err::<[u8; 32], ()>(()),
            &mut out,
        )
        .expect("production render should succeed");
        out
    }

    fn render_wincode_production(wincode_bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        render_canonical_wincode_hot_instruction_into(
            wincode_bytes,
            |_id, _slot| Err::<[u8; 32], ()>(()),
            &mut out,
        )
        .expect("production wincode render should succeed");
        out
    }

    #[test]
    fn compute_budget_all_variants_bijective_and_wincode_exact() {
        let cases = [
            ArchiveV2ComputeBudgetInstructionData::Unused,
            ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(256 * 1024),
            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(1_400_000),
            ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(u64::MAX),
            ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(64 * 1024 * 1024),
        ];
        for cb in cases {
            let owned = ArchiveV2HotInstructionData::ComputeBudget(cb);
            let raw = render_production(&owned);
            let parsed = try_compact_hot_instruction_data(&COMPUTE_BUDGET_PROGRAM_ID, &raw)
                .expect("compute budget should compact");
            assert_eq!(render_production(&parsed), raw);

            let expected_wincode =
                wincode::config::serialize(&parsed, wincode_leb128_config()).unwrap();
            let mut fast_buf = Vec::new();
            let cb_fast = try_compact_compute_budget_instruction_data(&raw).unwrap();
            write_compact_compute_budget_ix_wincode_leb128(&cb_fast, &mut fast_buf);
            assert_eq!(fast_buf, expected_wincode);
            assert_eq!(render_wincode_production(&fast_buf), raw);

            // Trailing byte must be rejected (stays Raw)
            let mut with_trailing = raw.clone();
            with_trailing.push(0);
            assert!(try_compact_compute_budget_instruction_data(&with_trailing).is_none());
        }
        assert!(try_compact_compute_budget_instruction_data(&[]).is_none());
        assert!(try_compact_compute_budget_instruction_data(&[5, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn system_all_variants_bijective_and_wincode_exact() {
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let cases = [
            ArchiveV2SystemInstructionData::CreateAccount {
                lamports: 1_234_567,
                space: 165,
                owner: k1,
            },
            ArchiveV2SystemInstructionData::Assign { owner: k1 },
            ArchiveV2SystemInstructionData::Transfer { lamports: u64::MAX },
            ArchiveV2SystemInstructionData::CreateAccountWithSeed {
                base: k1,
                seed: "stake:0".to_string(),
                lamports: 5_000_000_000,
                space: 200,
                owner: k2,
            },
            ArchiveV2SystemInstructionData::AdvanceNonceAccount,
            ArchiveV2SystemInstructionData::WithdrawNonceAccount { lamports: 42 },
            ArchiveV2SystemInstructionData::InitializeNonceAccount { authority: k1 },
            ArchiveV2SystemInstructionData::AuthorizeNonceAccount { authority: k2 },
            ArchiveV2SystemInstructionData::Allocate { space: 10_240 },
            ArchiveV2SystemInstructionData::AllocateWithSeed {
                base: k1,
                seed: String::new(),
                space: 512,
                owner: k2,
            },
            ArchiveV2SystemInstructionData::AssignWithSeed {
                base: k1,
                seed: "αβγ".to_string(),
                owner: k2,
            },
            ArchiveV2SystemInstructionData::TransferWithSeed {
                lamports: 999,
                from_seed: "vault".to_string(),
                from_owner: k1,
            },
            ArchiveV2SystemInstructionData::UpgradeNonceAccount,
            ArchiveV2SystemInstructionData::CreateAccountAllowPrefund {
                lamports: 7,
                space: 8,
                owner: k2,
            },
        ];
        for sys in cases {
            let owned = ArchiveV2HotInstructionData::System(sys);
            let raw = render_production(&owned);
            let parsed = try_compact_hot_instruction_data(&SYSTEM_PROGRAM_ID, &raw)
                .expect("system ix should compact");
            assert_eq!(render_production(&parsed), raw);

            let expected_wincode =
                wincode::config::serialize(&parsed, wincode_leb128_config()).unwrap();
            let mut fast_buf = vec![0xAA];
            assert!(try_write_compact_system_ix_wincode_leb128(
                &raw,
                &mut fast_buf
            ));
            assert_eq!(&fast_buf[1..], expected_wincode.as_slice());
            assert_eq!(render_wincode_production(&fast_buf[1..]), raw);

            // Trailing byte must leave `fast_buf` unmodified and return false.
            let mut with_trailing = raw.clone();
            with_trailing.push(0);
            let before = fast_buf.clone();
            assert!(!try_write_compact_system_ix_wincode_leb128(
                &with_trailing,
                &mut fast_buf
            ));
            assert_eq!(fast_buf, before);
        }
        // Invalid UTF-8 seed must not compact.
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&10u32.to_le_bytes());
        bad_utf8.extend_from_slice(&k1);
        bad_utf8.extend_from_slice(&2u64.to_le_bytes());
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        bad_utf8.extend_from_slice(&k2);
        assert!(try_compact_system_instruction_data(&bad_utf8).is_none());
    }

    #[test]
    fn vote_all_canonical_variants_bijective_wincode_exact_and_rejects_noncanonical() {
        let lockouts_31: Vec<ArchiveV2VoteLockoutOffset> = (0..31)
            .map(|i| ArchiveV2VoteLockoutOffset {
                offset: if i == 0 { 1 } else { (i as u64) * 3 },
                confirmation_count: (31 - i) as u8,
            })
            .collect();
        let cases = [
            ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(ArchiveV2VoteStateUpdate {
                root: Some(475_200_000),
                lockout_offsets: lockouts_31.clone(),
                hash: ArchiveV2VoteHashRef::Raw([0x44; 32]),
                timestamp: Some(1_766_000_000),
            }),
            ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
                update: ArchiveV2VoteStateUpdate {
                    root: None,
                    lockout_offsets: vec![],
                    hash: ArchiveV2VoteHashRef::Zero,
                    timestamp: Some(-42),
                },
                switch_proof_hash: ArchiveV2VoteHashRef::Raw([0x55; 32]),
            },
            ArchiveV2HotInstructionData::VoteTowerSync(ArchiveV2VoteTowerSync {
                update: ArchiveV2VoteStateUpdate {
                    root: Some(0),
                    lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                        offset: 128,
                        confirmation_count: 1,
                    }],
                    hash: ArchiveV2VoteHashRef::Raw([0x66; 32]),
                    timestamp: None,
                },
                block_id_hash: ArchiveV2VoteHashRef::Raw([0x77; 32]),
            }),
            ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
                tower: ArchiveV2VoteTowerSync {
                    update: ArchiveV2VoteStateUpdate {
                        root: Some(u64::MAX - 1),
                        lockout_offsets: vec![ArchiveV2VoteLockoutOffset {
                            offset: 1,
                            confirmation_count: 31,
                        }],
                        hash: ArchiveV2VoteHashRef::Zero,
                        timestamp: Some(i64::MIN),
                    },
                    block_id_hash: ArchiveV2VoteHashRef::Zero,
                },
                switch_proof_hash: ArchiveV2VoteHashRef::Zero,
            },
        ];

        for ix in cases {
            let raw = render_production(&ix);
            let parsed = try_compact_hot_instruction_data(&VOTE_PROGRAM_ID, &raw)
                .expect("canonical vote should compact");
            assert!(is_compact_vote_instruction_data(&parsed));
            assert_eq!(render_production(&parsed), raw);

            let expected_wincode =
                wincode::config::serialize(&parsed, wincode_leb128_config()).unwrap();
            let mut fast_buf = Vec::new();
            assert!(try_write_compact_vote_ix_wincode_leb128(
                &raw,
                &mut fast_buf
            ));
            assert_eq!(fast_buf, expected_wincode);
            assert_eq!(render_wincode_production(&fast_buf), raw);
        }

        // Historical TowerSync (pre-SIMD-0185 bincode `Vec<Lockout>` + `Option<u64>` root,
        // `timestamp = None`, seen in mainnet epochs 935 (98 B, 1 lockout) & 947 (110 B, 2 lockouts))
        // MUST stay Raw (`G2` / `N2`).
        let mut historical_ts_98 = Vec::new();
        historical_ts_98.extend_from_slice(&14u32.to_le_bytes()); // TowerSync variant
        historical_ts_98.extend_from_slice(&1u64.to_le_bytes()); // bincode Vec<Lockout> len = 1
        historical_ts_98.extend_from_slice(&404_249_290u64.to_le_bytes()); // slot
        historical_ts_98.extend_from_slice(&1u32.to_le_bytes()); // confirmation_count
        historical_ts_98.push(1); // Option<u64> Some(root)
        historical_ts_98.extend_from_slice(&404_249_250u64.to_le_bytes());
        historical_ts_98.extend_from_slice(&[0xAB; 32]); // bank hash
        historical_ts_98.push(0); // None timestamp
        historical_ts_98.extend_from_slice(&[0xCD; 32]); // block_id
        assert_eq!(historical_ts_98.len(), 98);
        assert!(try_compact_hot_instruction_data(&VOTE_PROGRAM_ID, &historical_ts_98).is_none());
        let mut tmp = Vec::new();
        assert!(!try_write_compact_vote_ix_wincode_leb128(
            &historical_ts_98,
            &mut tmp
        ));
        assert!(tmp.is_empty());

        let mut historical_ts_110 = Vec::new();
        historical_ts_110.extend_from_slice(&14u32.to_le_bytes());
        historical_ts_110.extend_from_slice(&2u64.to_le_bytes()); // 2 lockouts -> 110 B
        for s in [409_125_140u64, 409_125_141u64] {
            historical_ts_110.extend_from_slice(&s.to_le_bytes());
            historical_ts_110.extend_from_slice(&1u32.to_le_bytes());
        }
        historical_ts_110.push(1);
        historical_ts_110.extend_from_slice(&409_125_100u64.to_le_bytes());
        historical_ts_110.extend_from_slice(&[0x11; 32]);
        historical_ts_110.push(0); // None timestamp
        historical_ts_110.extend_from_slice(&[0x22; 32]);
        assert_eq!(historical_ts_110.len(), 110);
        assert!(try_compact_hot_instruction_data(&VOTE_PROGRAM_ID, &historical_ts_110).is_none());
        assert!(!try_write_compact_vote_ix_wincode_leb128(
            &historical_ts_110,
            &mut tmp
        ));

        // Non-canonical short_vec (0x80, 0x00) must be rejected so reconstruction stays bijective.
        let mut non_canon_sv = Vec::new();
        non_canon_sv.extend_from_slice(&12u32.to_le_bytes());
        non_canon_sv.extend_from_slice(&u64::MAX.to_le_bytes());
        non_canon_sv.extend_from_slice(&[0x80, 0x00]); // non-minimal 0
        non_canon_sv.extend_from_slice(&[0u8; 32]);
        non_canon_sv.push(0);
        assert!(try_compact_canonical_vote_instruction_data_raw_hashes(&non_canon_sv).is_none());

        // Non-canonical var_u64 (0x81, 0x00) must be rejected.
        let mut non_canon_var = Vec::new();
        non_canon_var.extend_from_slice(&12u32.to_le_bytes());
        non_canon_var.extend_from_slice(&100u64.to_le_bytes());
        non_canon_var.push(1); // 1 lockout
        non_canon_var.extend_from_slice(&[0x81, 0x00]); // non-minimal 1
        non_canon_var.push(1);
        non_canon_var.extend_from_slice(&[0u8; 32]);
        non_canon_var.push(0);
        assert!(try_compact_canonical_vote_instruction_data_raw_hashes(&non_canon_var).is_none());

        // 32 lockouts exceeds MAX_LOCKOUT_HISTORY (31).
        let mut too_many_lockouts = Vec::new();
        too_many_lockouts.extend_from_slice(&12u32.to_le_bytes());
        too_many_lockouts.extend_from_slice(&100u64.to_le_bytes());
        too_many_lockouts.push(32);
        for _ in 0..32 {
            too_many_lockouts.extend_from_slice(&[1, 1]);
        }
        too_many_lockouts.extend_from_slice(&[0u8; 32]);
        too_many_lockouts.push(0);
        assert!(
            try_compact_canonical_vote_instruction_data_raw_hashes(&too_many_lockouts).is_none()
        );

        // Unrelated program ID never compacts.
        assert!(try_compact_hot_instruction_data(&[0x99; 32], &[2, 1, 0, 0, 0]).is_none());
    }

    #[test]
    fn randomized_bytes_prove_owned_and_fast_compactors_agree_and_round_trip_exact() {
        // Deterministic xorshift64 fuzzing (`N2`): test 12,000 random & structured-prefix payloads
        // across ComputeBudget, System, and Vote to prove owned and direct wincode compactors
        // agree 100% and every compacted result renders back identically via production renderer.
        let mut rng: u64 = 0x5EED_C0DE_B273_CAFE;
        let mut next_u64 = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut buf = Vec::with_capacity(256);
        let mut fast = Vec::with_capacity(256);
        let programs = [
            COMPUTE_BUDGET_PROGRAM_ID,
            SYSTEM_PROGRAM_ID,
            VOTE_PROGRAM_ID,
        ];
        let mut compacted_count = 0usize;

        for iter in 0..12_000usize {
            buf.clear();
            let prog = programs[iter % 3];
            if iter % 3 == 0 {
                // ComputeBudget-biased + arbitrary random bytes
                let len = (next_u64() % 14) as usize;
                for _ in 0..len {
                    buf.push(next_u64() as u8);
                }
                if iter % 6 == 0 && !buf.is_empty() {
                    buf[0] %= 6;
                }
            } else if iter % 3 == 1 {
                // System-biased + arbitrary random bytes
                let variant = (next_u64() % 16) as u32;
                buf.extend_from_slice(&variant.to_le_bytes());
                let extra = (next_u64() % 96) as usize;
                for _ in 0..extra {
                    buf.push(next_u64() as u8);
                }
            } else {
                // Vote-biased + arbitrary random bytes
                let variant = (11 + (next_u64() % 6)) as u32;
                buf.extend_from_slice(&variant.to_le_bytes());
                let extra = (next_u64() % 160) as usize;
                for _ in 0..extra {
                    buf.push(next_u64() as u8);
                }
            }

            let owned = try_compact_hot_instruction_data(&prog, &buf);
            fast.clear();
            let fast_ok = if prog == COMPUTE_BUDGET_PROGRAM_ID {
                if let Some(cb) = try_compact_compute_budget_instruction_data(&buf) {
                    write_compact_compute_budget_ix_wincode_leb128(&cb, &mut fast);
                    true
                } else {
                    false
                }
            } else if prog == SYSTEM_PROGRAM_ID {
                try_write_compact_system_ix_wincode_leb128(&buf, &mut fast)
            } else {
                try_write_compact_vote_ix_wincode_leb128(&buf, &mut fast)
            };

            assert_eq!(
                owned.is_some(),
                fast_ok,
                "owned vs fast compactor disagreed on iter {iter} buf={buf:02x?}"
            );
            if let Some(compacted) = owned {
                compacted_count += 1;
                let expected_wincode =
                    wincode::config::serialize(&compacted, wincode_leb128_config()).unwrap();
                assert_eq!(fast, expected_wincode, "wincode mismatch on iter {iter}");
                assert_eq!(render_production(&compacted), buf);
                assert_eq!(render_wincode_production(&fast), buf);
            } else {
                assert!(fast.is_empty(), "failed fast compactor dirtied buffer");
            }
        }
        assert!(
            compacted_count > 100,
            "expected random generator to exercise valid encodings, got {compacted_count}"
        );
    }

    #[test]
    fn consensus_vote_predicate_accepts_only_8_consensus_discriminants() {
        for disc in 0u32..=20 {
            let raw = disc.to_le_bytes();
            let expected = matches!(disc, 2 | 6 | 8 | 9 | 12 | 13 | 14 | 15);
            assert_eq!(
                is_consensus_vote_raw_bytes(&raw),
                expected,
                "discriminant {disc} mismatch"
            );
            let ix = ArchiveV2HotInstructionData::UnknownVote(raw.to_vec());
            assert_eq!(is_consensus_vote_instruction_data(&ix), expected);
            assert_eq!(
                is_consensus_vote_message_shape(true, 1, 1, true, &ix),
                expected
            );
            assert_eq!(
                is_consensus_vote_message_shape(true, 2, 1, true, &ix),
                expected
            );
            // Non-legacy, >2 sigs, >1 ix, or non-vote program must never enter Frame C vote lane.
            assert!(!is_consensus_vote_message_shape(false, 1, 1, true, &ix));
            assert!(!is_consensus_vote_message_shape(true, 0, 1, true, &ix));
            assert!(!is_consensus_vote_message_shape(true, 3, 1, true, &ix));
            assert!(!is_consensus_vote_message_shape(true, 1, 2, true, &ix));
            assert!(!is_consensus_vote_message_shape(true, 1, 1, false, &ix));
        }
        // VoteWithdraw (3), Authorize (1), InitializeAccount (0), UpdateCommission (5) stay in Main Lane.
        for non_consensus in [0u32, 1, 3, 4, 5, 7, 10, 11] {
            assert!(!is_consensus_vote_raw_bytes(&non_consensus.to_le_bytes()));
        }
        // Short (< 4 B) payload stays in Main Lane.
        assert!(!is_consensus_vote_raw_bytes(&[2, 0, 0]));
    }
}
