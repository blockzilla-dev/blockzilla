//! Zero-allocation Compact V2 instruction-data reconstruction for both `MessageScratch`
//! (`ScratchIxData`) and owned `ArchiveV2HotInstructionData`.

use crate::{
    resolver::{RpcKeyResolver, VoteHashKind},
    writer::JsonByteWriter,
};
use blockzilla_archive_v2::{
    ArchiveV2ComputeBudgetInstructionData, ArchiveV2HotInstructionData,
    ArchiveV2SystemInstructionData, ArchiveV2VoteHashRef, ArchiveV2VoteLockoutOffset,
    wire_decode::ScratchIxData,
};

#[inline]
pub fn compute_budget_instruction_stack<'a>(
    value: &ArchiveV2ComputeBudgetInstructionData,
    buf: &'a mut [u8; 9],
) -> &'a [u8] {
    match value {
        ArchiveV2ComputeBudgetInstructionData::Unused => {
            buf[0] = 0;
            &buf[..1]
        }
        ArchiveV2ComputeBudgetInstructionData::RequestHeapFrame(bytes) => {
            buf[0] = 1;
            buf[1..5].copy_from_slice(&bytes.to_le_bytes());
            &buf[..5]
        }
        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitLimit(units) => {
            buf[0] = 2;
            buf[1..5].copy_from_slice(&units.to_le_bytes());
            &buf[..5]
        }
        ArchiveV2ComputeBudgetInstructionData::SetComputeUnitPrice(price) => {
            buf[0] = 3;
            buf[1..9].copy_from_slice(&price.to_le_bytes());
            &buf[..9]
        }
        ArchiveV2ComputeBudgetInstructionData::SetLoadedAccountsDataSizeLimit(bytes) => {
            buf[0] = 4;
            buf[1..5].copy_from_slice(&bytes.to_le_bytes());
            &buf[..5]
        }
    }
}

pub fn reconstruct_owned_ix_data_into<R: RpcKeyResolver + ?Sized>(
    data: &ArchiveV2HotInstructionData,
    resolver: &R,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match data {
        ArchiveV2HotInstructionData::Raw(bytes)
        | ArchiveV2HotInstructionData::UnknownSystem(bytes)
        | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
            out.extend_from_slice(bytes);
            Ok(())
        }
        ArchiveV2HotInstructionData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            out.extend_from_slice(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        ArchiveV2HotInstructionData::System(value) => {
            system_instruction_bytes_into(value, out);
            Ok(())
        }
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteState(update) => vote_update_parts_into(
            12,
            update.root,
            &update.lockout_offsets,
            update.hash,
            update.timestamp,
            resolver,
            out,
        ),
        ArchiveV2HotInstructionData::VoteCompactUpdateVoteStateSwitch {
            update,
            switch_proof_hash,
        } => {
            vote_update_parts_into(
                13,
                update.root,
                &update.lockout_offsets,
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
        ArchiveV2HotInstructionData::VoteTowerSync(tower) => {
            vote_update_parts_into(
                14,
                tower.update.root,
                &tower.update.lockout_offsets,
                tower.update.hash,
                tower.update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(tower.block_id_hash, VoteHashKind::BlockId)?,
            );
            Ok(())
        }
        ArchiveV2HotInstructionData::VoteTowerSyncSwitch {
            tower,
            switch_proof_hash,
        } => {
            vote_update_parts_into(
                15,
                tower.update.root,
                &tower.update.lockout_offsets,
                tower.update.hash,
                tower.update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(tower.block_id_hash, VoteHashKind::BlockId)?,
            );
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
    }
}

pub fn reconstruct_scratch_ix_data_into<R: RpcKeyResolver + ?Sized>(
    data: &ScratchIxData<'_>,
    all_lockouts: &[ArchiveV2VoteLockoutOffset],
    resolver: &R,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match data {
        ScratchIxData::Raw(bytes)
        | ScratchIxData::UnknownSystem(bytes)
        | ScratchIxData::UnknownVote(bytes) => {
            out.extend_from_slice(bytes);
            Ok(())
        }
        ScratchIxData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            out.extend_from_slice(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        ScratchIxData::System(value) => {
            system_instruction_bytes_into(value, out);
            Ok(())
        }
        ScratchIxData::VoteCompactUpdateVoteState(update) => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                12,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )
        }
        ScratchIxData::VoteCompactUpdateVoteStateSwitch {
            update,
            switch_proof_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                13,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
        ScratchIxData::VoteTowerSync {
            update,
            block_id_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                14,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*block_id_hash, VoteHashKind::BlockId)?,
            );
            Ok(())
        }
        ScratchIxData::VoteTowerSyncSwitch {
            update,
            block_id_hash,
            switch_proof_hash,
        } => {
            let start = update.lockout_start as usize;
            let end = start + update.lockout_len as usize;
            vote_update_parts_into(
                15,
                update.root,
                &all_lockouts[start..end],
                update.hash,
                update.timestamp,
                resolver,
                out,
            )?;
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*block_id_hash, VoteHashKind::BlockId)?,
            );
            out.extend_from_slice(
                &resolver.resolve_vote_hash_ref(*switch_proof_hash, VoteHashKind::Aux)?,
            );
            Ok(())
        }
    }
}

#[inline]
pub fn write_scratch_instruction_data_base58<R: RpcKeyResolver + ?Sized>(
    w: &mut JsonByteWriter,
    data: &ScratchIxData<'_>,
    all_lockouts: &[ArchiveV2VoteLockoutOffset],
    resolver: &R,
    ix_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    match data {
        ScratchIxData::Raw(bytes)
        | ScratchIxData::UnknownSystem(bytes)
        | ScratchIxData::UnknownVote(bytes) => {
            w.quoted_base58_bytes(bytes);
            Ok(())
        }
        ScratchIxData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            w.quoted_base58_bytes(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        other => {
            ix_scratch.clear();
            reconstruct_scratch_ix_data_into(other, all_lockouts, resolver, ix_scratch)?;
            w.quoted_base58_bytes(ix_scratch);
            Ok(())
        }
    }
}

#[inline]
pub fn write_owned_instruction_data_base58<R: RpcKeyResolver + ?Sized>(
    w: &mut JsonByteWriter,
    data: &ArchiveV2HotInstructionData,
    resolver: Option<&R>,
    ix_scratch: &mut Vec<u8>,
) -> Result<(), String> {
    match data {
        ArchiveV2HotInstructionData::Raw(bytes)
        | ArchiveV2HotInstructionData::UnknownSystem(bytes)
        | ArchiveV2HotInstructionData::UnknownVote(bytes) => {
            w.quoted_base58_bytes(bytes);
            Ok(())
        }
        ArchiveV2HotInstructionData::ComputeBudget(value) => {
            let mut buf = [0u8; 9];
            w.quoted_base58_bytes(compute_budget_instruction_stack(value, &mut buf));
            Ok(())
        }
        ArchiveV2HotInstructionData::System(value) => {
            ix_scratch.clear();
            system_instruction_bytes_into(value, ix_scratch);
            w.quoted_base58_bytes(ix_scratch);
            Ok(())
        }
        other => {
            let resolver = resolver.ok_or_else(|| {
                "compact vote instruction data requires block access vote hashes".to_string()
            })?;
            ix_scratch.clear();
            reconstruct_owned_ix_data_into(other, resolver, ix_scratch)?;
            w.quoted_base58_bytes(ix_scratch);
            Ok(())
        }
    }
}

fn vote_update_parts_into<R: RpcKeyResolver + ?Sized>(
    variant: u32,
    root: Option<u64>,
    lockout_offsets: &[ArchiveV2VoteLockoutOffset],
    hash: ArchiveV2VoteHashRef,
    timestamp: Option<i64>,
    resolver: &R,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    push_u32_le(out, variant);
    push_u64_le(out, root.unwrap_or(u64::MAX));
    push_vote_short_vec_len(out, lockout_offsets.len())?;
    for lockout in lockout_offsets {
        push_var_u64(out, lockout.offset);
        out.push(lockout.confirmation_count);
    }
    out.extend_from_slice(&resolver.resolve_vote_hash_ref(hash, VoteHashKind::Bank)?);
    push_option_i64(out, timestamp);
    Ok(())
}

fn push_vote_short_vec_len(out: &mut Vec<u8>, mut len: usize) -> Result<(), String> {
    if len > u16::MAX as usize {
        return Err(format!("vote short_vec length {len} exceeds u16::MAX"));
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

fn push_var_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            return;
        }
    }
}

fn push_option_i64(out: &mut Vec<u8>, value: Option<i64>) {
    match value {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        None => out.push(0),
    }
}

pub fn system_instruction_bytes_into(data: &ArchiveV2SystemInstructionData, out: &mut Vec<u8>) {
    use ArchiveV2SystemInstructionData as SystemIx;

    match data {
        SystemIx::CreateAccount {
            lamports,
            space,
            owner,
        } => {
            push_u32_le(out, 0);
            push_u64_le(out, *lamports);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
        SystemIx::Assign { owner } => {
            push_u32_le(out, 1);
            out.extend_from_slice(owner);
        }
        SystemIx::Transfer { lamports } => {
            push_u32_le(out, 2);
            push_u64_le(out, *lamports);
        }
        SystemIx::CreateAccountWithSeed {
            base,
            seed,
            lamports,
            space,
            owner,
        } => {
            push_u32_le(out, 3);
            out.extend_from_slice(base);
            push_system_seed(out, seed);
            push_u64_le(out, *lamports);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
        SystemIx::AdvanceNonceAccount => {
            push_u32_le(out, 4);
        }
        SystemIx::WithdrawNonceAccount { lamports } => {
            push_u32_le(out, 5);
            push_u64_le(out, *lamports);
        }
        SystemIx::InitializeNonceAccount { authority } => {
            push_u32_le(out, 6);
            out.extend_from_slice(authority);
        }
        SystemIx::AuthorizeNonceAccount { authority } => {
            push_u32_le(out, 7);
            out.extend_from_slice(authority);
        }
        SystemIx::Allocate { space } => {
            push_u32_le(out, 8);
            push_u64_le(out, *space);
        }
        SystemIx::AllocateWithSeed {
            base,
            seed,
            space,
            owner,
        } => {
            push_u32_le(out, 9);
            out.extend_from_slice(base);
            push_system_seed(out, seed);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
        SystemIx::AssignWithSeed { base, seed, owner } => {
            push_u32_le(out, 10);
            out.extend_from_slice(base);
            push_system_seed(out, seed);
            out.extend_from_slice(owner);
        }
        SystemIx::TransferWithSeed {
            lamports,
            from_seed,
            from_owner,
        } => {
            push_u32_le(out, 11);
            push_u64_le(out, *lamports);
            push_system_seed(out, from_seed);
            out.extend_from_slice(from_owner);
        }
        SystemIx::UpgradeNonceAccount => {
            push_u32_le(out, 12);
        }
        SystemIx::CreateAccountAllowPrefund {
            lamports,
            space,
            owner,
        } => {
            push_u32_le(out, 13);
            push_u64_le(out, *lamports);
            push_u64_le(out, *space);
            out.extend_from_slice(owner);
        }
    }
}

#[inline]
fn push_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn push_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn push_system_seed(out: &mut Vec<u8>, seed: &str) {
    push_u64_le(out, seed.len() as u64);
    out.extend_from_slice(seed.as_bytes());
}
