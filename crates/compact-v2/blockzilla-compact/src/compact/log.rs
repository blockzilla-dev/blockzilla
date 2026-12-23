use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
#[cfg(feature = "log-parser")]
use blockzilla_log_parser::{
    FailedReason, ParsedLogLine, classify_failed_reason, parse_custom_program_error_reason,
    parse_line, parse_program_log_error_payload,
};
use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};

use blockzilla_primitives::{CompactPubkey, DataId, ProgramId, PubkeyResolver, StrId, StringTable};
#[cfg(feature = "log-parser")]
use blockzilla_primitives::{PubkeyCompactor, decode_pubkey_base58};
use blockzilla_program_logs::{self as program_logs, ProgramLog, system_program};
#[cfg(all(feature = "log-parser", feature = "registry"))]
use blockzilla_registry::KeyIndex;

const CB_PK: &str = "ComputeBudget111111111111111111111111111111";

#[derive(Debug, Serialize, Deserialize, SchemaRead, SchemaWrite)]
pub struct CompactLogStream {
    pub events: Vec<LogEvent>,
    pub strings: StringTable,
    pub data: DataTable,
}

/// Reusable allocation storage for compact log parsing.
///
/// A caller can keep one value per worker, parse one log stream, consume that
/// stream, and then return it with [`Self::recycle`]. The next parse reuses the
/// event, table, and base64-decoding allocations without a lock.
#[derive(Debug)]
pub struct CompactLogReuse {
    events: Vec<LogEvent>,
    string_lengths: Vec<u32>,
    string_bytes: Vec<u8>,
    data_arrays: Vec<DataArray>,
    data_chunk_lengths: Vec<u32>,
    data_bytes: Vec<u8>,
    decode_buf: Vec<u8>,
    max_retained_buffer_bytes: usize,
}

/// Default limit for one retained compact-log buffer.
///
/// The limit applies to each vector, not to the sum of all vectors. This keeps
/// normal transaction allocations hot while a single unusually large log does
/// not stay pinned in every worker slot.
pub const DEFAULT_COMPACT_LOG_MAX_RETAINED_BUFFER_BYTES: usize = 1024 * 1024;

impl Default for CompactLogReuse {
    fn default() -> Self {
        Self::with_max_retained_buffer_bytes(DEFAULT_COMPACT_LOG_MAX_RETAINED_BUFFER_BYTES)
    }
}

impl CompactLogReuse {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_retained_buffer_bytes(max_retained_buffer_bytes: usize) -> Self {
        Self {
            events: Vec::new(),
            string_lengths: Vec::new(),
            string_bytes: Vec::new(),
            data_arrays: Vec::new(),
            data_chunk_lengths: Vec::new(),
            data_bytes: Vec::new(),
            decode_buf: Vec::new(),
            max_retained_buffer_bytes,
        }
    }

    /// Returns an already-consumed output stream to this reuse slot.
    pub fn recycle(&mut self, logs: CompactLogStream) {
        retain_reusable_vec(
            &mut self.events,
            logs.events,
            self.max_retained_buffer_bytes,
        );
        retain_reusable_vec(
            &mut self.string_lengths,
            logs.strings.lengths,
            self.max_retained_buffer_bytes,
        );
        retain_reusable_vec(
            &mut self.string_bytes,
            logs.strings.bytes,
            self.max_retained_buffer_bytes,
        );
        retain_reusable_vec(
            &mut self.data_arrays,
            logs.data.arrays,
            self.max_retained_buffer_bytes,
        );
        retain_reusable_vec(
            &mut self.data_chunk_lengths,
            logs.data.chunk_lengths,
            self.max_retained_buffer_bytes,
        );
        retain_reusable_vec(
            &mut self.data_bytes,
            logs.data.bytes,
            self.max_retained_buffer_bytes,
        );
    }

    /// Total capacity, in bytes, currently retained by this reuse slot.
    pub fn retained_capacity_bytes(&self) -> usize {
        reusable_vec_bytes(&self.events)
            .saturating_add(reusable_vec_bytes(&self.string_lengths))
            .saturating_add(reusable_vec_bytes(&self.string_bytes))
            .saturating_add(reusable_vec_bytes(&self.data_arrays))
            .saturating_add(reusable_vec_bytes(&self.data_chunk_lengths))
            .saturating_add(reusable_vec_bytes(&self.data_bytes))
            .saturating_add(reusable_vec_bytes(&self.decode_buf))
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn take_stream(&mut self, estimated_len: usize) -> CompactLogStream {
        let mut events = std::mem::take(&mut self.events);
        events.clear();
        if events.capacity() < estimated_len {
            events.reserve(estimated_len);
        }

        CompactLogStream {
            events,
            strings: StringTable {
                lengths: std::mem::take(&mut self.string_lengths),
                bytes: std::mem::take(&mut self.string_bytes),
            },
            data: DataTable {
                arrays: std::mem::take(&mut self.data_arrays),
                chunk_lengths: std::mem::take(&mut self.data_chunk_lengths),
                bytes: std::mem::take(&mut self.data_bytes),
            },
        }
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn recycle_decode_buf(&mut self, decode_buf: Vec<u8>) {
        retain_reusable_vec(
            &mut self.decode_buf,
            decode_buf,
            self.max_retained_buffer_bytes,
        );
    }
}

#[inline]
fn reusable_vec_bytes<T>(values: &Vec<T>) -> usize {
    values.capacity().saturating_mul(std::mem::size_of::<T>())
}

#[inline]
fn retain_reusable_vec<T>(slot: &mut Vec<T>, mut values: Vec<T>, max_bytes: usize) {
    values.clear();
    if reusable_vec_bytes(&values) > max_bytes {
        return;
    }
    if values.capacity() > slot.capacity() {
        *slot = values;
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, SchemaRead, SchemaWrite)]
pub struct DataArray {
    pub chunk_count: u32,
}

#[derive(Debug, Default, Serialize, Deserialize, SchemaRead, SchemaWrite)]
pub struct DataTable {
    pub arrays: Vec<DataArray>,
    pub chunk_lengths: Vec<u32>,
    pub bytes: Vec<u8>,
}

impl DataTable {
    #[inline]
    pub fn push_base64_chunks(&mut self, text: &str, scratch: &mut Vec<u8>) -> Option<DataId> {
        let id = self.arrays.len() as DataId;
        let arrays_len = self.arrays.len();
        let chunks_len = self.chunk_lengths.len();
        let bytes_len = self.bytes.len();
        let mut chunk_count = 0u32;

        if !text.is_empty() {
            // Preserve exact whitespace: `write_rendered` joins chunks with a single ASCII `' '`
            // and standard padded base64. Leading/trailing spaces, double spaces, tabs/newlines,
            // or non-canonical base64 must fall back to `Plain` so log rendering is bit-exact.
            if text.starts_with(' ') || text.ends_with(' ') {
                return None;
            }
            let mut reenc = String::new();
            for token in text.split(' ') {
                if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
                    self.arrays.truncate(arrays_len);
                    self.chunk_lengths.truncate(chunks_len);
                    self.bytes.truncate(bytes_len);
                    return None;
                }
                scratch.clear();
                if BASE64.decode_vec(token.as_bytes(), scratch).is_err() {
                    self.arrays.truncate(arrays_len);
                    self.chunk_lengths.truncate(chunks_len);
                    self.bytes.truncate(bytes_len);
                    return None;
                }
                reenc.clear();
                BASE64.encode_string(&*scratch, &mut reenc);
                if reenc != token {
                    self.arrays.truncate(arrays_len);
                    self.chunk_lengths.truncate(chunks_len);
                    self.bytes.truncate(bytes_len);
                    return None;
                }
                self.chunk_lengths.push(scratch.len() as u32);
                self.bytes.extend_from_slice(scratch);
                let Some(next_chunk_count) = chunk_count.checked_add(1) else {
                    self.arrays.truncate(arrays_len);
                    self.chunk_lengths.truncate(chunks_len);
                    self.bytes.truncate(bytes_len);
                    return None;
                };
                chunk_count = next_chunk_count;
            }
        }

        self.arrays.push(DataArray { chunk_count });
        Some(id)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.arrays.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.arrays.is_empty()
    }

    #[inline]
    pub fn try_chunks(&self, id: DataId) -> Option<DataChunks<'_>> {
        let id = id as usize;
        let array = self.arrays.get(id)?;
        let mut first_chunk = 0usize;
        for prev in &self.arrays[..id] {
            first_chunk = first_chunk.checked_add(prev.chunk_count as usize)?;
        }
        let chunk_count = array.chunk_count as usize;
        let chunk_end = first_chunk.checked_add(chunk_count)?;
        let lengths = self.chunk_lengths.get(first_chunk..chunk_end)?;
        let mut byte_offset = 0usize;
        for &len in self.chunk_lengths.get(..first_chunk)? {
            byte_offset = byte_offset.checked_add(len as usize)?;
        }
        let mut total_bytes = 0usize;
        for &len in lengths {
            total_bytes = total_bytes.checked_add(len as usize)?;
        }
        let byte_end = byte_offset.checked_add(total_bytes)?;
        if byte_end > self.bytes.len() {
            return None;
        }
        Some(DataChunks {
            lengths,
            bytes: &self.bytes[byte_offset..byte_end],
            offset: 0,
            next: 0,
        })
    }

    #[inline]
    pub fn chunks(&self, id: DataId) -> DataChunks<'_> {
        let id = id as usize;
        let first_chunk = self
            .arrays
            .iter()
            .take(id)
            .fold(0usize, |offset, array| offset + array.chunk_count as usize);
        let chunk_count = self.arrays[id].chunk_count as usize;
        let byte_offset = self
            .chunk_lengths
            .iter()
            .take(first_chunk)
            .fold(0usize, |offset, len| offset + *len as usize);

        DataChunks {
            lengths: &self.chunk_lengths[first_chunk..first_chunk + chunk_count],
            bytes: &self.bytes[byte_offset..],
            offset: 0,
            next: 0,
        }
    }

    #[inline]
    pub fn write_rendered(&self, id: DataId, out: &mut String) {
        for (index, chunk) in self.chunks(id).enumerate() {
            if index > 0 {
                out.push(' ');
            }
            BASE64.encode_string(chunk, out);
        }
    }

    #[inline]
    pub fn render(&self, id: DataId) -> String {
        let mut out = String::new();
        self.write_rendered(id, &mut out);
        out
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let mut chunk_offset = 0usize;
        for array in &self.arrays {
            chunk_offset = chunk_offset
                .checked_add(array.chunk_count as usize)
                .ok_or("data_table_chunk_count_overflow")?;
        }
        if chunk_offset != self.chunk_lengths.len() {
            return Err("data_table_chunk_count_mismatch");
        }
        let mut byte_offset = 0usize;
        for &len in &self.chunk_lengths {
            byte_offset = byte_offset
                .checked_add(len as usize)
                .ok_or("data_table_byte_length_overflow")?;
        }
        if byte_offset != self.bytes.len() {
            return Err("data_table_byte_length_mismatch");
        }
        Ok(())
    }
}

pub struct DataChunks<'a> {
    lengths: &'a [u32],
    bytes: &'a [u8],
    offset: usize,
    next: usize,
}

impl<'a> Iterator for DataChunks<'a> {
    type Item = &'a [u8];

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let len = *self.lengths.get(self.next)? as usize;
        let start = self.offset;
        let end = start + len;
        self.next += 1;
        self.offset = end;
        Some(&self.bytes[start..end])
    }
}

#[derive(Debug, Serialize, Deserialize, SchemaRead, SchemaWrite)]
pub enum LogEvent {
    /// System program structured logs (system_program.rs)
    System(system_program::SystemProgramLog),

    /// Runtime log collector limit marker: `Log truncated`
    LogTruncated,

    /// Stake program/runtime: `Merging stake accounts`
    StakeMergingAccounts,

    /// BPF upgradeable loader: `Upgraded program <pk>`
    LoaderUpgradedProgram {
        program: ProgramId,
    },

    /// Historical loader log: `Finalized account <pk>`
    LoaderFinalizedAccount {
        account: ProgramId,
    },

    /// Program logs (structured by per-program modules inside program_logs)
    /// `Program log: <msg>`
    ProgramLog(ProgramLog),

    /// `Program log: Error: <msg>`
    ProgramLogError {
        msg: StrId,
    },

    /// `Program <id> log: <msg>`
    ProgramIdLog {
        program: ProgramId,
        log: ProgramLog,
    },

    /// Official program/runtime payload emitted as a raw line without `Program log: `.
    ProgramPlainLog(ProgramLog),

    ProgramAccountNotWritable,
    ProgramIdMismatch,
    ProgramNotUpgradeable,
    ProgramAndProgramDataAccountMismatch,
    ProgramWasExtendedInThisBlockAlready,

    Invoke {
        program: ProgramId,
        depth: u8,
    },

    /// Historical loader/runtime log: `Call BPF program <pk>`
    BpfInvoke {
        program: ProgramId,
    },
    Consumed {
        program: ProgramId,
        used: u32,
        limit: u32,
    },

    /// Historical loader/runtime log: `BPF program consumed <used> of <limit> units`
    BpfConsumed {
        used: u32,
        limit: u32,
    },
    Success {
        program: ProgramId,
    },

    /// Historical loader/runtime log: `BPF program <pk> success`
    BpfSuccess {
        program: ProgramId,
    },

    /// `Program <pk> failed: <reason>`
    Failure {
        program: ProgramId,
        reason: StrId,
    },

    /// Historical loader/runtime log: `BPF program <pk> failed <reason>`
    BpfFailure {
        program: ProgramId,
        reason: StrId,
    },

    /// `Program <pk> failed: custom program error: 0xNN`
    FailureCustomProgramError {
        program: ProgramId,
        code: u32,
    },

    /// Historical loader/runtime log: `BPF program <pk> failed custom program error: 0xNN`
    BpfFailureCustomProgramError {
        program: ProgramId,
        code: u32,
    },

    /// `Program <pk> failed: invalid account data for instruction`
    FailureInvalidAccountData {
        program: ProgramId,
    },

    /// Historical loader/runtime log: `BPF program <pk> failed invalid account data for instruction`
    BpfFailureInvalidAccountData {
        program: ProgramId,
    },

    /// `Program <pk> failed: invalid program argument`
    FailureInvalidProgramArgument {
        program: ProgramId,
    },

    /// Historical loader/runtime log: `BPF program <pk> failed invalid program argument`
    BpfFailureInvalidProgramArgument {
        program: ProgramId,
    },

    FailedToComplete {
        reason: StrId,
    },

    /// Standalone: `custom program error: 0xNN`
    CustomProgramError {
        code: u32,
    },

    /// `Program return: <pk> <b64>`
    /// We keep the base64 payload decoded into byte arrays.
    Return {
        program: ProgramId,
        data: DataId,
    },

    /// `Program data: <b64>`
    /// We keep the base64 payload decoded into byte arrays.
    Data {
        data: DataId,
    },

    Consumption {
        units: u32,
    },
    CbRequestUnits {
        units: u32,
    },

    ProgramNotDeployed {
        program: Option<ProgramId>,
    },

    ProgramNotCached {
        program: Option<ProgramId>,
    },

    /// Runtime says this program is unknown. Keep as string (may not exist in registry).
    UnknownProgram {
        program: StrId,
    },

    /// Runtime says this account is unknown. Keep as string (will often not exist in registry).
    UnknownAccount {
        account: StrId,
    },

    /// Hardcoded runtime verifiers (remove stringly Syscall)
    VerifyEd25519,
    VerifySecp256k1,

    RuntimeWritablePrivilegeEscalated {
        account: ProgramId,
    },
    RuntimeSignerPrivilegeEscalated {
        account: ProgramId,
    },

    RuntimeAccountOwnerBalanceVerificationFailed {
        account: ProgramId,
    },

    /// Runtime context teardown
    CloseContextState,

    Plain {
        text: StrId,
    },
    Unparsed {
        text: StrId,
    },
}

impl CompactLogStream {
    /// Visits every compact public-key reference stored in this log stream.
    ///
    /// Events are visited in stream order. Fields use the deterministic order
    /// of the legacy JSON inspection path so validation keeps the same first
    /// error. The visitor is fallible so callers can validate registry
    /// identifiers without building an intermediate representation.
    #[inline]
    pub fn try_for_each_pubkey<E>(
        &self,
        mut visitor: impl FnMut(CompactPubkey) -> Result<(), E>,
    ) -> Result<(), E> {
        for event in &self.events {
            try_visit_log_event_pubkeys(event, &mut visitor)?;
        }
        Ok(())
    }

    /// Validate `StringTable`, `DataTable`, and every referenced `StrId`/`DataId` in `self.events`
    /// so corrupt records fail closed with an error instead of panicking during rendering.
    pub fn validate_tables(&self) -> Result<(), &'static str> {
        self.strings.validate()?;
        self.data.validate()?;
        let str_len = self.strings.len() as u32;
        let data_len = self.data.len() as u32;
        let mut check_str = |id: StrId| -> Result<(), &'static str> {
            if id < str_len {
                Ok(())
            } else {
                Err("log_event_str_id_out_of_bounds")
            }
        };
        let check_data = |id: DataId| -> Result<(), &'static str> {
            if id < data_len {
                Ok(())
            } else {
                Err("log_event_data_id_out_of_bounds")
            }
        };
        let check_pk_or_str = |v: &system_program::PubkeyOrString,
                               check_str: &mut dyn FnMut(StrId) -> Result<(), &'static str>|
         -> Result<(), &'static str> {
            match v {
                system_program::PubkeyOrString::Pubkey(_) => Ok(()),
                system_program::PubkeyOrString::Text(id) => check_str(*id),
            }
        };
        let check_sys_addr = |a: &system_program::SystemAddress,
                              check_str: &mut dyn FnMut(StrId) -> Result<(), &'static str>|
         -> Result<(), &'static str> {
            match a {
                system_program::SystemAddress::Pubkey(p) => check_pk_or_str(p, check_str),
                system_program::SystemAddress::Debug { address, base } => {
                    check_pk_or_str(address, check_str)?;
                    if let Some(b) = base {
                        check_pk_or_str(b, check_str)?;
                    }
                    Ok(())
                }
            }
        };
        for ev in &self.events {
            match ev {
                LogEvent::ProgramLogError { msg } => check_str(*msg)?,
                LogEvent::ProgramLog(pl)
                | LogEvent::ProgramIdLog { log: pl, .. }
                | LogEvent::ProgramPlainLog(pl) => pl.try_visit_str_ids(&mut check_str)?,
                LogEvent::Failure { reason, .. }
                | LogEvent::BpfFailure { reason, .. }
                | LogEvent::FailedToComplete { reason } => check_str(*reason)?,
                LogEvent::Return { data, .. } | LogEvent::Data { data } => check_data(*data)?,
                LogEvent::UnknownProgram { program } => check_str(*program)?,
                LogEvent::UnknownAccount { account } => check_str(*account)?,
                LogEvent::Plain { text } | LogEvent::Unparsed { text } => check_str(*text)?,
                LogEvent::System(sys) => match sys {
                    system_program::SystemProgramLog::Instruction(_)
                    | system_program::SystemProgramLog::AllocateRequestedTooLarge { .. }
                    | system_program::SystemProgramLog::CreateAccountDataSizeLimitedInInnerInstructions { .. }
                    | system_program::SystemProgramLog::TransferFromMustNotCarryData
                    | system_program::SystemProgramLog::TransferFromMustSign { .. }
                    | system_program::SystemProgramLog::TransferInsufficient { .. }
                    | system_program::SystemProgramLog::AdvanceNonceRecentBlockhashesEmpty
                    | system_program::SystemProgramLog::InitializeNonceRecentBlockhashesEmpty
                    | system_program::SystemProgramLog::NonceInsufficientLamports { .. }
                    | system_program::SystemProgramLog::NonceCanOnlyAdvanceOncePerSlot { .. } => {}
                    system_program::SystemProgramLog::CreateAddressMismatch {
                        derived_addr, ..
                    }
                    | system_program::SystemProgramLog::TransferFromAddressMismatch {
                        derived_addr,
                        ..
                    } => check_pk_or_str(derived_addr, &mut check_str)?,
                    system_program::SystemProgramLog::CreateAccountAlreadyInUse { addr }
                    | system_program::SystemProgramLog::AllocateAlreadyInUse { addr }
                    | system_program::SystemProgramLog::AllocateToMustSign { addr }
                    | system_program::SystemProgramLog::AllocateAccountAlreadyInUse { addr }
                    | system_program::SystemProgramLog::AssignAccountMustSign { addr }
                    | system_program::SystemProgramLog::CreateAccountAccountAlreadyInUse { addr } => {
                        check_sys_addr(addr, &mut check_str)?;
                    }
                    system_program::SystemProgramLog::AuthorizeNonceAccount { msg } => {
                        check_str(*msg)?;
                    }
                    system_program::SystemProgramLog::NonceAccountMustBeWriteable {
                        account, ..
                    }
                    | system_program::SystemProgramLog::NonceAccountMustBeSigner {
                        account, ..
                    }
                    | system_program::SystemProgramLog::NonceAccountMustSign { account, .. }
                    | system_program::SystemProgramLog::NonceAccountStateInvalid {
                        account, ..
                    } => check_pk_or_str(account, &mut check_str)?,
                },
                LogEvent::LogTruncated
                | LogEvent::StakeMergingAccounts
                | LogEvent::LoaderUpgradedProgram { .. }
                | LogEvent::LoaderFinalizedAccount { .. }
                | LogEvent::ProgramAccountNotWritable
                | LogEvent::ProgramIdMismatch
                | LogEvent::ProgramNotUpgradeable
                | LogEvent::ProgramAndProgramDataAccountMismatch
                | LogEvent::ProgramWasExtendedInThisBlockAlready
                | LogEvent::Invoke { .. }
                | LogEvent::BpfInvoke { .. }
                | LogEvent::Consumed { .. }
                | LogEvent::BpfConsumed { .. }
                | LogEvent::Success { .. }
                | LogEvent::BpfSuccess { .. }
                | LogEvent::FailureCustomProgramError { .. }
                | LogEvent::BpfFailureCustomProgramError { .. }
                | LogEvent::FailureInvalidAccountData { .. }
                | LogEvent::BpfFailureInvalidAccountData { .. }
                | LogEvent::FailureInvalidProgramArgument { .. }
                | LogEvent::BpfFailureInvalidProgramArgument { .. }
                | LogEvent::CustomProgramError { .. }
                | LogEvent::Consumption { .. }
                | LogEvent::CbRequestUnits { .. }
                | LogEvent::ProgramNotDeployed { .. }
                | LogEvent::ProgramNotCached { .. }
                | LogEvent::VerifyEd25519
                | LogEvent::VerifySecp256k1
                | LogEvent::RuntimeWritablePrivilegeEscalated { .. }
                | LogEvent::RuntimeSignerPrivilegeEscalated { .. }
                | LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { .. }
                | LogEvent::CloseContextState => {}
            }
        }
        Ok(())
    }

    /// Rewrite every `CompactPubkey` contained in this log stream in place.
    #[inline]
    pub fn try_map_pubkeys_in_place<E>(
        &mut self,
        mut mapper: impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
    ) -> Result<(), E> {
        for event in &mut self.events {
            event.try_map_pubkeys_in_place(&mut mapper)?;
        }
        Ok(())
    }
}

impl LogEvent {
    /// Visit every `CompactPubkey` contained in this single log event.
    #[inline]
    pub fn try_visit_pubkeys<E>(
        &self,
        mut visitor: impl FnMut(CompactPubkey) -> Result<(), E>,
    ) -> Result<(), E> {
        try_visit_log_event_pubkeys(self, &mut visitor)
    }

    /// Rewrite every `CompactPubkey` contained in this single log event in place.
    #[inline]
    pub fn try_map_pubkeys_in_place<E>(
        &mut self,
        mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
    ) -> Result<(), E> {
        try_map_log_event_pubkeys_mut(self, mapper)
    }
}

#[inline]
fn try_visit_log_event_pubkeys<E>(
    event: &LogEvent,
    visitor: &mut impl FnMut(CompactPubkey) -> Result<(), E>,
) -> Result<(), E> {
    match event {
        LogEvent::System(log) => try_visit_system_program_log_pubkeys(log, visitor),
        LogEvent::LoaderUpgradedProgram { program }
        | LogEvent::Invoke { program, depth: _ }
        | LogEvent::BpfInvoke { program }
        | LogEvent::Consumed {
            program,
            used: _,
            limit: _,
        }
        | LogEvent::Success { program }
        | LogEvent::BpfSuccess { program }
        | LogEvent::Failure { program, reason: _ }
        | LogEvent::BpfFailure { program, reason: _ }
        | LogEvent::FailureCustomProgramError { program, code: _ }
        | LogEvent::BpfFailureCustomProgramError { program, code: _ }
        | LogEvent::FailureInvalidAccountData { program }
        | LogEvent::BpfFailureInvalidAccountData { program }
        | LogEvent::FailureInvalidProgramArgument { program }
        | LogEvent::BpfFailureInvalidProgramArgument { program }
        | LogEvent::Return { program, data: _ } => visitor(*program),
        LogEvent::LoaderFinalizedAccount { account }
        | LogEvent::RuntimeWritablePrivilegeEscalated { account }
        | LogEvent::RuntimeSignerPrivilegeEscalated { account }
        | LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => visitor(*account),
        LogEvent::ProgramLog(log) | LogEvent::ProgramPlainLog(log) => {
            try_visit_program_log_pubkeys(log, visitor)
        }
        LogEvent::ProgramIdLog { program, log } => {
            try_visit_program_log_pubkeys(log, visitor)?;
            visitor(*program)
        }
        LogEvent::ProgramNotDeployed { program } | LogEvent::ProgramNotCached { program } => {
            if let Some(program) = program {
                visitor(*program)?;
            }
            Ok(())
        }
        LogEvent::LogTruncated
        | LogEvent::StakeMergingAccounts
        | LogEvent::ProgramLogError { msg: _ }
        | LogEvent::ProgramAccountNotWritable
        | LogEvent::ProgramIdMismatch
        | LogEvent::ProgramNotUpgradeable
        | LogEvent::ProgramAndProgramDataAccountMismatch
        | LogEvent::ProgramWasExtendedInThisBlockAlready
        | LogEvent::BpfConsumed { used: _, limit: _ }
        | LogEvent::FailedToComplete { reason: _ }
        | LogEvent::CustomProgramError { code: _ }
        | LogEvent::Data { data: _ }
        | LogEvent::Consumption { units: _ }
        | LogEvent::CbRequestUnits { units: _ }
        | LogEvent::UnknownProgram { program: _ }
        | LogEvent::UnknownAccount { account: _ }
        | LogEvent::VerifyEd25519
        | LogEvent::VerifySecp256k1
        | LogEvent::CloseContextState
        | LogEvent::Plain { text: _ }
        | LogEvent::Unparsed { text: _ } => Ok(()),
    }
}

#[inline]
fn try_visit_program_log_pubkeys<E>(
    log: &ProgramLog,
    visitor: &mut impl FnMut(CompactPubkey) -> Result<(), E>,
) -> Result<(), E> {
    match log {
        ProgramLog::Token2022(log) => try_visit_token_2022_log_pubkeys(log, visitor),
        ProgramLog::Empty
        | ProgramLog::Token(_)
        | ProgramLog::Ata(_)
        | ProgramLog::AddressLookupTable(_)
        | ProgramLog::LoaderV3(_)
        | ProgramLog::LoaderV4(_)
        | ProgramLog::Memo(_)
        | ProgramLog::Record(_)
        | ProgramLog::TransferHook(_)
        | ProgramLog::AccountCompression(_)
        | ProgramLog::Stake(_)
        | ProgramLog::ZkElgamalProof(_)
        | ProgramLog::AnchorInstruction { name: _ }
        | ProgramLog::AnchorErrorOccurred {
            code: _,
            number: _,
            msg: _,
        }
        | ProgramLog::AnchorErrorThrown {
            file: _,
            line: _,
            code: _,
            number: _,
            msg: _,
        }
        | ProgramLog::Unknown(_) => Ok(()),
        #[cfg(feature = "known-program-logs")]
        ProgramLog::Known(_) => Ok(()),
    }
}

#[inline]
fn try_visit_token_2022_log_pubkeys<E>(
    log: &program_logs::token_2022::Token2022Log,
    visitor: &mut impl FnMut(CompactPubkey) -> Result<(), E>,
) -> Result<(), E> {
    use program_logs::token_2022::Token2022Log;

    match log {
        Token2022Log::ErrorHarvestingFrom {
            account_key,
            error: _,
        }
        | Token2022Log::ErrorHarvestingFrom2 {
            account_key,
            error: _,
        }
        | Token2022Log::ErrorHarvestingFrom3 {
            account_key,
            error: _,
        }
        | Token2022Log::ErrorHarvestingFrom4 {
            account_key,
            error: _,
        } => visitor(*account_key),
        Token2022Log::Error(_)
        | Token2022Log::Static(_)
        | Token2022Log::CalculatedFee {
            calculated_fee: _,
            fee: _,
        }
        | Token2022Log::AccountNeedsResizePlusBytesDebug { bytes: _ }
        | Token2022Log::AccountNeedsResizePlusBytesDebug2 { bytes: _ } => Ok(()),
    }
}

#[inline]
fn try_visit_system_program_log_pubkeys<E>(
    log: &system_program::SystemProgramLog,
    visitor: &mut impl FnMut(CompactPubkey) -> Result<(), E>,
) -> Result<(), E> {
    use system_program::SystemProgramLog;

    match log {
        SystemProgramLog::CreateAddressMismatch {
            provided_addr,
            derived_addr,
        }
        | SystemProgramLog::TransferFromAddressMismatch {
            provided_addr,
            derived_addr,
        } => {
            try_visit_pubkey_or_string(*derived_addr, visitor)?;
            visitor(*provided_addr)
        }
        SystemProgramLog::CreateAccountAlreadyInUse { addr }
        | SystemProgramLog::AllocateAlreadyInUse { addr }
        | SystemProgramLog::AllocateToMustSign { addr }
        | SystemProgramLog::AllocateAccountAlreadyInUse { addr }
        | SystemProgramLog::AssignAccountMustSign { addr }
        | SystemProgramLog::CreateAccountAccountAlreadyInUse { addr } => {
            try_visit_system_address(*addr, visitor)
        }
        SystemProgramLog::TransferFromMustSign { from } => visitor(*from),
        SystemProgramLog::NonceAccountMustBeWriteable { action: _, account }
        | SystemProgramLog::NonceAccountMustBeSigner { action: _, account }
        | SystemProgramLog::NonceAccountMustSign { action: _, account }
        | SystemProgramLog::NonceAccountStateInvalid { action: _, account } => {
            try_visit_pubkey_or_string(*account, visitor)
        }
        SystemProgramLog::Instruction(_)
        | SystemProgramLog::AllocateRequestedTooLarge {
            requested: _,
            max_allowed: _,
        }
        | SystemProgramLog::CreateAccountDataSizeLimitedInInnerInstructions { limit: _ }
        | SystemProgramLog::TransferFromMustNotCarryData
        | SystemProgramLog::TransferInsufficient { have: _, need: _ }
        | SystemProgramLog::AdvanceNonceRecentBlockhashesEmpty
        | SystemProgramLog::InitializeNonceRecentBlockhashesEmpty
        | SystemProgramLog::AuthorizeNonceAccount { msg: _ }
        | SystemProgramLog::NonceInsufficientLamports {
            action: _,
            have: _,
            need: _,
        }
        | SystemProgramLog::NonceCanOnlyAdvanceOncePerSlot { action: _ } => Ok(()),
    }
}

#[inline]
fn try_visit_system_address<E>(
    address: system_program::SystemAddress,
    visitor: &mut impl FnMut(CompactPubkey) -> Result<(), E>,
) -> Result<(), E> {
    match address {
        system_program::SystemAddress::Pubkey(pubkey) => {
            try_visit_pubkey_or_string(pubkey, visitor)
        }
        system_program::SystemAddress::Debug { address, base } => {
            try_visit_pubkey_or_string(address, visitor)?;
            if let Some(base) = base {
                try_visit_pubkey_or_string(base, visitor)?;
            }
            Ok(())
        }
    }
}

#[inline]
fn try_visit_pubkey_or_string<E>(
    pubkey: system_program::PubkeyOrString,
    visitor: &mut impl FnMut(CompactPubkey) -> Result<(), E>,
) -> Result<(), E> {
    match pubkey {
        system_program::PubkeyOrString::Pubkey(pubkey) => visitor(pubkey),
        system_program::PubkeyOrString::Text(_) => Ok(()),
    }
}

#[inline]
fn try_map_log_event_pubkeys_mut<E>(
    event: &mut LogEvent,
    mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
) -> Result<(), E> {
    match event {
        LogEvent::System(log) => try_map_system_program_log_pubkeys_mut(log, mapper),
        LogEvent::LoaderUpgradedProgram { program }
        | LogEvent::Invoke { program, depth: _ }
        | LogEvent::BpfInvoke { program }
        | LogEvent::Consumed {
            program,
            used: _,
            limit: _,
        }
        | LogEvent::Success { program }
        | LogEvent::BpfSuccess { program }
        | LogEvent::Failure { program, reason: _ }
        | LogEvent::BpfFailure { program, reason: _ }
        | LogEvent::FailureCustomProgramError { program, code: _ }
        | LogEvent::BpfFailureCustomProgramError { program, code: _ }
        | LogEvent::FailureInvalidAccountData { program }
        | LogEvent::BpfFailureInvalidAccountData { program }
        | LogEvent::FailureInvalidProgramArgument { program }
        | LogEvent::BpfFailureInvalidProgramArgument { program }
        | LogEvent::Return { program, data: _ } => {
            *program = mapper(*program)?;
            Ok(())
        }
        LogEvent::LoaderFinalizedAccount { account }
        | LogEvent::RuntimeWritablePrivilegeEscalated { account }
        | LogEvent::RuntimeSignerPrivilegeEscalated { account }
        | LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => {
            *account = mapper(*account)?;
            Ok(())
        }
        LogEvent::ProgramLog(log) | LogEvent::ProgramPlainLog(log) => {
            try_map_program_log_pubkeys_mut(log, mapper)
        }
        LogEvent::ProgramIdLog { program, log } => {
            try_map_program_log_pubkeys_mut(log, mapper)?;
            *program = mapper(*program)?;
            Ok(())
        }
        LogEvent::ProgramNotDeployed { program } | LogEvent::ProgramNotCached { program } => {
            if let Some(program) = program {
                *program = mapper(*program)?;
            }
            Ok(())
        }
        LogEvent::LogTruncated
        | LogEvent::StakeMergingAccounts
        | LogEvent::ProgramLogError { msg: _ }
        | LogEvent::ProgramAccountNotWritable
        | LogEvent::ProgramIdMismatch
        | LogEvent::ProgramNotUpgradeable
        | LogEvent::ProgramAndProgramDataAccountMismatch
        | LogEvent::ProgramWasExtendedInThisBlockAlready
        | LogEvent::BpfConsumed { used: _, limit: _ }
        | LogEvent::FailedToComplete { reason: _ }
        | LogEvent::CustomProgramError { code: _ }
        | LogEvent::Data { data: _ }
        | LogEvent::Consumption { units: _ }
        | LogEvent::CbRequestUnits { units: _ }
        | LogEvent::UnknownProgram { program: _ }
        | LogEvent::UnknownAccount { account: _ }
        | LogEvent::VerifyEd25519
        | LogEvent::VerifySecp256k1
        | LogEvent::CloseContextState
        | LogEvent::Plain { text: _ }
        | LogEvent::Unparsed { text: _ } => Ok(()),
    }
}

#[inline]
fn try_map_program_log_pubkeys_mut<E>(
    log: &mut ProgramLog,
    mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
) -> Result<(), E> {
    match log {
        ProgramLog::Token2022(log) => try_map_token_2022_log_pubkeys_mut(log, mapper),
        ProgramLog::Empty
        | ProgramLog::Token(_)
        | ProgramLog::Ata(_)
        | ProgramLog::AddressLookupTable(_)
        | ProgramLog::LoaderV3(_)
        | ProgramLog::LoaderV4(_)
        | ProgramLog::Memo(_)
        | ProgramLog::Record(_)
        | ProgramLog::TransferHook(_)
        | ProgramLog::AccountCompression(_)
        | ProgramLog::Stake(_)
        | ProgramLog::ZkElgamalProof(_)
        | ProgramLog::AnchorInstruction { name: _ }
        | ProgramLog::AnchorErrorOccurred {
            code: _,
            number: _,
            msg: _,
        }
        | ProgramLog::AnchorErrorThrown {
            file: _,
            line: _,
            code: _,
            number: _,
            msg: _,
        }
        | ProgramLog::Unknown(_) => Ok(()),
        #[cfg(feature = "known-program-logs")]
        ProgramLog::Known(_) => Ok(()),
    }
}

#[inline]
fn try_map_token_2022_log_pubkeys_mut<E>(
    log: &mut program_logs::token_2022::Token2022Log,
    mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
) -> Result<(), E> {
    use program_logs::token_2022::Token2022Log;

    match log {
        Token2022Log::ErrorHarvestingFrom {
            account_key,
            error: _,
        }
        | Token2022Log::ErrorHarvestingFrom2 {
            account_key,
            error: _,
        }
        | Token2022Log::ErrorHarvestingFrom3 {
            account_key,
            error: _,
        }
        | Token2022Log::ErrorHarvestingFrom4 {
            account_key,
            error: _,
        } => {
            *account_key = mapper(*account_key)?;
            Ok(())
        }
        Token2022Log::Error(_)
        | Token2022Log::Static(_)
        | Token2022Log::CalculatedFee {
            calculated_fee: _,
            fee: _,
        }
        | Token2022Log::AccountNeedsResizePlusBytesDebug { bytes: _ }
        | Token2022Log::AccountNeedsResizePlusBytesDebug2 { bytes: _ } => Ok(()),
    }
}

#[inline]
fn try_map_system_program_log_pubkeys_mut<E>(
    log: &mut system_program::SystemProgramLog,
    mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
) -> Result<(), E> {
    use system_program::SystemProgramLog;

    match log {
        SystemProgramLog::CreateAddressMismatch {
            provided_addr,
            derived_addr,
        }
        | SystemProgramLog::TransferFromAddressMismatch {
            provided_addr,
            derived_addr,
        } => {
            try_map_pubkey_or_string_mut(derived_addr, mapper)?;
            *provided_addr = mapper(*provided_addr)?;
            Ok(())
        }
        SystemProgramLog::CreateAccountAlreadyInUse { addr }
        | SystemProgramLog::AllocateAlreadyInUse { addr }
        | SystemProgramLog::AllocateToMustSign { addr }
        | SystemProgramLog::AllocateAccountAlreadyInUse { addr }
        | SystemProgramLog::AssignAccountMustSign { addr }
        | SystemProgramLog::CreateAccountAccountAlreadyInUse { addr } => {
            try_map_system_address_mut(addr, mapper)
        }
        SystemProgramLog::TransferFromMustSign { from } => {
            *from = mapper(*from)?;
            Ok(())
        }
        SystemProgramLog::NonceAccountMustBeWriteable { action: _, account }
        | SystemProgramLog::NonceAccountMustBeSigner { action: _, account }
        | SystemProgramLog::NonceAccountMustSign { action: _, account }
        | SystemProgramLog::NonceAccountStateInvalid { action: _, account } => {
            try_map_pubkey_or_string_mut(account, mapper)
        }
        SystemProgramLog::Instruction(_)
        | SystemProgramLog::AllocateRequestedTooLarge {
            requested: _,
            max_allowed: _,
        }
        | SystemProgramLog::CreateAccountDataSizeLimitedInInnerInstructions { limit: _ }
        | SystemProgramLog::TransferFromMustNotCarryData
        | SystemProgramLog::TransferInsufficient { have: _, need: _ }
        | SystemProgramLog::AdvanceNonceRecentBlockhashesEmpty
        | SystemProgramLog::InitializeNonceRecentBlockhashesEmpty
        | SystemProgramLog::AuthorizeNonceAccount { msg: _ }
        | SystemProgramLog::NonceInsufficientLamports {
            action: _,
            have: _,
            need: _,
        }
        | SystemProgramLog::NonceCanOnlyAdvanceOncePerSlot { action: _ } => Ok(()),
    }
}

#[inline]
fn try_map_system_address_mut<E>(
    address: &mut system_program::SystemAddress,
    mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
) -> Result<(), E> {
    match address {
        system_program::SystemAddress::Pubkey(pubkey) => {
            try_map_pubkey_or_string_mut(pubkey, mapper)
        }
        system_program::SystemAddress::Debug { address, base } => {
            try_map_pubkey_or_string_mut(address, mapper)?;
            if let Some(base) = base {
                try_map_pubkey_or_string_mut(base, mapper)?;
            }
            Ok(())
        }
    }
}

#[inline]
fn try_map_pubkey_or_string_mut<E>(
    pubkey: &mut system_program::PubkeyOrString,
    mapper: &mut impl FnMut(CompactPubkey) -> Result<CompactPubkey, E>,
) -> Result<(), E> {
    match pubkey {
        system_program::PubkeyOrString::Pubkey(pubkey) => {
            *pubkey = mapper(*pubkey)?;
            Ok(())
        }
        system_program::PubkeyOrString::Text(_) => Ok(()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactLogParseCount {
    pub label: String,
    pub count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompactLogParseStatsReport {
    pub lines: u64,
    pub empty_lines: u64,
    pub system_candidate_lines: u64,
    pub system_parsed_lines: u64,
    pub program_log_known: u64,
    pub program_log_unknown: u64,
    pub program_plain_log_known: u64,
    pub program_plain_log_unknown: u64,
    pub pubkey_cache_hits: u64,
    pub pubkey_cache_misses: u64,
    pub pubkey_cache_max_entries: usize,
    pub shape_counts: Vec<CompactLogParseCount>,
    pub program_counts: Vec<CompactLogParseCount>,
    pub program_log_program_counts: Vec<CompactLogParseCount>,
    pub program_log_variant_counts: Vec<CompactLogParseCount>,
}

#[derive(Debug, Clone, Default)]
pub struct CompactLogParseStats {
    pub lines: u64,
    pub empty_lines: u64,
    pub system_candidate_lines: u64,
    pub system_parsed_lines: u64,
    pub program_log_known: u64,
    pub program_log_unknown: u64,
    pub program_plain_log_known: u64,
    pub program_plain_log_unknown: u64,
    pub pubkey_cache_hits: u64,
    pub pubkey_cache_misses: u64,
    pub pubkey_cache_max_entries: usize,
    shape_counts: BTreeMap<&'static str, u64>,
    program_counts: BTreeMap<String, u64>,
    program_log_program_counts: BTreeMap<String, u64>,
    program_log_variant_counts: BTreeMap<&'static str, u64>,
}

impl CompactLogParseStats {
    #[cfg(feature = "log-parser")]
    #[inline]
    fn increment_shape(&mut self, label: &'static str) {
        increment_count(&mut self.shape_counts, label);
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn increment_program(&mut self, program: &str) {
        increment_count(&mut self.program_counts, program.to_owned());
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn increment_program_log_program(&mut self, program: &str) {
        increment_count(&mut self.program_log_program_counts, program.to_owned());
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn increment_program_log_variant(&mut self, label: &'static str) {
        increment_count(&mut self.program_log_variant_counts, label);
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn record_program_log(&mut self, program: Option<&str>, log: &ProgramLog) {
        if let Some(program) = program {
            self.increment_program_log_program(program);
        }
        self.increment_program_log_variant(program_log_variant_label(log));
        if matches!(log, ProgramLog::Unknown(_)) {
            self.program_log_unknown = self.program_log_unknown.saturating_add(1);
        } else {
            self.program_log_known = self.program_log_known.saturating_add(1);
        }
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn record_program_plain_log(&mut self, log: &ProgramLog) {
        self.increment_program_log_variant(program_log_variant_label(log));
        if matches!(log, ProgramLog::Unknown(_)) {
            self.program_plain_log_unknown = self.program_plain_log_unknown.saturating_add(1);
        } else {
            self.program_plain_log_known = self.program_plain_log_known.saturating_add(1);
        }
    }

    #[cfg(feature = "log-parser")]
    #[inline]
    fn record_pubkey_cache(&mut self, cache: &LogPubkeyCache<'_>) {
        self.pubkey_cache_hits = self.pubkey_cache_hits.saturating_add(cache.hits);
        self.pubkey_cache_misses = self.pubkey_cache_misses.saturating_add(cache.misses);
        self.pubkey_cache_max_entries = self.pubkey_cache_max_entries.max(cache.max_entries);
    }

    pub fn report(&self, limit: usize) -> CompactLogParseStatsReport {
        CompactLogParseStatsReport {
            lines: self.lines,
            empty_lines: self.empty_lines,
            system_candidate_lines: self.system_candidate_lines,
            system_parsed_lines: self.system_parsed_lines,
            program_log_known: self.program_log_known,
            program_log_unknown: self.program_log_unknown,
            program_plain_log_known: self.program_plain_log_known,
            program_plain_log_unknown: self.program_plain_log_unknown,
            pubkey_cache_hits: self.pubkey_cache_hits,
            pubkey_cache_misses: self.pubkey_cache_misses,
            pubkey_cache_max_entries: self.pubkey_cache_max_entries,
            shape_counts: top_counts(&self.shape_counts, limit),
            program_counts: top_counts(&self.program_counts, limit),
            program_log_program_counts: top_counts(&self.program_log_program_counts, limit),
            program_log_variant_counts: top_counts(&self.program_log_variant_counts, limit),
        }
    }
}

#[cfg(feature = "log-parser")]
#[inline]
fn increment_count<K>(counts: &mut BTreeMap<K, u64>, key: K)
where
    K: Ord,
{
    let entry = counts.entry(key).or_insert(0);
    *entry = entry.saturating_add(1);
}

fn top_counts<K>(counts: &BTreeMap<K, u64>, limit: usize) -> Vec<CompactLogParseCount>
where
    K: Ord + ToString,
{
    let mut values = counts
        .iter()
        .map(|(label, count)| CompactLogParseCount {
            label: label.to_string(),
            count: *count,
        })
        .collect::<Vec<_>>();
    values.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.label.cmp(&b.label)));
    values.truncate(limit);
    values
}

#[cfg(feature = "log-parser")]
const LOG_PUBKEY_CACHE_MAX: usize = 64;

#[cfg(feature = "log-parser")]
#[derive(Debug, Default)]
struct LogPubkeyCache<'a> {
    entries: heapless::Vec<(&'a str, Option<CompactPubkey>), LOG_PUBKEY_CACHE_MAX>,
    hits: u64,
    misses: u64,
    max_entries: usize,
}

#[cfg(feature = "log-parser")]
impl<'a> LogPubkeyCache<'a> {
    #[inline]
    fn compact<C: PubkeyCompactor>(&mut self, index: &C, key: &'a str) -> Option<CompactPubkey> {
        if let Some((_, value)) = self.entries.iter().find(|(cached, _)| *cached == key) {
            self.hits = self.hits.saturating_add(1);
            return *value;
        }

        let value = index.compact_str(key);
        self.misses = self.misses.saturating_add(1);
        if self.entries.len() < LOG_PUBKEY_CACHE_MAX {
            self.entries
                .push((key, value))
                .expect("cache length checked against fixed capacity");
            self.max_entries = self.max_entries.max(self.entries.len());
        }
        value
    }
}

#[cfg(feature = "log-parser")]
const PROGRAM_STACK_INLINE: usize = 16;

/// Keeps the normal Solana invocation stack on the thread stack. The spill
/// vector preserves the old unlimited behavior for malformed or synthetic
/// logs with more nesting.
#[cfg(feature = "log-parser")]
#[derive(Debug, Default)]
struct ProgramStack<'a> {
    inline: heapless::Vec<&'a str, PROGRAM_STACK_INLINE>,
    overflow: Vec<&'a str>,
}

#[cfg(feature = "log-parser")]
impl<'a> ProgramStack<'a> {
    #[inline]
    fn last(&self) -> Option<&&'a str> {
        self.overflow.last().or_else(|| self.inline.last())
    }

    #[inline]
    fn push(&mut self, program: &'a str) {
        if self.overflow.is_empty() && self.inline.len() < PROGRAM_STACK_INLINE {
            self.inline
                .push(program)
                .expect("inline program stack length checked");
        } else {
            self.overflow.push(program);
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<&'a str> {
        self.overflow.pop().or_else(|| self.inline.pop())
    }

    #[inline]
    fn clear(&mut self) {
        self.inline.clear();
        self.overflow.clear();
    }

    #[inline]
    fn rposition(&self, program: &str) -> Option<usize> {
        self.overflow
            .iter()
            .rposition(|active| *active == program)
            .map(|position| self.inline.len() + position)
            .or_else(|| self.inline.iter().rposition(|active| *active == program))
    }

    #[inline]
    fn truncate(&mut self, len: usize) {
        if len <= self.inline.len() {
            self.inline.truncate(len);
            self.overflow.clear();
        } else {
            self.overflow.truncate(len - self.inline.len());
        }
    }
}

#[inline]
pub fn strip_trailing_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s).trim()
}

#[cfg(feature = "log-parser")]
#[inline]
fn could_be_system_program_log(line: &str) -> bool {
    let line = match line.as_bytes().first().copied() {
        Some(b' ' | b'\t' | b'\n' | b'\r') => line.trim_start(),
        _ => line,
    };
    match line.as_bytes().first().copied() {
        Some(b'A') => {
            line.starts_with("Advance nonce account: ")
                || line.starts_with("Allocate: ")
                || line.starts_with("Assign: ")
                || line.starts_with("Authorize nonce account: ")
        }
        Some(b'C') => line.starts_with("Create: ") || line.starts_with("Create Account: "),
        Some(b'I') => {
            line.starts_with("Initialize nonce account: ") || line.starts_with("Instruction: ")
        }
        Some(b'S') => line.starts_with("SystemProgram::"),
        Some(b'T') => line.starts_with("Transfer: "),
        Some(b'W') => line.starts_with("Withdraw nonce account: "),
        _ => false,
    }
}

#[inline]
fn pid_to_pubkey<R: PubkeyResolver + ?Sized>(resolver: &R, pid: ProgramId) -> String {
    pid.to_base58(resolver)
        .unwrap_or_else(|| panic!("log.rs: ProgramId cannot be resolved: pid={pid:?}"))
}

#[cfg(all(feature = "log-parser", feature = "registry"))]
pub fn parse_logs(lines: &[String], index: &KeyIndex) -> CompactLogStream {
    parse_logs_with_compactor(lines, index)
}

#[cfg(feature = "log-parser")]
pub fn parse_logs_with_compactor<C: PubkeyCompactor>(
    lines: &[String],
    index: &C,
) -> CompactLogStream {
    let mut reuse = CompactLogReuse::new();
    parse_logs_with_compactor_reusing(lines, index, &mut reuse)
}

#[cfg(feature = "log-parser")]
pub fn parse_logs_with_compactor_and_stats<C: PubkeyCompactor>(
    lines: &[String],
    index: &C,
    stats: &mut CompactLogParseStats,
) -> CompactLogStream {
    let mut reuse = CompactLogReuse::new();
    parse_logs_with_compactor_and_stats_reusing(lines, index, stats, &mut reuse)
}

#[cfg(feature = "log-parser")]
pub fn parse_logs_with_compactor_reusing<C: PubkeyCompactor>(
    lines: &[String],
    index: &C,
    reuse: &mut CompactLogReuse,
) -> CompactLogStream {
    parse_log_iter_with_compactor_reusing(
        lines.iter().map(String::as_str),
        lines.len(),
        index,
        None,
        reuse,
    )
}

#[cfg(feature = "log-parser")]
pub fn parse_logs_with_compactor_and_stats_reusing<C: PubkeyCompactor>(
    lines: &[String],
    index: &C,
    stats: &mut CompactLogParseStats,
    reuse: &mut CompactLogReuse,
) -> CompactLogStream {
    parse_log_iter_with_compactor_reusing(
        lines.iter().map(String::as_str),
        lines.len(),
        index,
        Some(stats),
        reuse,
    )
}

#[cfg(feature = "log-parser")]
pub fn parse_log_strs_with_compactor<C: PubkeyCompactor>(
    lines: &[&str],
    index: &C,
) -> CompactLogStream {
    let mut reuse = CompactLogReuse::new();
    parse_log_strs_with_compactor_reusing(lines, index, &mut reuse)
}

#[cfg(feature = "log-parser")]
pub fn parse_log_strs_with_compactor_and_stats<C: PubkeyCompactor>(
    lines: &[&str],
    index: &C,
    stats: &mut CompactLogParseStats,
) -> CompactLogStream {
    let mut reuse = CompactLogReuse::new();
    parse_log_strs_with_compactor_and_stats_reusing(lines, index, stats, &mut reuse)
}

#[cfg(feature = "log-parser")]
pub fn parse_log_strs_with_compactor_reusing<C: PubkeyCompactor>(
    lines: &[&str],
    index: &C,
    reuse: &mut CompactLogReuse,
) -> CompactLogStream {
    parse_log_iter_with_compactor_reusing(lines.iter().copied(), lines.len(), index, None, reuse)
}

#[cfg(feature = "log-parser")]
pub fn parse_log_strs_with_compactor_and_stats_reusing<C: PubkeyCompactor>(
    lines: &[&str],
    index: &C,
    stats: &mut CompactLogParseStats,
    reuse: &mut CompactLogReuse,
) -> CompactLogStream {
    parse_log_iter_with_compactor_reusing(
        lines.iter().copied(),
        lines.len(),
        index,
        Some(stats),
        reuse,
    )
}

#[cfg(feature = "log-parser")]
#[inline]
fn has_edge_whitespace(s: &str) -> bool {
    s.trim() != s
}

#[cfg(feature = "log-parser")]
#[inline]
fn has_trailing_whitespace(s: &str) -> bool {
    s.trim_end() != s
}

#[cfg(feature = "log-parser")]
pub(crate) fn parse_log_iter_with_compactor_reusing<'a, I, C>(
    lines: I,
    estimated_len: usize,
    index: &C,
    mut stats: Option<&mut CompactLogParseStats>,
    reuse: &mut CompactLogReuse,
) -> CompactLogStream
where
    I: IntoIterator<Item = &'a str>,
    C: PubkeyCompactor,
{
    let CompactLogStream {
        mut events,
        strings: mut st,
        data: mut dt,
    } = reuse.take_stream(estimated_len);
    let mut decode_buf = std::mem::take(&mut reuse.decode_buf);
    let mut program_stack = ProgramStack::default();
    let mut pubkey_cache = LogPubkeyCache::default();

    let cb_pid = index.compact_str(CB_PK);

    for line in lines {
        if let Some(stats) = stats.as_deref_mut() {
            stats.lines = stats.lines.saturating_add(1);
        }

        if line.is_empty() {
            if let Some(stats) = stats.as_deref_mut() {
                stats.empty_lines = stats.empty_lines.saturating_add(1);
            }
            events.push(LogEvent::Plain { text: st.push("") });
            continue;
        }

        let trailing_ws = has_trailing_whitespace(line);

        // 1) First, let the SystemProgramLog try to parse any "system program-ish" lines.
        // Skip structured SystemProgramLog parsing when edge whitespace is present because
        // `SystemProgramLog::parse` trims its input and would drop that whitespace.
        if !has_edge_whitespace(line) && could_be_system_program_log(line) {
            if let Some(stats) = stats.as_deref_mut() {
                stats.system_candidate_lines = stats.system_candidate_lines.saturating_add(1);
            }
            if let Some(sys) = system_program::SystemProgramLog::parse(line, index, &mut st) {
                if let Some(stats) = stats.as_deref_mut() {
                    stats.system_parsed_lines = stats.system_parsed_lines.saturating_add(1);
                    stats.increment_shape("System");
                }
                events.push(LogEvent::System(sys));
                continue;
            }
        }

        let parsed = parse_line(line);
        if let Some(stats) = stats.as_deref_mut() {
            stats.increment_shape(parsed_log_line_label(parsed));
            if let Some(program) = parsed_log_primary_program(parsed, program_stack.last().copied())
            {
                stats.increment_program(program);
            }
        }

        if trailing_ws
            && !matches!(
                parsed,
                ParsedLogLine::ProgramLog { .. }
                    | ParsedLogLine::ProgramIdLog { .. }
                    | ParsedLogLine::FailedToComplete { .. }
                    | ParsedLogLine::Failure { .. }
                    | ParsedLogLine::Plain { .. }
                    | ParsedLogLine::UnparsedProgram
            )
        {
            events.push(LogEvent::Unparsed {
                text: st.push(line),
            });
            continue;
        }

        match parsed {
            ParsedLogLine::CustomProgramError { code } => {
                events.push(LogEvent::CustomProgramError { code });
            }
            ParsedLogLine::FailedToComplete { reason } => {
                events.push(LogEvent::FailedToComplete {
                    reason: st.push(reason),
                });
            }
            ParsedLogLine::UnknownProgram { program } => {
                if decode_pubkey_base58(program).is_some() {
                    events.push(LogEvent::UnknownProgram {
                        program: st.push(program),
                    });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::UnknownAccount { account } => {
                if decode_pubkey_base58(account).is_some() {
                    events.push(LogEvent::UnknownAccount {
                        account: st.push(account),
                    });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::LogTruncated => events.push(LogEvent::LogTruncated),
            ParsedLogLine::VerifyEd25519 => events.push(LogEvent::VerifyEd25519),
            ParsedLogLine::VerifySecp256k1 => events.push(LogEvent::VerifySecp256k1),
            ParsedLogLine::CloseContextState => events.push(LogEvent::CloseContextState),
            ParsedLogLine::ProgramAccountNotWritable => {
                events.push(LogEvent::ProgramAccountNotWritable);
            }
            ParsedLogLine::ProgramIdMismatch => events.push(LogEvent::ProgramIdMismatch),
            ParsedLogLine::ProgramNotUpgradeable => events.push(LogEvent::ProgramNotUpgradeable),
            ParsedLogLine::ProgramAndProgramDataAccountMismatch => {
                events.push(LogEvent::ProgramAndProgramDataAccountMismatch);
            }
            ParsedLogLine::ProgramWasExtendedInThisBlockAlready => {
                events.push(LogEvent::ProgramWasExtendedInThisBlockAlready);
            }
            ParsedLogLine::StakeMergingAccounts => events.push(LogEvent::StakeMergingAccounts),
            ParsedLogLine::LoaderUpgradedProgram { program: pk_txt } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::LoaderUpgradedProgram { program });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::LoaderFinalizedAccount { account: pk_txt } => {
                if let Some(account) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::LoaderFinalizedAccount { account });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::RuntimeWritablePrivilegeEscalated { account: pk_txt } => {
                if let Some(account) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::RuntimeWritablePrivilegeEscalated { account });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::RuntimeSignerPrivilegeEscalated { account: pk_txt } => {
                if let Some(account) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::RuntimeSignerPrivilegeEscalated { account });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::RuntimeAccountOwnerBalanceVerificationFailed { account: pk_txt } => {
                if let Some(account) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::SystemTransferFromMustNotCarryData => {
                events.push(LogEvent::System(
                    system_program::SystemProgramLog::TransferFromMustNotCarryData,
                ));
            }
            ParsedLogLine::SystemCreateAccountDataSizeLimited { limit } => {
                events.push(LogEvent::System(
                    system_program::SystemProgramLog::CreateAccountDataSizeLimitedInInnerInstructions {
                        limit,
                    },
                ));
            }
            ParsedLogLine::SystemTransferInsufficient { .. }
            | ParsedLogLine::SystemAllocateAccountAlreadyInUse { .. }
            | ParsedLogLine::SystemCreateAccountAlreadyInUse { .. } => {
                events.push(LogEvent::Unparsed {
                    text: st.push(line),
                });
            }
            ParsedLogLine::ProgramLog { text } => {
                if has_edge_whitespace(text) {
                    let log = ProgramLog::Unknown(st.push(text));
                    if let Some(stats) = stats.as_deref_mut() {
                        stats.record_program_log(program_stack.last().copied(), &log);
                    }
                    events.push(LogEvent::ProgramLog(log));
                } else if let Some(code) = parse_custom_program_error_reason(text) {
                    events.push(LogEvent::CustomProgramError { code });
                } else if let Some(msg) = parse_program_log_error_payload(text) {
                    events.push(LogEvent::ProgramLogError { msg: st.push(msg) });
                } else {
                    let log = if let Some(program) = program_stack.last() {
                        program_logs::parse_program_log_for_program(program, text, index, &mut st)
                    } else {
                        program_logs::parse_program_log_no_id(text, index, &mut st)
                    };
                    if let Some(stats) = stats.as_deref_mut() {
                        stats.record_program_log(program_stack.last().copied(), &log);
                    }
                    events.push(LogEvent::ProgramLog(log));
                }
            }
            ParsedLogLine::ProgramIdLog {
                program: pk_txt,
                text,
            } => {
                let Some(program) = pubkey_cache.compact(index, pk_txt) else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                    continue;
                };

                if has_edge_whitespace(text) {
                    let log = ProgramLog::Unknown(st.push(text));
                    if let Some(stats) = stats.as_deref_mut() {
                        stats.record_program_log(Some(pk_txt), &log);
                    }
                    events.push(LogEvent::ProgramIdLog { program, log });
                } else if let Some(code) = parse_custom_program_error_reason(text) {
                    events.push(LogEvent::FailureCustomProgramError { program, code });
                } else if let Some(msg) = parse_program_log_error_payload(text) {
                    events.push(LogEvent::ProgramLogError { msg: st.push(msg) });
                } else {
                    let log =
                        program_logs::parse_program_log_for_program(pk_txt, text, index, &mut st);
                    if let Some(stats) = stats.as_deref_mut() {
                        stats.record_program_log(Some(pk_txt), &log);
                    }
                    events.push(LogEvent::ProgramIdLog { program, log });
                }
            }
            ParsedLogLine::ProgramData { data } => {
                if let Some(data) = dt.push_base64_chunks(data, &mut decode_buf) {
                    events.push(LogEvent::Data { data });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::ProgramReturn {
                program: pk_txt,
                data,
            } => {
                let Some(program) = pubkey_cache.compact(index, pk_txt) else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                    continue;
                };
                if let Some(data) = dt.push_base64_chunks(data, &mut decode_buf) {
                    events.push(LogEvent::Return { program, data });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::ProgramConsumption { units } => {
                events.push(LogEvent::Consumption { units });
            }
            ParsedLogLine::ProgramNotCached { program: None } => {
                events.push(LogEvent::ProgramNotCached { program: None });
            }
            ParsedLogLine::ProgramNotCached {
                program: Some(pk_txt),
            } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::ProgramNotCached {
                        program: Some(program),
                    });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::ProgramNotDeployed { program: None } => {
                events.push(LogEvent::ProgramNotDeployed { program: None });
            }
            ParsedLogLine::ProgramNotDeployed {
                program: Some(pk_txt),
            } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::ProgramNotDeployed {
                        program: Some(program),
                    });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::Invoke {
                program: pk_txt,
                depth,
            } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::Invoke { program, depth });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::BpfInvoke { program: pk_txt } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::BpfInvoke { program });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::Success { program: pk_txt } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::Success { program });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::BpfSuccess { program: pk_txt } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::BpfSuccess { program });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::Failure {
                program: pk_txt,
                reason,
            } => {
                let Some(program) = pubkey_cache.compact(index, pk_txt) else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                    continue;
                };

                if has_edge_whitespace(reason) {
                    events.push(LogEvent::Failure {
                        program,
                        reason: st.push(reason),
                    });
                } else {
                    match classify_failed_reason(reason) {
                        FailedReason::Custom(code) => {
                            events.push(LogEvent::FailureCustomProgramError { program, code });
                        }
                        FailedReason::InvalidAccountData => {
                            events.push(LogEvent::FailureInvalidAccountData { program });
                        }
                        FailedReason::InvalidProgramArgument => {
                            events.push(LogEvent::FailureInvalidProgramArgument { program });
                        }
                        FailedReason::Other(r) => {
                            events.push(LogEvent::Failure {
                                program,
                                reason: st.push(r),
                            });
                        }
                    }
                }
            }
            ParsedLogLine::BpfFailure {
                program: pk_txt,
                reason,
            } => {
                let Some(program) = pubkey_cache.compact(index, pk_txt) else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                    continue;
                };

                match classify_failed_reason(reason) {
                    FailedReason::Custom(code) => {
                        events.push(LogEvent::BpfFailureCustomProgramError { program, code });
                    }
                    FailedReason::InvalidAccountData => {
                        events.push(LogEvent::BpfFailureInvalidAccountData { program });
                    }
                    FailedReason::InvalidProgramArgument => {
                        events.push(LogEvent::BpfFailureInvalidProgramArgument { program });
                    }
                    FailedReason::Other(r) => {
                        events.push(LogEvent::BpfFailure {
                            program,
                            reason: st.push(r),
                        });
                    }
                }
            }
            ParsedLogLine::Consumed {
                program: pk_txt,
                used,
                limit,
            } => {
                if let Some(program) = pubkey_cache.compact(index, pk_txt) {
                    events.push(LogEvent::Consumed {
                        program,
                        used,
                        limit,
                    });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::BpfConsumed { used, limit } => {
                events.push(LogEvent::BpfConsumed { used, limit });
            }
            ParsedLogLine::CbRequestUnits {
                program: pk_txt,
                units,
            } => {
                let program = pubkey_cache.compact(index, pk_txt);
                if program.is_some() && program == cb_pid {
                    events.push(LogEvent::CbRequestUnits { units });
                } else {
                    events.push(LogEvent::Unparsed {
                        text: st.push(line),
                    });
                }
            }
            ParsedLogLine::UnparsedProgram => {
                events.push(LogEvent::Unparsed {
                    text: st.push(line),
                });
            }
            ParsedLogLine::Plain { text } => {
                let log = if has_edge_whitespace(text) {
                    None
                } else {
                    program_stack
                        .last()
                        .and_then(|program| {
                            program_logs::try_parse_program_log_with_table(
                                program, text, index, &mut st,
                            )
                        })
                        .or_else(|| {
                            if program_logs::program_log_has_known_binary_form(None, text) {
                                Some(program_logs::parse_program_log_no_id(text, index, &mut st))
                            } else {
                                None
                            }
                        })
                };
                if let Some(log) = log {
                    if let Some(stats) = stats.as_deref_mut() {
                        stats.record_program_plain_log(&log);
                    }
                    events.push(LogEvent::ProgramPlainLog(log));
                } else {
                    events.push(LogEvent::Plain {
                        text: st.push(text),
                    });
                }
            }
        }

        update_program_stack(parsed, &mut program_stack);
    }

    if let Some(stats) = stats {
        stats.record_pubkey_cache(&pubkey_cache);
    }

    reuse.recycle_decode_buf(decode_buf);

    CompactLogStream {
        events,
        strings: st,
        data: dt,
    }
}

#[inline]
#[cfg(feature = "log-parser")]
fn parsed_log_line_label(parsed: ParsedLogLine<'_>) -> &'static str {
    match parsed {
        ParsedLogLine::CustomProgramError { .. } => "CustomProgramError",
        ParsedLogLine::FailedToComplete { .. } => "FailedToComplete",
        ParsedLogLine::UnknownProgram { .. } => "UnknownProgram",
        ParsedLogLine::UnknownAccount { .. } => "UnknownAccount",
        ParsedLogLine::LogTruncated => "LogTruncated",
        ParsedLogLine::VerifyEd25519 => "VerifyEd25519",
        ParsedLogLine::VerifySecp256k1 => "VerifySecp256k1",
        ParsedLogLine::CloseContextState => "CloseContextState",
        ParsedLogLine::ProgramAccountNotWritable => "ProgramAccountNotWritable",
        ParsedLogLine::ProgramIdMismatch => "ProgramIdMismatch",
        ParsedLogLine::ProgramNotUpgradeable => "ProgramNotUpgradeable",
        ParsedLogLine::ProgramAndProgramDataAccountMismatch => {
            "ProgramAndProgramDataAccountMismatch"
        }
        ParsedLogLine::ProgramWasExtendedInThisBlockAlready => {
            "ProgramWasExtendedInThisBlockAlready"
        }
        ParsedLogLine::StakeMergingAccounts => "StakeMergingAccounts",
        ParsedLogLine::LoaderUpgradedProgram { .. } => "LoaderUpgradedProgram",
        ParsedLogLine::LoaderFinalizedAccount { .. } => "LoaderFinalizedAccount",
        ParsedLogLine::BpfInvoke { .. } => "BpfInvoke",
        ParsedLogLine::BpfSuccess { .. } => "BpfSuccess",
        ParsedLogLine::BpfFailure { .. } => "BpfFailure",
        ParsedLogLine::BpfConsumed { .. } => "BpfConsumed",
        ParsedLogLine::RuntimeWritablePrivilegeEscalated { .. } => {
            "RuntimeWritablePrivilegeEscalated"
        }
        ParsedLogLine::RuntimeSignerPrivilegeEscalated { .. } => "RuntimeSignerPrivilegeEscalated",
        ParsedLogLine::RuntimeAccountOwnerBalanceVerificationFailed { .. } => {
            "RuntimeAccountOwnerBalanceVerificationFailed"
        }
        ParsedLogLine::SystemTransferInsufficient { .. } => "SystemTransferInsufficient",
        ParsedLogLine::SystemTransferFromMustNotCarryData => "SystemTransferFromMustNotCarryData",
        ParsedLogLine::SystemAllocateAccountAlreadyInUse { .. } => {
            "SystemAllocateAccountAlreadyInUse"
        }
        ParsedLogLine::SystemCreateAccountAlreadyInUse { .. } => "SystemCreateAccountAlreadyInUse",
        ParsedLogLine::SystemCreateAccountDataSizeLimited { .. } => {
            "SystemCreateAccountDataSizeLimited"
        }
        ParsedLogLine::ProgramLog { .. } => "ProgramLog",
        ParsedLogLine::ProgramIdLog { .. } => "ProgramIdLog",
        ParsedLogLine::ProgramData { .. } => "ProgramData",
        ParsedLogLine::ProgramReturn { .. } => "ProgramReturn",
        ParsedLogLine::ProgramConsumption { .. } => "ProgramConsumption",
        ParsedLogLine::ProgramNotCached { .. } => "ProgramNotCached",
        ParsedLogLine::ProgramNotDeployed { .. } => "ProgramNotDeployed",
        ParsedLogLine::Invoke { .. } => "Invoke",
        ParsedLogLine::Success { .. } => "Success",
        ParsedLogLine::Failure { .. } => "Failure",
        ParsedLogLine::Consumed { .. } => "Consumed",
        ParsedLogLine::CbRequestUnits { .. } => "CbRequestUnits",
        ParsedLogLine::UnparsedProgram => "UnparsedProgram",
        ParsedLogLine::Plain { .. } => "Plain",
    }
}

#[inline]
#[cfg(feature = "log-parser")]
fn parsed_log_primary_program<'a>(
    parsed: ParsedLogLine<'a>,
    active_program: Option<&'a str>,
) -> Option<&'a str> {
    match parsed {
        ParsedLogLine::ProgramLog { .. } | ParsedLogLine::ProgramConsumption { .. } => {
            active_program
        }
        ParsedLogLine::ProgramIdLog { program, .. }
        | ParsedLogLine::ProgramReturn { program, .. }
        | ParsedLogLine::BpfInvoke { program }
        | ParsedLogLine::BpfSuccess { program }
        | ParsedLogLine::BpfFailure { program, .. }
        | ParsedLogLine::Invoke { program, .. }
        | ParsedLogLine::Success { program }
        | ParsedLogLine::Failure { program, .. }
        | ParsedLogLine::Consumed { program, .. }
        | ParsedLogLine::CbRequestUnits { program, .. } => Some(program),
        ParsedLogLine::ProgramNotCached { program }
        | ParsedLogLine::ProgramNotDeployed { program } => program,
        _ => None,
    }
}

#[inline]
#[cfg(feature = "log-parser")]
fn program_log_variant_label(log: &ProgramLog) -> &'static str {
    match log {
        ProgramLog::Empty => "Empty",
        ProgramLog::Token(_) => "Token",
        ProgramLog::Token2022(_) => "Token2022",
        ProgramLog::Ata(_) => "Ata",
        ProgramLog::AddressLookupTable(_) => "AddressLookupTable",
        ProgramLog::LoaderV3(_) => "LoaderV3",
        ProgramLog::LoaderV4(_) => "LoaderV4",
        ProgramLog::Memo(_) => "Memo",
        ProgramLog::Record(_) => "Record",
        ProgramLog::TransferHook(_) => "TransferHook",
        ProgramLog::AccountCompression(_) => "AccountCompression",
        ProgramLog::Stake(_) => "Stake",
        ProgramLog::ZkElgamalProof(_) => "ZkElgamalProof",
        ProgramLog::AnchorInstruction { .. } => "AnchorInstruction",
        ProgramLog::AnchorErrorOccurred { .. } => "AnchorErrorOccurred",
        ProgramLog::AnchorErrorThrown { .. } => "AnchorErrorThrown",
        ProgramLog::Unknown(_) => "Unknown",
        #[cfg(feature = "known-program-logs")]
        ProgramLog::Known(_) => "Known",
    }
}

#[cfg(feature = "log-parser")]
fn update_program_stack<'a>(parsed: ParsedLogLine<'a>, stack: &mut ProgramStack<'a>) {
    match parsed {
        ParsedLogLine::Invoke { program, depth } => {
            let depth = depth as usize;
            if depth == 0 {
                stack.clear();
                stack.push(program);
                return;
            }
            stack.truncate(depth.saturating_sub(1));
            stack.push(program);
        }
        ParsedLogLine::BpfInvoke { program } => {
            stack.push(program);
        }
        ParsedLogLine::Success { program }
        | ParsedLogLine::Failure { program, .. }
        | ParsedLogLine::BpfSuccess { program }
        | ParsedLogLine::BpfFailure { program, .. } => {
            if stack.last().is_some_and(|active| *active == program) {
                stack.pop();
            } else if let Some(position) = stack.rposition(program) {
                stack.truncate(position);
            } else {
                stack.clear();
            }
        }
        _ => {}
    }
}

pub fn render_logs<R: PubkeyResolver + ?Sized>(
    cls: &CompactLogStream,
    resolver: &R,
) -> Vec<String> {
    let mut out = Vec::with_capacity(cls.events.len());
    let st = &cls.strings;
    let dt = &cls.data;

    for ev in cls.events.iter() {
        match ev {
            LogEvent::Invoke { program, depth, .. } => out.push(format!(
                "Program {} invoke [{}]",
                pid_to_pubkey(resolver, *program),
                depth
            )),
            LogEvent::BpfInvoke { program } => out.push(format!(
                "Call BPF program {}",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::Consumed {
                program,
                used,
                limit,
            } => out.push(format!(
                "Program {} consumed {} of {} compute units",
                pid_to_pubkey(resolver, *program),
                used,
                limit
            )),
            LogEvent::BpfConsumed { used, limit } => {
                out.push(format!("BPF program consumed {used} of {limit} units"))
            }
            LogEvent::Success { program } => out.push(format!(
                "Program {} success",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::BpfSuccess { program } => out.push(format!(
                "BPF program {} success",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::Failure { program, reason } => out.push(format!(
                "Program {} failed: {}",
                pid_to_pubkey(resolver, *program),
                st.resolve(*reason)
            )),
            LogEvent::BpfFailure { program, reason } => out.push(format!(
                "BPF program {} failed {}",
                pid_to_pubkey(resolver, *program),
                st.resolve(*reason)
            )),
            LogEvent::FailureCustomProgramError { program, code } => out.push(format!(
                "Program {} failed: custom program error: 0x{:x}",
                pid_to_pubkey(resolver, *program),
                code
            )),
            LogEvent::BpfFailureCustomProgramError { program, code } => out.push(format!(
                "BPF program {} failed custom program error: 0x{:x}",
                pid_to_pubkey(resolver, *program),
                code
            )),
            LogEvent::FailureInvalidAccountData { program } => out.push(format!(
                "Program {} failed: invalid account data for instruction",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::BpfFailureInvalidAccountData { program } => out.push(format!(
                "BPF program {} failed invalid account data for instruction",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::FailureInvalidProgramArgument { program } => out.push(format!(
                "Program {} failed: invalid program argument",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::BpfFailureInvalidProgramArgument { program } => out.push(format!(
                "BPF program {} failed invalid program argument",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::FailedToComplete { reason } => out.push(format!(
                "Program failed to complete: {}",
                st.resolve(*reason)
            )),
            LogEvent::System(sys) => out.push(sys.render(st, resolver)),
            LogEvent::LogTruncated => out.push("Log truncated".to_string()),
            LogEvent::StakeMergingAccounts => out.push("Merging stake accounts".to_string()),
            LogEvent::LoaderUpgradedProgram { program } => out.push(format!(
                "Upgraded program {}",
                pid_to_pubkey(resolver, *program)
            )),
            LogEvent::LoaderFinalizedAccount { account } => out.push(format!(
                "Finalized account {}",
                pid_to_pubkey(resolver, *account)
            )),
            LogEvent::ProgramLog(log) => {
                let mut line = String::from("Program log: ");
                let start = line.len();
                program_logs::write_program_log(log, resolver, st, &mut line);
                if line.len() == start {
                    line.pop();
                }
                out.push(line);
            }
            LogEvent::ProgramLogError { msg } => {
                out.push(format!("Program log: Error: {}", st.resolve(*msg)));
            }
            LogEvent::ProgramIdLog { program, log } => {
                let mut line = String::with_capacity(64);
                line.push_str("Program ");
                if !program.write_base58(resolver, &mut line) {
                    panic!("LogEvent: ProgramId cannot be resolved: id={program:?}");
                }
                line.push_str(" log: ");
                let start = line.len();
                program_logs::write_program_log(log, resolver, st, &mut line);
                if line.len() == start {
                    line.pop();
                }
                out.push(line);
            }
            LogEvent::ProgramPlainLog(log) => {
                out.push(program_logs::render_program_log(log, resolver, st));
            }
            LogEvent::ProgramAccountNotWritable => {
                out.push("Program account not writeable".to_string())
            }
            LogEvent::ProgramNotUpgradeable => out.push("Program not upgradeable".to_string()),
            LogEvent::ProgramAndProgramDataAccountMismatch => {
                out.push("Program and ProgramData account mismatch".to_string())
            }
            LogEvent::ProgramWasExtendedInThisBlockAlready => {
                out.push("Program was extended in this block already".to_string())
            }
            LogEvent::CustomProgramError { code } => {
                out.push(format!("custom program error: 0x{:x}", code))
            }
            LogEvent::Return { program, data } => {
                let mut line = String::with_capacity(80);
                line.push_str("Program return: ");
                if !program.write_base58(resolver, &mut line) {
                    panic!("LogEvent: ProgramId cannot be resolved: id={program:?}");
                }
                line.push(' ');
                dt.write_rendered(*data, &mut line);
                out.push(line);
            }
            LogEvent::Data { data } => {
                let mut line = String::from("Program data: ");
                dt.write_rendered(*data, &mut line);
                out.push(line);
            }
            LogEvent::Consumption { units } => {
                out.push(format!("Program consumption: {} units remaining", units))
            }
            LogEvent::CbRequestUnits { units } => {
                out.push(format!("Program {} request units {}", CB_PK, units))
            }
            LogEvent::ProgramNotDeployed { program } => {
                if let Some(pid) = program {
                    out.push(format!(
                        "Program {} is not deployed",
                        pid_to_pubkey(resolver, *pid)
                    ));
                } else {
                    out.push("Program is not deployed".to_string());
                }
            }
            LogEvent::ProgramNotCached { program } => {
                if let Some(pid) = program {
                    out.push(format!(
                        "Program {} is not cached",
                        pid_to_pubkey(resolver, *pid)
                    ));
                } else {
                    out.push("Program is not cached".to_string());
                }
            }
            LogEvent::UnknownProgram { program } => {
                out.push(format!("Unknown program {}", st.resolve(*program)))
            }
            LogEvent::UnknownAccount { account } => out.push(format!(
                "Instruction references an unknown account {}",
                st.resolve(*account)
            )),
            LogEvent::VerifyEd25519 => out.push("VerifyEd25519".to_string()),
            LogEvent::VerifySecp256k1 => out.push("VerifySecp256k1".to_string()),
            LogEvent::RuntimeWritablePrivilegeEscalated { account } => out.push(format!(
                "{}'s writable privilege escalated",
                pid_to_pubkey(resolver, *account)
            )),
            LogEvent::RuntimeSignerPrivilegeEscalated { account } => out.push(format!(
                "{}'s signer privilege escalated",
                pid_to_pubkey(resolver, *account)
            )),
            LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { account } => out.push(format!(
                "failed to verify account {} instruction spent from the balance of an account it does not own",
                pid_to_pubkey(resolver, *account)
            )),
            LogEvent::CloseContextState => out.push("CloseContextState".to_string()),
            LogEvent::Plain { text } | LogEvent::Unparsed { text } => {
                out.push(st.resolve(*text).to_string())
            }
            LogEvent::ProgramIdMismatch => out.push("Program id mismatch".to_string()),
        }
    }

    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompactLogRenderError {
    TooManyEvents { count: usize, limit: usize },
    TableLimitExceeded { bytes: usize, limit: usize },
    OutputLimitExceeded { bytes: usize, limit: usize },
    InvalidTable(&'static str),
    UnresolvedPubkey(CompactPubkey),
    InvalidReference(&'static str),
}

impl std::fmt::Display for CompactLogRenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyEvents { count, limit } => {
                write!(f, "compact log stream has {count} events; limit is {limit}")
            }
            Self::TableLimitExceeded { bytes, limit } => {
                write!(f, "compact log table has {bytes} bytes; limit is {limit}")
            }
            Self::OutputLimitExceeded { bytes, limit } => {
                write!(f, "rendered logs require {bytes} bytes; limit is {limit}")
            }
            Self::InvalidTable(reason) | Self::InvalidReference(reason) => f.write_str(reason),
            Self::UnresolvedPubkey(key) => write!(f, "unresolved compact log pubkey: {key:?}"),
        }
    }
}

impl std::error::Error for CompactLogRenderError {}

/// Validate and render a [`CompactLogStream`] without panicking on corrupt tables, unresolved
/// pubkeys, or out-of-range string/data references.
pub fn try_render_logs<R: PubkeyResolver + ?Sized>(
    cls: &CompactLogStream,
    resolver: &R,
    max_events: usize,
    max_table_bytes: usize,
    max_output_bytes: usize,
) -> std::result::Result<Vec<String>, CompactLogRenderError> {
    if cls.events.len() > max_events {
        return Err(CompactLogRenderError::TooManyEvents {
            count: cls.events.len(),
            limit: max_events,
        });
    }
    if cls.strings.bytes.len() > max_table_bytes {
        return Err(CompactLogRenderError::TableLimitExceeded {
            bytes: cls.strings.bytes.len(),
            limit: max_table_bytes,
        });
    }
    if cls.data.bytes.len() > max_table_bytes {
        return Err(CompactLogRenderError::TableLimitExceeded {
            bytes: cls.data.bytes.len(),
            limit: max_table_bytes,
        });
    }
    cls.strings
        .validate()
        .map_err(CompactLogRenderError::InvalidTable)?;
    cls.data
        .validate()
        .map_err(CompactLogRenderError::InvalidTable)?;
    cls.validate_tables()
        .map_err(CompactLogRenderError::InvalidReference)?;
    cls.try_for_each_pubkey(|key| {
        if key.resolve(resolver).is_none() {
            Err(CompactLogRenderError::UnresolvedPubkey(key))
        } else {
            Ok(())
        }
    })?;

    let lines = render_logs(cls, resolver);
    let mut total_bytes = 0usize;
    for line in &lines {
        total_bytes = total_bytes.checked_add(line.len()).ok_or(
            CompactLogRenderError::OutputLimitExceeded {
                bytes: usize::MAX,
                limit: max_output_bytes,
            },
        )?;
        if total_bytes > max_output_bytes {
            return Err(CompactLogRenderError::OutputLimitExceeded {
                bytes: total_bytes,
                limit: max_output_bytes,
            });
        }
    }
    Ok(lines)
}

#[cfg(all(test, feature = "log-parser", feature = "registry"))]
mod tests {
    use super::*;
    use blockzilla_primitives::encode_pubkey_base58;
    use blockzilla_registry::KeyStore;

    fn key_index(keys: &[&str]) -> KeyIndex {
        KeyIndex::build(
            keys.iter()
                .map(|key| decode_pubkey_base58(key).unwrap())
                .collect(),
        )
    }

    fn key_store(keys: &[&str]) -> KeyStore {
        KeyStore {
            keys: keys
                .iter()
                .map(|key| decode_pubkey_base58(key).unwrap())
                .collect(),
        }
    }

    #[test]
    fn string_table_is_flat_but_resolves_by_id() {
        let mut table = StringTable::default();
        let first = table.push("alpha");
        let second = table.push("beta");

        assert_eq!(table.resolve(first), "alpha");
        assert_eq!(table.resolve(second), "beta");
        assert_eq!(table.iter().collect::<Vec<_>>(), vec!["alpha", "beta"]);
    }

    #[test]
    fn data_table_decodes_base64_chunks_into_flat_storage() {
        let mut table = DataTable::default();
        let mut scratch = Vec::new();
        let id = table.push_base64_chunks("AQID BAU=", &mut scratch).unwrap();

        assert_eq!(
            table.chunks(id).collect::<Vec<_>>(),
            vec![&[1, 2, 3][..], &[4, 5][..]]
        );
        assert_eq!(table.render(id), "AQID BAU=");
    }

    #[test]
    fn reusable_log_parser_preserves_output_and_reuses_allocations() {
        let index = key_index(&[CB_PK]);
        let lines = vec![
            format!("Program {CB_PK} invoke [1]"),
            "Program data: AQID BAU=".to_owned(),
            "plain runtime text".to_owned(),
            format!("Program {CB_PK} success"),
        ];
        let expected = parse_logs(&lines, &index);
        let expected_bytes = wincode::serialize(&expected).expect("serialize expected logs");
        let mut reuse = CompactLogReuse::new();

        let first = parse_logs_with_compactor_reusing(&lines, &index, &mut reuse);
        assert_eq!(
            wincode::serialize(&first).expect("serialize first reusable logs"),
            expected_bytes
        );
        let events_ptr = first.events.as_ptr();
        let string_lengths_ptr = first.strings.lengths.as_ptr();
        let string_bytes_ptr = first.strings.bytes.as_ptr();
        let data_arrays_ptr = first.data.arrays.as_ptr();
        let data_chunk_lengths_ptr = first.data.chunk_lengths.as_ptr();
        let data_bytes_ptr = first.data.bytes.as_ptr();
        let decode_buf_ptr = reuse.decode_buf.as_ptr();
        reuse.recycle(first);
        assert!(reuse.retained_capacity_bytes() > 0);

        let second = parse_logs_with_compactor_reusing(&lines, &index, &mut reuse);
        assert_eq!(
            wincode::serialize(&second).expect("serialize second reusable logs"),
            expected_bytes
        );
        assert_eq!(second.events.as_ptr(), events_ptr);
        assert_eq!(second.strings.lengths.as_ptr(), string_lengths_ptr);
        assert_eq!(second.strings.bytes.as_ptr(), string_bytes_ptr);
        assert_eq!(second.data.arrays.as_ptr(), data_arrays_ptr);
        assert_eq!(second.data.chunk_lengths.as_ptr(), data_chunk_lengths_ptr);
        assert_eq!(second.data.bytes.as_ptr(), data_bytes_ptr);
        assert_eq!(reuse.decode_buf.as_ptr(), decode_buf_ptr);
    }

    #[test]
    fn reusable_log_parser_discards_oversized_buffers() {
        let mut reuse = CompactLogReuse::with_max_retained_buffer_bytes(8);
        let logs = CompactLogStream {
            events: Vec::with_capacity(32),
            strings: StringTable {
                lengths: Vec::with_capacity(32),
                bytes: Vec::with_capacity(64),
            },
            data: DataTable {
                arrays: Vec::with_capacity(32),
                chunk_lengths: Vec::with_capacity(32),
                bytes: Vec::with_capacity(64),
            },
        };

        reuse.recycle(logs);

        assert_eq!(reuse.events.capacity(), 0);
        assert_eq!(reuse.string_lengths.capacity(), 0);
        assert_eq!(reuse.string_bytes.capacity(), 0);
        assert_eq!(reuse.data_arrays.capacity(), 0);
        assert_eq!(reuse.data_chunk_lengths.capacity(), 0);
        assert_eq!(reuse.data_bytes.capacity(), 0);
    }

    #[test]
    fn malformed_program_lines_are_unparsed_instead_of_panicking() {
        let index = key_index(&[CB_PK]);
        let lines = vec!["Program NotAPubkey invoke [1]".to_string()];

        let logs = parse_logs(&lines, &index);

        match logs.events.as_slice() {
            [LogEvent::Unparsed { text }] => {
                assert_eq!(logs.strings.resolve(*text), "Program NotAPubkey invoke [1]");
            }
            other => panic!("unexpected events: {other:?}"),
        }
    }

    #[test]
    fn system_debug_address_logs_are_structured() {
        let addr = encode_pubkey_base58(&[7; 32]);
        let index = key_index(&[addr.as_str(), CB_PK]);
        let store = key_store(&[addr.as_str(), CB_PK]);
        let line =
            format!("Allocate: account Address {{ address: {addr}, base: None }} already in use");

        let logs = parse_logs(std::slice::from_ref(&line), &index);

        assert!(matches!(logs.events.as_slice(), [LogEvent::System(_)]));
        assert_eq!(render_logs(&logs, &store), vec![line]);
    }

    #[test]
    fn empty_program_logs_are_structured_and_round_trip() {
        let program = CB_PK;
        let index = key_index(&[program]);
        let store = key_store(&[program]);
        let lines = vec![
            "Program log:".to_string(),
            format!("Program {program} log:"),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::ProgramLog(ProgramLog::Empty),
                LogEvent::ProgramIdLog {
                    log: ProgramLog::Empty,
                    ..
                }
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn top_level_stake_and_loader_lines_are_structured() {
        let program = encode_pubkey_base58(&[9; 32]);
        let index = key_index(&[program.as_str(), CB_PK]);
        let store = key_store(&[program.as_str(), CB_PK]);
        let lines = vec![
            "Merging stake accounts".to_string(),
            format!("Upgraded program {program}"),
            format!("Finalized account {program}"),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::StakeMergingAccounts,
                LogEvent::LoaderUpgradedProgram { .. },
                LogEvent::LoaderFinalizedAccount { .. }
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn historical_bpf_loader_lines_are_structured_and_round_trip() {
        let program = encode_pubkey_base58(&[10; 32]);
        let index = key_index(&[program.as_str(), CB_PK]);
        let store = key_store(&[program.as_str(), CB_PK]);
        let lines = vec![
            format!("Call BPF program {program}"),
            "BPF program consumed 1234 of 2000 units".to_string(),
            format!("BPF program {program} success"),
            format!("Call BPF program {program}"),
            format!("BPF program {program} failed custom program error: 0x1"),
            format!("Call BPF program {program}"),
            format!("BPF program {program} failed invalid account data for instruction"),
            format!("Call BPF program {program}"),
            format!("BPF program {program} failed insufficient account keys for instruction"),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::BpfInvoke { .. },
                LogEvent::BpfConsumed { .. },
                LogEvent::BpfSuccess { .. },
                LogEvent::BpfInvoke { .. },
                LogEvent::BpfFailureCustomProgramError { .. },
                LogEvent::BpfInvoke { .. },
                LogEvent::BpfFailureInvalidAccountData { .. },
                LogEvent::BpfInvoke { .. },
                LogEvent::BpfFailure { .. },
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn program_log_payloads_use_active_program_context() {
        let ata = program_logs::associated_token_account::STR_ID;
        let index = key_index(&[ata, CB_PK]);
        let store = key_store(&[ata, CB_PK]);
        let lines = vec![
            format!("Program {ata} invoke [1]"),
            "Program log: Create".to_string(),
            format!("Program {ata} success"),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::Invoke { .. },
                LogEvent::ProgramLog(ProgramLog::Ata(
                    program_logs::associated_token_account::TokenLog::BareCreate
                )),
                LogEvent::Success { .. }
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn raw_official_program_lines_use_active_program_context() {
        let stake = program_logs::stake::STR_ID;
        let loader = program_logs::loader_v3::STR_ID;
        let deployed_pk = encode_pubkey_base58(&[8; 32]);
        let index = key_index(&[stake, loader, deployed_pk.as_str(), CB_PK]);
        let store = key_store(&[stake, loader, deployed_pk.as_str(), CB_PK]);
        let lines = vec![
            format!("Program {stake} invoke [1]"),
            "Checking if source stake is mergeable".to_string(),
            format!("Program {stake} success"),
            format!("Program {loader} invoke [1]"),
            format!("Deployed program {deployed_pk}"),
            "Extended ProgramData account by 4432 bytes".to_string(),
            format!("Program {loader} success"),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::Invoke { .. },
                LogEvent::ProgramPlainLog(ProgramLog::Stake(_)),
                LogEvent::Success { .. },
                LogEvent::Invoke { .. },
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::Success { .. },
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn bpf_loader_versions_and_loader_v4_raw_lines_are_structured() {
        let loader_v1 = program_logs::loader_v3::V1_STR_ID;
        let loader_v2 = program_logs::loader_v3::V2_STR_ID;
        let loader_v4 = program_logs::loader_v4::STR_ID;
        let index = key_index(&[loader_v1, loader_v2, loader_v4, CB_PK]);
        let store = key_store(&[loader_v1, loader_v2, loader_v4, CB_PK]);
        let lines = vec![
            format!("Program {loader_v1} invoke [1]"),
            "Deprecated loader is no longer supported".to_string(),
            format!("Program {loader_v1} success"),
            format!("Program {loader_v2} invoke [1]"),
            "BPF loader management instructions are no longer supported".to_string(),
            format!("Program {loader_v2} success"),
            format!("Program {loader_v4} invoke [1]"),
            "Program is finalized".to_string(),
            "Insufficient lamports, 42 are required".to_string(),
            format!("Program {loader_v4} success"),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::Invoke { .. },
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::Success { .. },
                LogEvent::Invoke { .. },
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::Success { .. },
                LogEvent::Invoke { .. },
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV4(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV4(_)),
                LogEvent::Success { .. },
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn nonce_account_plain_lines_are_system_logs() {
        let nonce_account = "SysvarRecentB1ockHashes11111111111111111111";
        let index = key_index(&[nonce_account, CB_PK]);
        let store = key_store(&[nonce_account, CB_PK]);
        let lines = vec![
            format!("Authorize nonce account: Account {nonce_account} must be writeable"),
            format!("Advance nonce account: Account {nonce_account} must be a signer"),
            "Withdraw nonce account: insufficient lamports 7, need 9".to_string(),
            "Advance nonce account: nonce can only advance once per slot".to_string(),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::System(_),
                LogEvent::System(_),
                LogEvent::System(_),
                LogEvent::System(_),
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn runtime_privilege_escalation_is_structured() {
        let account = encode_pubkey_base58(&[3; 32]);
        let index = key_index(&[account.as_str(), CB_PK]);
        let store = key_store(&[account.as_str(), CB_PK]);
        let lines = vec![
            format!("{account}'s writable privilege escalated"),
            format!("{account}'s signer privilege escalated"),
            format!(
                "failed to verify account {account} instruction spent from the balance of an account it does not own"
            ),
            "Log truncated".to_string(),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::RuntimeWritablePrivilegeEscalated { .. },
                LogEvent::RuntimeSignerPrivilegeEscalated { .. },
                LogEvent::RuntimeAccountOwnerBalanceVerificationFailed { .. },
                LogEvent::LogTruncated,
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn no_active_program_official_plain_lines_still_get_binary_forms() {
        let deployed_pk = encode_pubkey_base58(&[11; 32]);
        let index = key_index(&[deployed_pk.as_str(), CB_PK]);
        let store = key_store(&[deployed_pk.as_str(), CB_PK]);
        let lines = vec![
            "Incorrect buffer authority provided".to_string(),
            format!("Deployed program {deployed_pk}"),
            format!("Closed Buffer {deployed_pk}"),
            format!("Closed Program {deployed_pk}"),
            "ProgramData account not large enough".to_string(),
            format!("New authority Some({deployed_pk})"),
            "New authority None".to_string(),
            "SystemProgram::CreateAccount data size limited to 10240 in inner instructions"
                .to_string(),
        ];

        let logs = parse_logs(&lines, &index);

        assert!(matches!(
            logs.events.as_slice(),
            [
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::ProgramPlainLog(ProgramLog::LoaderV3(_)),
                LogEvent::System(_),
            ]
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn try_render_logs_validates_without_panicking() {
        let pk = encode_pubkey_base58(&[9; 32]);
        let index = key_index(&[pk.as_str(), CB_PK]);
        let store = key_store(&[pk.as_str(), CB_PK]);
        let lines = vec![
            format!("Program {pk} invoke [1]"),
            "Program log: hello".to_string(),
            "Program data: AQID".to_string(),
            format!("Program {pk} success"),
        ];
        let logs = parse_logs(&lines, &index);
        let rendered = try_render_logs(&logs, &store, 64, 4096, 4096).expect("valid logs");
        assert_eq!(rendered, lines);

        let err_out = try_render_logs(&logs, &store, 64, 4096, 8).unwrap_err();
        assert!(matches!(
            err_out,
            CompactLogRenderError::OutputLimitExceeded { .. }
        ));

        let empty_store = key_store(&[]);
        let err_pk = try_render_logs(&logs, &empty_store, 64, 4096, 4096).unwrap_err();
        assert!(matches!(err_pk, CompactLogRenderError::UnresolvedPubkey(_)));

        let mut bad_data = parse_logs(&lines, &index);
        bad_data.events.push(LogEvent::Data { data: u32::MAX });
        let err_data = try_render_logs(&bad_data, &store, 64, 4096, 4096).unwrap_err();
        assert!(matches!(
            err_data,
            CompactLogRenderError::InvalidReference(_)
        ));

        let mut bad_strings = logs;
        bad_strings.strings.lengths = vec![9999];
        let err_table = try_render_logs(&bad_strings, &store, 64, 4096, 4096).unwrap_err();
        assert!(matches!(err_table, CompactLogRenderError::InvalidTable(_)));
    }

    #[test]
    fn trailing_and_edge_whitespace_in_logs_round_trips_verbatim() {
        let program = CB_PK;
        let token = program_logs::token::STR_ID;
        let index = key_index(&[program, token]);
        let store = key_store(&[program, token]);
        let lines = vec![
            format!("Program {token} invoke [1]"),
            "Program log: process_deposit withdraw reward a: 0 ".to_string(),
            "Program log: ".to_string(),
            "Program log:   indented  ".to_string(),
            "Program log: Error: insufficient funds ".to_string(),
            "Program log: Instruction: Transfer ".to_string(),
            "Program log: custom program error: 0x1 ".to_string(),
            "Program log:no-space".to_string(),
            format!("Program {program} log: trailing "),
            format!("Program {program} log: "),
            format!("Program {program} failed: custom reason "),
            "Program failed to complete: trailing ".to_string(),
            "Program data: AQID ".to_string(),
            "Program data: AQID  AQID".to_string(),
            "Program data:  AQID".to_string(),
            "Program data: AQID\tAQID".to_string(),
            "Program data: ".to_string(),
            "Program data: AQID AQID".to_string(),
            "Transfer: insufficient lamports 1, need 2 ".to_string(),
            "   ".to_string(),
            String::new(),
            format!("Program {token} success"),
        ];

        let logs = parse_logs(&lines, &index);
        assert!(matches!(
            logs.events[1],
            LogEvent::ProgramLog(ProgramLog::Unknown(_))
        ));
        assert_eq!(render_logs(&logs, &store), lines);
    }

    #[test]
    fn x1_validate_tables_rejects_out_of_bounds_nested_str_ids_and_x9_renders_verbatim() {
        let store = key_store(&[]);

        // X1: Out-of-bounds StrId inside nested ProgramLog variant must fail validation cleanly
        // (never panic / abort in release builds).
        let bad_nested = CompactLogStream {
            events: vec![LogEvent::ProgramLog(ProgramLog::AnchorInstruction {
                name: 99,
            })],
            strings: StringTable::default(),
            data: DataTable::default(),
        };
        assert!(bad_nested.validate_tables().is_err());
        assert!(matches!(
            try_render_logs(&bad_nested, &store, 64, 4096, 4096),
            Err(CompactLogRenderError::InvalidReference(_))
        ));

        // X1: Out-of-bounds StrId inside nested SystemProgramLog variant must also fail cleanly.
        let bad_sys = CompactLogStream {
            events: vec![LogEvent::System(
                system_program::SystemProgramLog::AuthorizeNonceAccount { msg: 7 },
            )],
            strings: StringTable::default(),
            data: DataTable::default(),
        };
        assert!(bad_sys.validate_tables().is_err());

        // X9: RecordLog::ReallocatingPlusBytesDebug renders `+123` verbatim (no spurious quotes),
        // and MemoLenAndDebug preserves unquoted text verbatim.
        let mut st = StringTable::default();
        let rec_id = st.push("123");
        let len_id = st.push("10");
        let memo_id = st.push("hello memo");
        let stream = CompactLogStream {
            events: vec![
                LogEvent::ProgramLog(ProgramLog::Record(
                    program_logs::record::RecordLog::ReallocatingPlusBytesDebug { bytes: rec_id },
                )),
                LogEvent::ProgramLog(ProgramLog::Memo(
                    program_logs::memo::MemoLog::MemoLenAndDebug {
                        len: len_id,
                        memo: memo_id,
                    },
                )),
            ],
            strings: st,
            data: DataTable::default(),
        };
        stream.validate_tables().unwrap();
        let rendered = render_logs(&stream, &store);
        assert_eq!(
            rendered,
            vec![
                "Program log: reallocating +123 bytes".to_string(),
                "Program log: Memo (len 10): hello memo".to_string(),
            ]
        );
    }
}
