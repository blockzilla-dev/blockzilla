//! Zero-AST JSON writers for Solana `TransactionError` and `InstructionError`.

use crate::writer::JsonByteWriter;
use blockzilla_compact::{
    CompactInstructionError as InstructionError, CompactTransactionError as StoredTransactionError,
};

#[inline]
pub fn write_optional_transaction_error(
    w: &mut JsonByteWriter,
    err: Option<&StoredTransactionError>,
) -> Result<(), String> {
    if let Some(err) = err {
        write_stored_transaction_error(w, err)
    } else {
        w.raw(b"null");
        Ok(())
    }
}

#[inline]
pub fn write_transaction_status(
    w: &mut JsonByteWriter,
    err: Option<&StoredTransactionError>,
) -> Result<(), String> {
    if let Some(err) = err {
        w.raw(b"{\"Err\":");
        write_stored_transaction_error(w, err)?;
        w.raw(b"}");
    } else {
        w.raw(br#"{"Ok":null}"#);
    }
    Ok(())
}

pub fn write_stored_transaction_error(
    w: &mut JsonByteWriter,
    err: &StoredTransactionError,
) -> Result<(), String> {
    let raw: &[u8] = match err {
        StoredTransactionError::AccountInUse => br#""AccountInUse""#,
        StoredTransactionError::AccountLoadedTwice => br#""AccountLoadedTwice""#,
        StoredTransactionError::AccountNotFound => br#""AccountNotFound""#,
        StoredTransactionError::ProgramAccountNotFound => br#""ProgramAccountNotFound""#,
        StoredTransactionError::InsufficientFundsForFee => br#""InsufficientFundsForFee""#,
        StoredTransactionError::InvalidAccountForFee => br#""InvalidAccountForFee""#,
        StoredTransactionError::AlreadyProcessed => br#""AlreadyProcessed""#,
        StoredTransactionError::BlockhashNotFound => br#""BlockhashNotFound""#,
        StoredTransactionError::InstructionError(index, err) => {
            w.raw(b"{\"InstructionError\":[");
            w.u64(u64::from(*index));
            w.raw(b",");
            write_instruction_error(w, err)?;
            w.raw(b"]}");
            return Ok(());
        }
        StoredTransactionError::CallChainTooDeep => br#""CallChainTooDeep""#,
        StoredTransactionError::MissingSignatureForFee => br#""MissingSignatureForFee""#,
        StoredTransactionError::InvalidAccountIndex => br#""InvalidAccountIndex""#,
        StoredTransactionError::SignatureFailure => br#""SignatureFailure""#,
        StoredTransactionError::InvalidProgramForExecution => br#""InvalidProgramForExecution""#,
        StoredTransactionError::SanitizeFailure => br#""SanitizeFailure""#,
        StoredTransactionError::ClusterMaintenance => br#""ClusterMaintenance""#,
        StoredTransactionError::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        StoredTransactionError::WouldExceedMaxBlockCostLimit => {
            br#""WouldExceedMaxBlockCostLimit""#
        }
        StoredTransactionError::UnsupportedVersion => br#""UnsupportedVersion""#,
        StoredTransactionError::InvalidWritableAccount => br#""InvalidWritableAccount""#,
        StoredTransactionError::WouldExceedMaxAccountCostLimit => {
            br#""WouldExceedMaxAccountCostLimit""#
        }
        StoredTransactionError::WouldExceedAccountDataBlockLimit => {
            br#""WouldExceedAccountDataBlockLimit""#
        }
        StoredTransactionError::TooManyAccountLocks => br#""TooManyAccountLocks""#,
        StoredTransactionError::AddressLookupTableNotFound => br#""AddressLookupTableNotFound""#,
        StoredTransactionError::InvalidAddressLookupTableOwner => {
            br#""InvalidAddressLookupTableOwner""#
        }
        StoredTransactionError::InvalidAddressLookupTableData => {
            br#""InvalidAddressLookupTableData""#
        }
        StoredTransactionError::InvalidAddressLookupTableIndex => {
            br#""InvalidAddressLookupTableIndex""#
        }
        StoredTransactionError::InvalidRentPayingAccount => br#""InvalidRentPayingAccount""#,
        StoredTransactionError::WouldExceedMaxVoteCostLimit => br#""WouldExceedMaxVoteCostLimit""#,
        StoredTransactionError::WouldExceedAccountDataTotalLimit => {
            br#""WouldExceedAccountDataTotalLimit""#
        }
        StoredTransactionError::DuplicateInstruction(index) => {
            w.raw(b"{\"DuplicateInstruction\":");
            w.u64(u64::from(*index));
            w.raw(b"}");
            return Ok(());
        }
        StoredTransactionError::InsufficientFundsForRent { account_index } => {
            w.raw(b"{\"InsufficientFundsForRent\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return Ok(());
        }
        StoredTransactionError::MaxLoadedAccountsDataSizeExceeded => {
            br#""MaxLoadedAccountsDataSizeExceeded""#
        }
        StoredTransactionError::InvalidLoadedAccountsDataSizeLimit => {
            br#""InvalidLoadedAccountsDataSizeLimit""#
        }
        StoredTransactionError::ResanitizationNeeded => br#""ResanitizationNeeded""#,
        StoredTransactionError::ProgramExecutionTemporarilyRestricted { account_index } => {
            w.raw(b"{\"ProgramExecutionTemporarilyRestricted\":{\"account_index\":");
            w.u64(u64::from(*account_index));
            w.raw(b"}}");
            return Ok(());
        }
        StoredTransactionError::UnbalancedTransaction => br#""UnbalancedTransaction""#,
        StoredTransactionError::ProgramCacheHitMaxLimit => br#""ProgramCacheHitMaxLimit""#,
        StoredTransactionError::CommitCancelled => br#""CommitCancelled""#,
    };
    w.raw(raw);
    Ok(())
}

pub fn write_instruction_error(
    w: &mut JsonByteWriter,
    err: &InstructionError,
) -> Result<(), String> {
    let raw: &[u8] = match err {
        InstructionError::GenericError => br#""GenericError""#,
        InstructionError::InvalidArgument => br#""InvalidArgument""#,
        InstructionError::InvalidInstructionData => br#""InvalidInstructionData""#,
        InstructionError::InvalidAccountData => br#""InvalidAccountData""#,
        InstructionError::AccountDataTooSmall => br#""AccountDataTooSmall""#,
        InstructionError::InsufficientFunds => br#""InsufficientFunds""#,
        InstructionError::IncorrectProgramId => br#""IncorrectProgramId""#,
        InstructionError::MissingRequiredSignature => br#""MissingRequiredSignature""#,
        InstructionError::AccountAlreadyInitialized => br#""AccountAlreadyInitialized""#,
        InstructionError::UninitializedAccount => br#""UninitializedAccount""#,
        InstructionError::UnbalancedInstruction => br#""UnbalancedInstruction""#,
        InstructionError::ModifiedProgramId => br#""ModifiedProgramId""#,
        InstructionError::ExternalAccountLamportSpend => br#""ExternalAccountLamportSpend""#,
        InstructionError::ExternalAccountDataModified => br#""ExternalAccountDataModified""#,
        InstructionError::ReadonlyLamportChange => br#""ReadonlyLamportChange""#,
        InstructionError::ReadonlyDataModified => br#""ReadonlyDataModified""#,
        InstructionError::DuplicateAccountIndex => br#""DuplicateAccountIndex""#,
        InstructionError::ExecutableModified => br#""ExecutableModified""#,
        InstructionError::RentEpochModified => br#""RentEpochModified""#,
        InstructionError::NotEnoughAccountKeys => br#""NotEnoughAccountKeys""#,
        InstructionError::AccountDataSizeChanged => br#""AccountDataSizeChanged""#,
        InstructionError::AccountNotExecutable => br#""AccountNotExecutable""#,
        InstructionError::AccountBorrowFailed => br#""AccountBorrowFailed""#,
        InstructionError::AccountBorrowOutstanding => br#""AccountBorrowOutstanding""#,
        InstructionError::DuplicateAccountOutOfSync => br#""DuplicateAccountOutOfSync""#,
        InstructionError::Custom(code) => {
            w.raw(b"{\"Custom\":");
            w.u64(u64::from(*code));
            w.raw(b"}");
            return Ok(());
        }
        InstructionError::InvalidError => br#""InvalidError""#,
        InstructionError::ExecutableDataModified => br#""ExecutableDataModified""#,
        InstructionError::ExecutableLamportChange => br#""ExecutableLamportChange""#,
        InstructionError::ExecutableAccountNotRentExempt => br#""ExecutableAccountNotRentExempt""#,
        InstructionError::UnsupportedProgramId => br#""UnsupportedProgramId""#,
        InstructionError::CallDepth => br#""CallDepth""#,
        InstructionError::MissingAccount => br#""MissingAccount""#,
        InstructionError::ReentrancyNotAllowed => br#""ReentrancyNotAllowed""#,
        InstructionError::MaxSeedLengthExceeded => br#""MaxSeedLengthExceeded""#,
        InstructionError::InvalidSeeds => br#""InvalidSeeds""#,
        InstructionError::InvalidRealloc => br#""InvalidRealloc""#,
        InstructionError::ComputationalBudgetExceeded => br#""ComputationalBudgetExceeded""#,
        InstructionError::PrivilegeEscalation => br#""PrivilegeEscalation""#,
        InstructionError::ProgramEnvironmentSetupFailure => br#""ProgramEnvironmentSetupFailure""#,
        InstructionError::ProgramFailedToComplete => br#""ProgramFailedToComplete""#,
        InstructionError::ProgramFailedToCompile => br#""ProgramFailedToCompile""#,
        InstructionError::Immutable => br#""Immutable""#,
        InstructionError::IncorrectAuthority => br#""IncorrectAuthority""#,
        InstructionError::BorshIoError(_) => br#""BorshIoError""#,
        InstructionError::AccountNotRentExempt => br#""AccountNotRentExempt""#,
        InstructionError::InvalidAccountOwner => br#""InvalidAccountOwner""#,
        InstructionError::ArithmeticOverflow => br#""ArithmeticOverflow""#,
        InstructionError::UnsupportedSysvar => br#""UnsupportedSysvar""#,
        InstructionError::IllegalOwner => br#""IllegalOwner""#,
        InstructionError::MaxAccountsDataAllocationsExceeded => {
            br#""MaxAccountsDataAllocationsExceeded""#
        }
        InstructionError::MaxAccountsExceeded => br#""MaxAccountsExceeded""#,
        InstructionError::MaxInstructionTraceLengthExceeded => {
            br#""MaxInstructionTraceLengthExceeded""#
        }
        InstructionError::BuiltinProgramsMustConsumeComputeUnits => {
            br#""BuiltinProgramsMustConsumeComputeUnits""#
        }
    };
    w.raw(raw);
    Ok(())
}
