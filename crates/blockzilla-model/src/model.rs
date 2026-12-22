use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Maximum item count encoded by one canonical Solana short vector.
pub const MAX_CANONICAL_SHORT_VEC_ITEMS: usize = u16::MAX as usize;
/// Maximum required-signer count encoded by the message header.
pub const MAX_CANONICAL_REQUIRED_SIGNERS: usize = u8::MAX as usize;

/// A reason why one part of a source transaction is not exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageReason {
    MetadataAbsent,
    RawTransaction,
    RawMetadata,
    InvalidReference,
    AmbiguousInstructionData,
    InstructionDataUnavailable,
    ProjectionNotRequested,
    UnsupportedInstruction,
    SourceUnverified,
    NonContiguousHistory,
    Other,
}

/// Transaction execution state recorded by the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum ExecutionStatus {
    Succeeded,
    Failed,
    Unknown(CoverageReason),
}

/// Coverage of recorded inner instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum CpiCoverage {
    Complete,
    NotRecorded,
    Unknown(CoverageReason),
}

/// Coverage of outer instructions and their account references.
///
/// `Complete` means that each reference is valid and can resolve. A request can
/// still omit the resolved account-key values from canonical output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum InstructionCoverage {
    Complete,
    Unknown(CoverageReason),
}

/// Coverage of the exact source bytes for one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum InstructionDataCoverage {
    Exact,
    NotRequested,
    Unknown(CoverageReason),
}

/// Coverage of recorded pre- and post-token balances.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "reason")]
pub enum TokenBalanceCoverage {
    Complete,
    NotRequested,
    Unknown(CoverageReason),
}

/// The side of a recorded transaction token balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenBalanceSide {
    Pre,
    Post,
}

/// One source-neutral recorded token balance.
///
/// `balance_index` is the position in the source pre- or post-balance list.
/// It stays stable when a request selects only one mint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedTokenBalance {
    pub side: TokenBalanceSide,
    pub balance_index: u32,
    pub account_index: u32,
    pub mint: Option<[u8; 32]>,
    pub owner: Option<[u8; 32]>,
    pub token_program: Option<[u8; 32]>,
    pub amount: u64,
    pub decimals: u8,
}

/// Stable source coordinates for one outer or inner instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionCoordinate {
    /// Zero-based position in the canonical instruction stream.
    pub order: u32,
    /// Zero-based top-level instruction index.
    pub outer_index: u32,
    /// Zero-based position in the recorded inner list for `outer_index`.
    /// `None` identifies the outer instruction itself.
    pub inner_index: Option<u32>,
    /// Runtime stack height when the source records it.
    pub stack_height: Option<u32>,
}

/// One validated instruction projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedInstruction {
    pub coordinate: InstructionCoordinate,
    /// None when program identity was not selected by the request. This is
    /// deliberately not a zero public key (which identifies System Program).
    pub program_id: Option<[u8; 32]>,
    /// Account public keys in the instruction account-index order.
    ///
    /// Compact V2, Indexer V3, and CAR leave this empty when
    /// `ScanRequest::include_instruction_accounts` is false. Program identity
    /// is separately selected; coordinates always remain exact.
    pub accounts: Vec<[u8; 32]>,
    pub data_coverage: InstructionDataCoverage,
    pub data: Vec<u8>,
}

/// Canonical identity for one block row in an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    pub epoch: u64,
    pub block_ordinal: u32,
    pub slot: u64,
}

/// Canonical identity and coverage state for one transaction in a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionHeader {
    pub tx_index: u32,
    pub status: ExecutionStatus,
    /// Zero-based outer instruction that returned `InstructionError`.
    ///
    /// This is present only when the source records an exact failed outer
    /// instruction index. Other transaction failures keep this value absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_outer_instruction_index: Option<u32>,
    pub instruction_coverage: InstructionCoverage,
    pub cpi_coverage: CpiCoverage,
}

/// Owned transaction projection produced by a format adapter.
///
/// This type does not implement Serde. The fixed 64-byte signature is a wire
/// identity, and applications must select their own text or binary encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTransaction {
    pub header: TransactionHeader,
    pub primary_signature: Option<[u8; 64]>,
    /// Required signer public keys in message order.
    pub required_signers: Vec<[u8; 32]>,
    pub instructions: Vec<ResolvedInstruction>,
    pub token_balance_coverage: TokenBalanceCoverage,
    pub token_balances: Vec<RecordedTokenBalance>,
}

impl CanonicalTransaction {
    pub(crate) fn validate(&self, expected_tx_index: u32) -> Result<()> {
        if self.header.tx_index != expected_tx_index {
            return Err(Error::InvalidTransaction(format!(
                "transaction index is {}, expected {expected_tx_index}",
                self.header.tx_index
            )));
        }
        if !matches!(self.header.status, ExecutionStatus::Failed)
            && self.header.failed_outer_instruction_index.is_some()
        {
            return Err(Error::InvalidTransaction(
                "a non-failed transaction has a failed outer instruction index".into(),
            ));
        }
        if self.required_signers.len() > MAX_CANONICAL_REQUIRED_SIGNERS {
            return Err(Error::InvalidTransaction(format!(
                "required signer count {} exceeds the canonical u8 limit",
                self.required_signers.len()
            )));
        }
        if self.instructions.len() > MAX_CANONICAL_SHORT_VEC_ITEMS {
            return Err(Error::InvalidTransaction(format!(
                "instruction count {} exceeds the canonical short-vector limit",
                self.instructions.len()
            )));
        }
        if !matches!(self.token_balance_coverage, TokenBalanceCoverage::Complete)
            && !self.token_balances.is_empty()
        {
            return Err(Error::InvalidTransaction(
                "transaction has token balances without complete coverage".into(),
            ));
        }
        if self.token_balances.len() > MAX_CANONICAL_SHORT_VEC_ITEMS * 2 {
            return Err(Error::InvalidTransaction(format!(
                "token-balance count {} exceeds the canonical pre/post limit",
                self.token_balances.len()
            )));
        }

        let mut expected_outer = 0u32;
        let mut next_inner = None;

        for (position, instruction) in self.instructions.iter().enumerate() {
            let coordinate = instruction.coordinate;
            let expected_order = u32::try_from(position)
                .map_err(|_| Error::InvalidTransaction("instruction count exceeds u32".into()))?;
            if coordinate.order != expected_order {
                return Err(Error::InvalidTransaction(format!(
                    "instruction order is {}, expected {expected_order}",
                    coordinate.order
                )));
            }
            if !matches!(instruction.data_coverage, InstructionDataCoverage::Exact)
                && !instruction.data.is_empty()
            {
                return Err(Error::InvalidTransaction(
                    "instruction has bytes without exact data coverage".into(),
                ));
            }
            if instruction.accounts.len() > MAX_CANONICAL_SHORT_VEC_ITEMS {
                return Err(Error::InvalidTransaction(format!(
                    "instruction {} account count {} exceeds the canonical short-vector limit",
                    coordinate.order,
                    instruction.accounts.len()
                )));
            }
            if instruction.data.len() > MAX_CANONICAL_SHORT_VEC_ITEMS {
                return Err(Error::InvalidTransaction(format!(
                    "instruction {} data length {} exceeds the canonical short-vector limit",
                    coordinate.order,
                    instruction.data.len()
                )));
            }

            match coordinate.inner_index {
                None => {
                    if coordinate.outer_index != expected_outer {
                        return Err(Error::InvalidTransaction(format!(
                            "outer instruction index is {}, expected {expected_outer}",
                            coordinate.outer_index
                        )));
                    }
                    if coordinate.stack_height.is_some() {
                        return Err(Error::InvalidTransaction(
                            "outer instruction has an inner stack height".into(),
                        ));
                    }
                    expected_outer = expected_outer.checked_add(1).ok_or_else(|| {
                        Error::InvalidTransaction("outer instruction index overflow".into())
                    })?;
                    next_inner = Some((coordinate.outer_index, 0u32));
                }
                Some(inner_index) => {
                    let Some((inner_outer, expected_inner)) = next_inner else {
                        return Err(Error::InvalidTransaction(
                            "inner instruction does not follow an outer instruction".into(),
                        ));
                    };
                    if coordinate.outer_index != inner_outer || inner_index != expected_inner {
                        return Err(Error::InvalidTransaction(format!(
                            "inner coordinate is ({}, {inner_index}), expected ({inner_outer}, {expected_inner})",
                            coordinate.outer_index
                        )));
                    }
                    if coordinate.stack_height == Some(0) {
                        return Err(Error::InvalidTransaction(
                            "inner instruction stack height is zero".into(),
                        ));
                    }
                    if let Some(failed) = self.header.failed_outer_instruction_index
                        && coordinate.outer_index > failed
                    {
                        return Err(Error::InvalidTransaction(format!(
                            "transaction {}: inner instruction belongs to outer index {}, after failed outer index {failed}",
                            self.header.tx_index, coordinate.outer_index
                        )));
                    }
                    next_inner = Some((
                        inner_outer,
                        expected_inner.checked_add(1).ok_or_else(|| {
                            Error::InvalidTransaction("inner instruction index overflow".into())
                        })?,
                    ));
                }
            }
        }
        if matches!(
            self.header.instruction_coverage,
            InstructionCoverage::Complete
        ) && let Some(failed) = self.header.failed_outer_instruction_index
            && failed >= expected_outer
        {
            return Err(Error::InvalidTransaction(format!(
                "failed outer instruction index {failed} is outside {expected_outer} complete outer instructions"
            )));
        }
        Ok(())
    }

    fn as_view(&self, block: BlockHeader) -> TransactionView<'_> {
        TransactionView {
            block,
            header: self.header,
            primary_signature: self.primary_signature.as_ref(),
            required_signers: &self.required_signers,
            instructions: &self.instructions,
            token_balance_coverage: self.token_balance_coverage,
            token_balances: &self.token_balances,
        }
    }
}

/// One owned block projection. Empty blocks are valid and are published.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockCounts {
    pub transactions: u64,
    pub instructions: u64,
    pub recorded_inner_instructions: u64,
    pub incomplete_instructions: u64,
    pub incomplete_cpi: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalBlock {
    /// Set only for an explicit count request; the transaction vector stays empty.
    pub counts: Option<BlockCounts>,
    pub header: BlockHeader,
    pub transactions: Vec<CanonicalTransaction>,
}

impl CanonicalBlock {
    pub fn transaction_count(&self) -> u64 {
        self.counts
            .map_or(self.transactions.len() as u64, |c| c.transactions)
    }
    /// Validate dense transaction indexes and canonical instruction order.
    pub fn validate(&self) -> Result<()> {
        for (position, transaction) in self.transactions.iter().enumerate() {
            let expected_tx_index = u32::try_from(position)
                .map_err(|_| Error::InvalidTransaction("transaction count exceeds u32".into()))?;
            transaction.validate(expected_tx_index)?;
        }
        Ok(())
    }

    pub fn as_view(&self) -> BlockView<'_> {
        BlockView {
            counts: self.counts,
            header: self.header,
            transactions: &self.transactions,
        }
    }
}

/// Borrowed block projection passed to an application sink.
#[derive(Debug, Clone, Copy)]
pub struct BlockView<'a> {
    pub counts: Option<BlockCounts>,
    pub header: BlockHeader,
    pub transactions: &'a [CanonicalTransaction],
}

impl<'a> BlockView<'a> {
    /// Iterate over transactions with the containing block identity attached.
    pub fn transaction_views(
        &self,
    ) -> impl ExactSizeIterator<Item = TransactionView<'a>> + DoubleEndedIterator + 'a {
        let header = self.header;
        self.transactions
            .iter()
            .map(move |transaction| transaction.as_view(header))
    }
}

/// Borrowed transaction projection used by the short transaction helper.
#[derive(Debug, Clone, Copy)]
pub struct TransactionView<'a> {
    pub block: BlockHeader,
    pub header: TransactionHeader,
    pub primary_signature: Option<&'a [u8; 64]>,
    pub required_signers: &'a [[u8; 32]],
    pub instructions: &'a [ResolvedInstruction],
    pub token_balance_coverage: TokenBalanceCoverage,
    pub token_balances: &'a [RecordedTokenBalance],
}
