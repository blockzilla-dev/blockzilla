//! Bounded semantic projection of Compact V2 transaction metadata.
//!
//! The projector keeps only execution status, CPI instructions, and loaded
//! addresses. All other metadata lanes are parsed and validated without
//! retaining their vectors, strings, or byte buffers. A projector is bound to
//! one generation schema. It never probes another schema for one record.
//! Exact source fields, including retained Archive V3 planes, may contain
//! padded LEB128 integers. `CurrentTypedError` selects the error schema, not
//! integer minimality; semantic, input, and allocation bounds are unchanged.

use blockzilla_compact::{
    CompactInnerInstruction, CompactMetaV1, CompactReturnData, CompactReward, CompactTokenBalance,
    DataArray,
};
use blockzilla_primitives::{CompactPubkey, HistoricalSourceWincodeLeb128Config};
use blockzilla_program_logs::{
    program_logs::system_program::PubkeyOrString, program_logs::system_program::SystemAddress,
    program_logs::system_program::SystemProgramLog, program_logs::token_2022::Token2022Log,
};
use thiserror::Error;
use wincode::{ReadResult, SchemaRead, error::invalid_tag_encoding, io::Reader};

use crate::{CompactV2MetadataSchema, message_projection::ProjectedCompactV2Message};

type Cfg = HistoricalSourceWincodeLeb128Config;

/// Compact message account indexes are one byte wide.
pub const MAX_COMPACT_V2_METADATA_ACCOUNTS: usize = u8::MAX as usize + 1;
/// A transaction-error instruction index is one byte wide.
pub const MAX_COMPACT_V2_TOP_LEVEL_INSTRUCTIONS: usize = u8::MAX as usize + 1;
/// Independent safety limit for all CPI instructions in one metadata record.
pub const MAX_COMPACT_V2_CPI_INSTRUCTIONS: usize = 1 << 16;

const MAX_COMPACT_V2_CPI_ACCOUNTS_PER_INSTRUCTION: usize = 1 << 16;
const MAX_ERROR_BYTES: usize = 1 << 16;
const MAX_INNER_DATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOG_TABLE_ITEMS: usize = 1 << 20;

#[derive(Debug, Error)]
pub enum CompactV2MetadataProjectionError {
    #[error("Compact V2 metadata wire decode failed: {0}")]
    Decode(#[from] wincode::error::ReadError),

    #[error("Compact V2 metadata has {0} trailing bytes")]
    TrailingBytes(usize),

    #[error("Compact V2 split metadata {plane} plane has {remaining} trailing bytes")]
    SplitPlaneTrailingBytes {
        plane: &'static str,
        remaining: usize,
    },
}

pub type CompactV2MetadataProjectionResult<T> =
    std::result::Result<T, CompactV2MetadataProjectionError>;

/// Message facts that bound references stored in one metadata record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2MetadataProjectionLimits {
    pub total_message_accounts: usize,
    pub top_level_instruction_count: usize,
    /// Exact writable lookup count from the projected message.
    pub expected_loaded_writable: usize,
    /// Exact readonly lookup count from the projected message.
    pub expected_loaded_readonly: usize,
}

impl CompactV2MetadataProjectionLimits {
    /// Bind metadata limits to an already validated message projection.
    /// Legacy and V1 messages supply zero for both loaded-address counts.
    pub fn for_message(message: &ProjectedCompactV2Message<'_>) -> Self {
        message.count_limits()
    }
}

/// The archived execution result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactV2ExecutionStatus {
    Succeeded,
    Failed {
        /// Present only for `TransactionError::InstructionError`.
        failed_outer_instruction_index: Option<u8>,
    },
}

impl CompactV2ExecutionStatus {
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Succeeded)
    }

    pub const fn failed_outer_instruction_index(self) -> Option<u8> {
        match self {
            Self::Failed {
                failed_outer_instruction_index,
            } => failed_outer_instruction_index,
            Self::Succeeded => None,
        }
    }
}

/// One CPI instruction. Account and instruction-data bytes borrow the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectedCompactV2InnerInstruction<'de> {
    pub program_id_index: u32,
    pub accounts: &'de [u8],
    pub data: &'de [u8],
    pub stack_height: Option<u32>,
}

/// The CPI instructions executed by one outer instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedCompactV2InnerInstructionGroup<'de> {
    pub outer_instruction_index: u32,
    pub instructions: Vec<ProjectedCompactV2InnerInstruction<'de>>,
}

/// The selected metadata graph needed by instruction-based readers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedCompactV2Metadata<'de> {
    pub execution_status: CompactV2ExecutionStatus,
    /// This preserves the wire distinction between `None` and `Some([])`.
    pub inner_instructions: Option<Vec<ProjectedCompactV2InnerInstructionGroup<'de>>>,
    pub loaded_writable_addresses: Vec<CompactPubkey>,
    pub loaded_readonly_addresses: Vec<CompactPubkey>,
}

/// Recorded token-balance rows selected from one transaction metadata record.
#[derive(Debug, Default, Clone)]
pub struct ProjectedCompactV2TokenBalances {
    pub pre: Vec<CompactTokenBalance>,
    pub post: Vec<CompactTokenBalance>,
}

/// A generation-bound Compact V2 metadata projector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactV2MetadataProjector {
    schema: CompactV2MetadataSchema,
    registry_entries: u32,
}

/// Counts from validated metadata, without a retained CPI or loaded-key graph.
#[derive(Debug, Clone, Copy)]
pub struct MetadataCounts {
    pub execution_status: CompactV2ExecutionStatus,
    pub inner: Option<(u64, u64)>, // groups, instructions; None means not recorded
}

#[derive(Clone, Copy)]
enum LamportBalancePolicy {
    ResolvedMessageAccounts,
    OpaqueHistorical,
}

impl CompactV2MetadataProjector {
    pub const fn new(schema: CompactV2MetadataSchema, registry_entries: u32) -> Self {
        Self {
            schema,
            registry_entries,
        }
    }

    pub const fn schema(self) -> CompactV2MetadataSchema {
        self.schema
    }

    pub const fn registry_entries(self) -> u32 {
        self.registry_entries
    }

    /// Project and validate one complete metadata record.
    pub fn project<'de>(
        self,
        bytes: &'de [u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<ProjectedCompactV2Metadata<'de>> {
        self.project_impl(
            bytes,
            limits,
            None,
            LamportBalancePolicy::ResolvedMessageAccounts,
        )
    }

    /// Project execution, CPI, and loaded keys for activity counts, without
    /// interpreting lamport-balance positions as message account positions.
    ///
    /// Historical records can contain more lamport balances than message
    /// accounts (for example mainnet slot 24005334, transaction 70: five
    /// balances and three legacy message accounts). Both complete vectors
    /// remain wire-validated, capped at 256 entries and by remaining input,
    /// and must have matching lengths. Their values are never retained or
    /// assigned to keys. Every other field keeps the strict message-derived
    /// limits, registry checks, and full-record exhaustion checks.
    ///
    /// Use [`Self::project`] when exact balance/account correspondence is
    /// required. This method does not establish that correspondence.
    pub fn project_for_activity<'de>(
        self,
        bytes: &'de [u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<ProjectedCompactV2Metadata<'de>> {
        self.project_impl(bytes, limits, None, LamportBalancePolicy::OpaqueHistorical)
    }

    /// Test loaded keys and, when requested, token owners as compact
    /// references. Validate the complete record without retaining any
    /// instructions, logs, balances, or addresses.
    ///
    /// When token owners are requested, require the exact lamport-balance
    /// counts used by [`Self::project_token_balances`]. Otherwise use the
    /// opaque historical policy from [`Self::project_for_activity`]. Use
    /// the two detailed projectors on error if a caller needs independent
    /// loaded-key and token-balance results. An error is not a negative match.
    pub fn match_wallet_accounts(
        self,
        bytes: &[u8],
        limits: CompactV2MetadataProjectionLimits,
        match_token_owners: bool,
        mut matches: impl FnMut(CompactPubkey) -> bool,
    ) -> CompactV2MetadataProjectionResult<bool> {
        let mut cursor = bytes;
        let balance_policy = if match_token_owners {
            LamportBalancePolicy::ResolvedMessageAccounts
        } else {
            LamportBalancePolicy::OpaqueHistorical
        };
        self.read_prefix(&mut cursor, limits, balance_policy)?;
        skip_inner_instruction_groups(&mut cursor, limits)?;
        skip_logs(&mut cursor, self.registry_entries)?;
        let mut matched = false;
        for _ in 0..2 {
            visit_token_owners(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
                |key| {
                    matched = matched || (match_token_owners && matches(key));
                },
            )?;
        }
        skip_rewards(&mut cursor, self.registry_entries)?;
        for count in [
            limits.expected_loaded_writable,
            limits.expected_loaded_readonly,
        ] {
            visit_loaded_addresses(&mut cursor, count, self.registry_entries, |key| {
                matched = matched || matches(key);
            })?;
        }
        finish_metadata(&mut cursor, self.registry_entries)?;
        Ok(matched)
    }

    /// Validate the ranges, table references and UTF-8 required to render the
    /// log stream without allocating or formatting it. Other metadata fields
    /// after the log stream do not affect this validation.
    pub fn validate_log_render_bounds(
        self,
        bytes: &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<()> {
        let mut cursor = bytes;
        self.read_prefix(&mut cursor, limits, LamportBalancePolicy::OpaqueHistorical)?;
        skip_inner_instruction_groups(&mut cursor, limits)?;
        skip_logs(&mut cursor, self.registry_entries)?;
        Ok(())
    }

    pub fn count(
        &self,
        bytes: &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<MetadataCounts> {
        let mut inner = None;
        let metadata = self.project_impl(
            bytes,
            limits,
            Some(&mut inner),
            LamportBalancePolicy::ResolvedMessageAccounts,
        )?;
        Ok(MetadataCounts {
            execution_status: metadata.execution_status,
            inner,
        })
    }

    fn project_impl<'de>(
        self,
        bytes: &'de [u8],
        limits: CompactV2MetadataProjectionLimits,
        counts: Option<&mut Option<(u64, u64)>>,
        balance_policy: LamportBalancePolicy,
    ) -> CompactV2MetadataProjectionResult<ProjectedCompactV2Metadata<'de>> {
        let count_only = counts.is_some();
        let mut cursor = bytes;
        let execution_status = self.read_prefix(&mut cursor, limits, balance_policy)?;

        let inner_instructions = if let Some(counts) = counts {
            *counts = skip_inner_instruction_groups(&mut cursor, limits)?;
            None
        } else {
            read_inner_instruction_groups(&mut cursor, limits)?
        };
        skip_logs(&mut cursor, self.registry_entries)?;
        skip_token_balances(
            &mut cursor,
            limits.total_message_accounts,
            self.registry_entries,
        )?;
        skip_token_balances(
            &mut cursor,
            limits.total_message_accounts,
            self.registry_entries,
        )?;
        skip_rewards(&mut cursor, self.registry_entries)?;

        let loaded_writable_addresses = if count_only {
            skip_loaded_addresses(
                &mut cursor,
                limits.expected_loaded_writable,
                self.registry_entries,
            )?;
            Vec::new()
        } else {
            read_loaded_addresses(
                &mut cursor,
                limits.expected_loaded_writable,
                self.registry_entries,
            )?
        };
        let loaded_readonly_addresses = if count_only {
            skip_loaded_addresses(
                &mut cursor,
                limits.expected_loaded_readonly,
                self.registry_entries,
            )?;
            Vec::new()
        } else {
            read_loaded_addresses(
                &mut cursor,
                limits.expected_loaded_readonly,
                self.registry_entries,
            )?
        };

        finish_metadata(&mut cursor, self.registry_entries)?;

        Ok(ProjectedCompactV2Metadata {
            execution_status,
            inner_instructions,
            loaded_writable_addresses,
            loaded_readonly_addresses,
        })
    }

    fn read_prefix(
        self,
        cursor: &mut &[u8],
        limits: CompactV2MetadataProjectionLimits,
        balance_policy: LamportBalancePolicy,
    ) -> ReadResult<CompactV2ExecutionStatus> {
        validate_limits(limits)?;
        let status = match self.schema {
            CompactV2MetadataSchema::CurrentTypedError => {
                read_current_execution_status(cursor, limits)?
            }
            CompactV2MetadataSchema::LegacyRawError => {
                read_legacy_execution_status(cursor, limits)?
            }
        };
        get::<u64>(cursor)?; // fee
        let balance_limit = match balance_policy {
            LamportBalancePolicy::ResolvedMessageAccounts => limits.total_message_accounts,
            LamportBalancePolicy::OpaqueHistorical => MAX_COMPACT_V2_METADATA_ACCOUNTS,
        };
        let pre = skip_balances(cursor, balance_limit)?;
        let post = skip_balances(cursor, balance_limit)?;
        match balance_policy {
            LamportBalancePolicy::ResolvedMessageAccounts
                if pre != limits.total_message_accounts
                    || post != limits.total_message_accounts =>
            {
                return Err(wincode::error::invalid_value(
                    "pre- and post-balance counts do not equal resolved message accounts",
                ));
            }
            LamportBalancePolicy::OpaqueHistorical if pre != post => {
                return Err(wincode::error::invalid_value(
                    "opaque historical pre- and post-balance counts differ",
                ));
            }
            _ => {}
        }
        Ok(status)
    }

    /// Project only recorded pre- and post-token balances from one complete
    /// Compact V2 metadata record.
    ///
    /// Other fields are parsed and validated without retaining their vectors.
    pub fn project_token_balances(
        self,
        bytes: &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<ProjectedCompactV2TokenBalances> {
        let mut output = ProjectedCompactV2TokenBalances::default();
        self.project_token_balances_reusing(bytes, limits, &mut output)?;
        Ok(output)
    }

    /// Retain bounded worker-owned storage, not a new pair of lists per transaction.
    /// Read `output` only after this method returns successfully.
    pub fn project_token_balances_reusing(
        self,
        bytes: &[u8],
        limits: CompactV2MetadataProjectionLimits,
        output: &mut ProjectedCompactV2TokenBalances,
    ) -> CompactV2MetadataProjectionResult<()> {
        self.project_token_balances_and_status_reusing(bytes, limits, output, false)
            .map(|_| ())
    }

    /// Validate the complete record once, retaining token rows and the status
    /// facts needed to check transaction-row flags. Omitted failed balances
    /// are still parsed and validated, without retaining their rows.
    pub fn project_token_balances_and_status_reusing(
        self,
        bytes: &[u8],
        limits: CompactV2MetadataProjectionLimits,
        output: &mut ProjectedCompactV2TokenBalances,
        omit_failed_balances: bool,
    ) -> CompactV2MetadataProjectionResult<MetadataCounts> {
        output.pre.clear();
        output.post.clear();
        let mut cursor = bytes;
        let execution_status = self.read_prefix(
            &mut cursor,
            limits,
            LamportBalancePolicy::ResolvedMessageAccounts,
        )?;

        let inner = skip_inner_instruction_groups(&mut cursor, limits)?;
        skip_logs(&mut cursor, self.registry_entries)?;
        if omit_failed_balances && !execution_status.is_success() {
            skip_token_balances(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
            )?;
            skip_token_balances(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
            )?;
        } else {
            read_token_balances_into(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
                &mut output.pre,
            )?;
            read_token_balances_into(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
                &mut output.post,
            )?;
        }
        skip_rewards(&mut cursor, self.registry_entries)?;
        skip_loaded_addresses(
            &mut cursor,
            limits.expected_loaded_writable,
            self.registry_entries,
        )?;
        skip_loaded_addresses(
            &mut cursor,
            limits.expected_loaded_readonly,
            self.registry_entries,
        )?;
        finish_metadata(&mut cursor, self.registry_entries)?;
        Ok(MetadataCounts {
            execution_status,
            inner,
        })
    }

    /// Project the exact token-balance plane retained by Indexer V3.
    pub fn project_split_token_balances(
        self,
        token_balances: &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<ProjectedCompactV2TokenBalances> {
        let mut output = ProjectedCompactV2TokenBalances::default();
        self.project_split_token_balances_reusing(token_balances, limits, &mut output)?;
        Ok(output)
    }

    pub fn project_split_token_balances_reusing(
        self,
        token_balances: &[u8],
        limits: CompactV2MetadataProjectionLimits,
        output: &mut ProjectedCompactV2TokenBalances,
    ) -> CompactV2MetadataProjectionResult<()> {
        validate_limits(limits)?;
        let mut cursor = token_balances;
        read_token_balances_into(
            &mut cursor,
            limits.total_message_accounts,
            self.registry_entries,
            &mut output.pre,
        )?;
        read_token_balances_into(
            &mut cursor,
            limits.total_message_accounts,
            self.registry_entries,
            &mut output.post,
        )?;
        require_split_plane_consumed("token-balances", cursor)?;
        Ok(())
    }

    /// Read status from the V3 outcome plane without loading instruction planes.
    /// Validate the complete outcome, including its trailing fields.
    pub fn project_split_outcome(
        self,
        outcome: &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<CompactV2ExecutionStatus> {
        validate_limits(limits)?;
        let mut cursor = outcome;
        let status = match self.schema {
            CompactV2MetadataSchema::CurrentTypedError => {
                read_current_execution_status(&mut cursor, limits)?
            }
            CompactV2MetadataSchema::LegacyRawError => {
                read_legacy_execution_status(&mut cursor, limits)?
            }
        };
        get::<u64>(&mut cursor)?; // fee
        skip_return_data(&mut cursor, self.registry_entries)?;
        get::<Option<u64>>(&mut cursor)?; // compute_units_consumed
        get::<Option<u64>>(&mut cursor)?; // cost_units
        require_split_plane_consumed("outcome", cursor)?;
        Ok(status)
    }

    /// Project the three semantic metadata planes retained by Indexer V3.
    ///
    /// `outcome` is the exact concatenation of the original error, fee,
    /// return-data, compute-unit, and cost-unit fields. `loaded_addresses` is
    /// the exact concatenation of the writable and readonly loaded-address
    /// vectors. `inner_instructions` is the exact encoded optional CPI field.
    /// Each plane must be complete and have no trailing bytes.
    ///
    /// This helper validates only these retained planes. It makes no claim
    /// about the semantic content of the other Indexer V3 metadata planes.
    pub fn project_split_planes<'de>(
        self,
        outcome: &'de [u8],
        loaded_addresses: &'de [u8],
        inner_instructions: &'de [u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<ProjectedCompactV2Metadata<'de>> {
        validate_limits(limits)?;

        let execution_status = self.project_split_outcome(outcome, limits)?;

        let mut loaded_cursor = loaded_addresses;
        let loaded_writable_addresses = read_loaded_addresses(
            &mut loaded_cursor,
            limits.expected_loaded_writable,
            self.registry_entries,
        )?;
        let loaded_readonly_addresses = read_loaded_addresses(
            &mut loaded_cursor,
            limits.expected_loaded_readonly,
            self.registry_entries,
        )?;
        require_split_plane_consumed("loaded-addresses", loaded_cursor)?;

        let mut inner_cursor = inner_instructions;
        let inner_instructions = read_inner_instruction_groups(&mut inner_cursor, limits)?;
        require_split_plane_consumed("inner-instructions", inner_cursor)?;

        Ok(ProjectedCompactV2Metadata {
            execution_status,
            inner_instructions,
            loaded_writable_addresses,
            loaded_readonly_addresses,
        })
    }

    pub fn count_split_planes(
        self,
        outcome: &[u8],
        loaded: &[u8],
        inner: &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> CompactV2MetadataProjectionResult<MetadataCounts> {
        validate_limits(limits)?;
        let mut cursor = outcome;
        let execution_status = match self.schema {
            CompactV2MetadataSchema::CurrentTypedError => {
                read_current_execution_status(&mut cursor, limits)?
            }
            CompactV2MetadataSchema::LegacyRawError => {
                read_legacy_execution_status(&mut cursor, limits)?
            }
        };
        get::<u64>(&mut cursor)?;
        skip_return_data(&mut cursor, self.registry_entries)?;
        get::<Option<u64>>(&mut cursor)?;
        get::<Option<u64>>(&mut cursor)?;
        require_split_plane_consumed("outcome", cursor)?;
        let mut cursor = loaded;
        skip_loaded_addresses(
            &mut cursor,
            limits.expected_loaded_writable,
            self.registry_entries,
        )?;
        skip_loaded_addresses(
            &mut cursor,
            limits.expected_loaded_readonly,
            self.registry_entries,
        )?;
        require_split_plane_consumed("loaded-addresses", cursor)?;
        let mut cursor = inner;
        let inner = skip_inner_instruction_groups(&mut cursor, limits)?;
        require_split_plane_consumed("inner-instructions", cursor)?;
        Ok(MetadataCounts {
            execution_status,
            inner,
        })
    }

    /// Zero-allocation fast visit of one Compact V2 metadata record for token
    /// event extraction.
    ///
    /// Returns `Ok((false, false))` immediately if execution failed. Otherwise
    /// visits inner CPI instructions (when `visit_inner` is true; `on_inner`
    /// returns `true` when that CPI needs loaded ALT addresses), optionally
    /// visits pre/post token balance `(account_index, mint)` pairs (when
    /// `visit_balances` is true), and fills loaded writable + readonly keys
    /// directly into `accounts_buf[static_account_count..total_message_accounts]`.
    ///
    /// Returns `Ok((true, loaded_populated))`. When neither loaded addresses nor
    /// token balances are needed, returns immediately after reading inner
    /// instructions (skipping logs, balances, rewards, and trailing metadata).
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub fn visit_for_token_events<'de>(
        self,
        bytes: &'de [u8],
        limits: CompactV2MetadataProjectionLimits,
        static_account_count: usize,
        accounts_buf: &mut [CompactPubkey; MAX_COMPACT_V2_METADATA_ACCOUNTS],
        visit_inner: bool,
        visit_balances: bool,
        initial_need_loaded: bool,
        mut on_inner: impl FnMut(u16, u16, &'de [u8], &'de [u8]) -> bool,
        mut on_balance: impl FnMut(u32, CompactPubkey),
    ) -> CompactV2MetadataProjectionResult<(bool, bool)> {
        let mut cursor = bytes;
        let succeeded = self.read_prefix_token_fast(&mut cursor, limits)?;
        if !succeeded {
            return Ok((false, false));
        }

        let mut inner_needs_loaded = false;
        if visit_inner {
            visit_inner_instructions_borrowed(&mut cursor, limits, &mut |o, p, a, d| {
                if on_inner(o, p, a, d) {
                    inner_needs_loaded = true;
                }
            })?;
        } else {
            skip_inner_instruction_groups_fast(&mut cursor, limits)?;
        }

        let has_expected_loaded =
            limits.expected_loaded_writable > 0 || limits.expected_loaded_readonly > 0;
        let need_loaded =
            has_expected_loaded && (initial_need_loaded || inner_needs_loaded || visit_balances);
        if !need_loaded && !visit_balances {
            return Ok((true, false));
        }

        skip_logs_fast(&mut cursor, self.registry_entries)?;

        if visit_balances {
            for _ in 0..2 {
                visit_token_balance_mints(
                    &mut cursor,
                    limits.total_message_accounts,
                    self.registry_entries,
                    &mut on_balance,
                )?;
            }
        } else {
            skip_token_balances_fast(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
            )?;
            skip_token_balances_fast(
                &mut cursor,
                limits.total_message_accounts,
                self.registry_entries,
            )?;
        }

        if !need_loaded {
            return Ok((true, false));
        }

        skip_rewards_fast(&mut cursor, self.registry_entries)?;

        let mut dst = static_account_count;
        for expected in [
            limits.expected_loaded_writable,
            limits.expected_loaded_readonly,
        ] {
            let max_loaded = expected.min(cursor.len());
            let count = read_bounded_len_fast(
                &mut cursor,
                max_loaded,
                "loaded address count exceeds the message lookup count or input bound",
            )?;
            if count != expected {
                return Err(wincode::error::invalid_value(
                    "loaded address count does not equal the projected message lookup count",
                )
                .into());
            }
            for _ in 0..count {
                accounts_buf[dst] = read_compact_pubkey_fast(&mut cursor, self.registry_entries)?;
                dst += 1;
            }
        }

        Ok((true, true))
    }

    #[inline]
    fn read_prefix_token_fast(
        self,
        cursor: &mut &[u8],
        limits: CompactV2MetadataProjectionLimits,
    ) -> ReadResult<bool> {
        validate_limits(limits)?;
        match read_u8_fast(cursor)? {
            0 => {}
            1 => {
                // Validate the error tag cleanly, then signal failure immediately.
                match self.schema {
                    CompactV2MetadataSchema::CurrentTypedError => {
                        read_current_transaction_error(cursor, limits)?;
                    }
                    CompactV2MetadataSchema::LegacyRawError => {
                        let raw = read_bytes_bounded_fast(
                            cursor,
                            MAX_ERROR_BYTES,
                            "legacy transaction-error length exceeds its safety limit",
                        )?;
                        parse_legacy_transaction_error(raw, limits)?;
                    }
                }
                return Ok(false);
            }
            other => return Err(invalid_tag_encoding(other as usize)),
        }
        // Skip fee + pre_balances + post_balances with SWAR LEB128 skipping.
        skip_leb128_u64_n(cursor, 1)?;
        let pre = skip_balances_fast(cursor, MAX_COMPACT_V2_METADATA_ACCOUNTS)?;
        let post = skip_balances_fast(cursor, MAX_COMPACT_V2_METADATA_ACCOUNTS)?;
        if pre != post {
            return Err(wincode::error::invalid_value(
                "opaque historical pre- and post-balance counts differ",
            ));
        }
        Ok(true)
    }
}

#[cold]
fn read_leb128_u32_cold(cursor: &mut &[u8]) -> ReadResult<u32> {
    get::<u32>(cursor)
}

#[cold]
fn read_leb128_u64_cold(cursor: &mut &[u8]) -> ReadResult<u64> {
    get::<u64>(cursor)
}

#[inline(always)]
fn read_u8_fast(cursor: &mut &[u8]) -> ReadResult<u8> {
    if let Some((&b, rest)) = cursor.split_first() {
        *cursor = rest;
        Ok(b)
    } else {
        get::<u8>(cursor)
    }
}

#[inline(always)]
fn read_leb128_u32_fast(cursor: &mut &[u8]) -> ReadResult<u32> {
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

#[inline(always)]
fn read_leb128_u64_fast(cursor: &mut &[u8]) -> ReadResult<u64> {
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

#[inline(always)]
fn read_bounded_len_fast(
    cursor: &mut &[u8],
    maximum: usize,
    error: &'static str,
) -> ReadResult<usize> {
    let len = read_leb128_u64_fast(cursor)?;
    let len = usize::try_from(len).map_err(|_| wincode::error::pointer_sized_decode_error())?;
    if len > maximum {
        return Err(wincode::error::invalid_value(error));
    }
    Ok(len)
}

#[inline(always)]
fn read_bytes_bounded_fast<'de>(
    cursor: &mut &'de [u8],
    maximum: usize,
    error: &'static str,
) -> ReadResult<&'de [u8]> {
    let len = read_bounded_len_fast(cursor, maximum.min(cursor.len()), error)?;
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

#[inline(always)]
fn read_compact_pubkey_fast(
    cursor: &mut &[u8],
    registry_entries: u32,
) -> ReadResult<CompactPubkey> {
    let id = read_leb128_u32_fast(cursor)?;
    if id != 0 {
        if id > registry_entries {
            return Err(wincode::error::invalid_value(
                "pubkey registry ID is outside the admitted registry",
            ));
        }
        return Ok(CompactPubkey::Id(id));
    }
    Ok(CompactPubkey::Raw(cursor.take_array::<32>()?))
}

#[inline(always)]
fn skip_compact_pubkey_fast(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    let id = read_leb128_u32_fast(cursor)?;
    if id != 0 {
        if id > registry_entries {
            return Err(wincode::error::invalid_value(
                "pubkey registry ID is outside the admitted registry",
            ));
        }
        return Ok(());
    }
    let _ = cursor.take_array::<32>()?;
    Ok(())
}

#[inline(always)]
fn read_optional_pubkey_fast(
    cursor: &mut &[u8],
    registry_entries: u32,
) -> ReadResult<Option<CompactPubkey>> {
    match read_u8_fast(cursor)? {
        0 => Ok(None),
        1 => Ok(Some(read_compact_pubkey_fast(cursor, registry_entries)?)),
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

#[inline(always)]
fn skip_optional_pubkey_fast(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    match read_u8_fast(cursor)? {
        0 => Ok(()),
        1 => skip_compact_pubkey_fast(cursor, registry_entries),
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

/// SWAR 8-bytes-at-a-time skipper for `count` historical-source LEB128 `u64`s.
///
/// Any LEB128 integer finishing within 1..=8 bytes carries at most 56 payload
/// bits (cannot overflow `u64`), 9 bytes carries at most 63 bits, and a 10th
/// byte must be `<= 1`. Truncated or overflowing inputs delegate to `get::<u64>`
/// for exact error reporting.
#[inline]
fn skip_leb128_u64_n(cursor: &mut &[u8], mut remaining: usize) -> ReadResult<()> {
    let mut s = *cursor;
    while remaining > 0 {
        if s.len() >= 8 {
            let word = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            let mut term = (!word) & 0x8080_8080_8080_8080;
            let k = term.count_ones() as usize;
            if k > 0 {
                if k <= remaining {
                    let end = ((63 - term.leading_zeros()) >> 3) as usize + 1;
                    s = &s[end..];
                    remaining -= k;
                    continue;
                }
                for _ in 1..remaining {
                    term &= term - 1;
                }
                let end = (term.trailing_zeros() >> 3) as usize + 1;
                s = &s[end..];
                break;
            }
            // All 8 bytes have continuation bits set: integer is 9 or 10 bytes.
            if s.len() >= 9 && s[8] < 0x80 {
                s = &s[9..];
                remaining -= 1;
                continue;
            }
            if s.len() >= 10 && s[9] <= 1 {
                s = &s[10..];
                remaining -= 1;
                continue;
            }
        }
        *cursor = s;
        read_leb128_u64_cold(cursor)?;
        s = *cursor;
        remaining -= 1;
    }
    *cursor = s;
    Ok(())
}

#[inline]
fn skip_balances_fast(cursor: &mut &[u8], maximum: usize) -> ReadResult<usize> {
    let count = read_bounded_len_fast(
        cursor,
        maximum.min(cursor.len()),
        "balance count exceeds total message account count",
    )?;
    skip_leb128_u64_n(cursor, count)?;
    Ok(count)
}

#[inline]
fn read_inner_instruction_fast<'de>(
    cursor: &mut &'de [u8],
    total_message_accounts: usize,
) -> ReadResult<(u32, &'de [u8], &'de [u8])> {
    let program_id_index = read_leb128_u32_fast(cursor)?;
    if (program_id_index as usize) >= total_message_accounts {
        return Err(wincode::error::invalid_value(
            "CPI program index is outside resolved message accounts",
        ));
    }
    let accounts = read_bytes_bounded_fast(
        cursor,
        MAX_COMPACT_V2_CPI_ACCOUNTS_PER_INSTRUCTION,
        "CPI account-index count exceeds its safety or input bound",
    )?;
    if total_message_accounts < 256
        && accounts
            .iter()
            .any(|index| usize::from(*index) >= total_message_accounts)
    {
        return Err(wincode::error::invalid_value(
            "CPI account index is outside resolved message accounts",
        ));
    }
    let data = read_bytes_bounded_fast(
        cursor,
        MAX_INNER_DATA_BYTES,
        "CPI data length exceeds its safety limit",
    )?;
    match read_u8_fast(cursor)? {
        0 => {}
        1 => {
            if read_leb128_u32_fast(cursor)? == 0 {
                return Err(wincode::error::invalid_value(
                    "CPI stack height cannot be zero",
                ));
            }
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok((program_id_index, accounts, data))
}

fn skip_inner_instruction_groups_fast(
    cursor: &mut &[u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<()> {
    match read_u8_fast(cursor)? {
        0 => Ok(()),
        1 => {
            let group_maximum = limits.top_level_instruction_count.min(cursor.len() / 2);
            let group_count = read_bounded_len_fast(
                cursor,
                group_maximum,
                "CPI group count exceeds its semantic or input bound",
            )?;
            let mut previous_index = None;
            let mut total_instructions = 0usize;
            for _ in 0..group_count {
                let outer_instruction_index = read_leb128_u32_fast(cursor)?;
                if (outer_instruction_index as usize) >= limits.top_level_instruction_count {
                    return Err(wincode::error::invalid_value(
                        "CPI group index is outside top-level instructions",
                    ));
                }
                if previous_index.is_some_and(|previous| outer_instruction_index <= previous) {
                    return Err(wincode::error::invalid_value(
                        "CPI group indexes are not strictly increasing and unique",
                    ));
                }
                previous_index = Some(outer_instruction_index);
                let remaining_instruction_cap = MAX_COMPACT_V2_CPI_INSTRUCTIONS
                    .saturating_sub(total_instructions)
                    .min(cursor.len() / 4);
                let instruction_count = read_bounded_len_fast(
                    cursor,
                    remaining_instruction_cap,
                    "CPI instruction count exceeds its safety or input bound",
                )?;
                total_instructions += instruction_count;
                for _ in 0..instruction_count {
                    let _ = read_inner_instruction_fast(cursor, limits.total_message_accounts)?;
                }
            }
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn visit_inner_instructions_borrowed<'de>(
    cursor: &mut &'de [u8],
    limits: CompactV2MetadataProjectionLimits,
    on_inner: &mut impl FnMut(u16, u16, &'de [u8], &'de [u8]),
) -> ReadResult<()> {
    match read_u8_fast(cursor)? {
        0 => Ok(()),
        1 => {
            let group_maximum = limits.top_level_instruction_count.min(cursor.len() / 2);
            let group_count = read_bounded_len_fast(
                cursor,
                group_maximum,
                "CPI group count exceeds its semantic or input bound",
            )?;
            let mut previous_index = None;
            let mut total_instructions = 0usize;
            for _ in 0..group_count {
                let outer_instruction_index = read_leb128_u32_fast(cursor)?;
                if (outer_instruction_index as usize) >= limits.top_level_instruction_count {
                    return Err(wincode::error::invalid_value(
                        "CPI group index is outside top-level instructions",
                    ));
                }
                if previous_index.is_some_and(|previous| outer_instruction_index <= previous) {
                    return Err(wincode::error::invalid_value(
                        "CPI group indexes are not strictly increasing and unique",
                    ));
                }
                previous_index = Some(outer_instruction_index);
                let outer_u16 = u16::try_from(outer_instruction_index).map_err(|_| {
                    wincode::error::invalid_value("CPI outer instruction index exceeds u16")
                })?;

                let remaining_instruction_cap = MAX_COMPACT_V2_CPI_INSTRUCTIONS
                    .saturating_sub(total_instructions)
                    .min(cursor.len() / 4);
                let instruction_count = read_bounded_len_fast(
                    cursor,
                    remaining_instruction_cap,
                    "CPI instruction count exceeds its safety or input bound",
                )?;
                total_instructions += instruction_count;
                for _ in 0..instruction_count {
                    let (program_id_index, accounts, data) =
                        read_inner_instruction_fast(cursor, limits.total_message_accounts)?;
                    let prog_u16 = u16::try_from(program_id_index).map_err(|_| {
                        wincode::error::invalid_value("CPI program index exceeds u16")
                    })?;
                    on_inner(outer_u16, prog_u16, accounts, data);
                }
            }
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_token_balances_fast(
    cursor: &mut &[u8],
    maximum: usize,
    registry_entries: u32,
) -> ReadResult<()> {
    let count = read_bounded_len_fast(
        cursor,
        maximum.min(cursor.len() / 6),
        "token-balance count exceeds its semantic or input bound",
    )?;
    for _ in 0..count {
        let account_index = read_leb128_u32_fast(cursor)?;
        if (account_index as usize) >= maximum {
            return Err(wincode::error::invalid_value(
                "token-balance account index is outside resolved message accounts",
            ));
        }
        skip_optional_pubkey_fast(cursor, registry_entries)?; // mint
        skip_optional_pubkey_fast(cursor, registry_entries)?; // owner
        skip_optional_pubkey_fast(cursor, registry_entries)?; // program
        skip_leb128_u64_n(cursor, 1)?; // amount
        read_u8_fast(cursor)?; // decimals
    }
    Ok(())
}

fn skip_rewards_fast(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    let count = read_bounded_len_fast(
        cursor,
        MAX_LOG_TABLE_ITEMS.min(cursor.len() / 5),
        "reward count exceeds its safety or input bound",
    )?;
    for _ in 0..count {
        skip_compact_pubkey_fast(cursor, registry_entries)?;
        skip_leb128_u64_n(cursor, 2)?; // lamports (i64 zigzag), post_balance (u64)
        read_leb128_u32_fast(cursor)?; // reward_type (i32 zigzag)
        match read_u8_fast(cursor)? {
            0 => {}
            1 => {
                read_u8_fast(cursor)?;
            }
            other => return Err(invalid_tag_encoding(other as usize)),
        }
    }
    Ok(())
}

fn visit_token_balance_mints(
    cursor: &mut &[u8],
    maximum: usize,
    registry_entries: u32,
    visit: &mut impl FnMut(u32, CompactPubkey),
) -> ReadResult<()> {
    let count = read_bounded_len_fast(
        cursor,
        maximum.min(cursor.len() / 6),
        "token-balance count exceeds its semantic or input bound",
    )?;
    for _ in 0..count {
        let account_index = read_leb128_u32_fast(cursor)?;
        if (account_index as usize) >= maximum {
            return Err(wincode::error::invalid_value(
                "token-balance account index is outside resolved message accounts",
            ));
        }
        let mint = read_optional_pubkey_fast(cursor, registry_entries)?;
        skip_optional_pubkey_fast(cursor, registry_entries)?;
        skip_optional_pubkey_fast(cursor, registry_entries)?;
        skip_leb128_u64_n(cursor, 1)?;
        read_u8_fast(cursor)?;
        if let Some(mint) = mint {
            visit(account_index, mint);
        }
    }
    Ok(())
}

/// Bounds-checked fast log skipper that avoids the second pass + UTF-8 check
/// over unused log strings when extracting non-log token metadata.
fn skip_logs_fast(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    match read_u8_fast(cursor)? {
        0 => Ok(()),
        1 => {
            let mut references = LogReferences::default();
            let event_count = read_bounded_len_fast(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log event count exceeds its safety or input bound",
            )?;
            for _ in 0..event_count {
                skip_log_event(cursor, registry_entries, &mut references)?;
            }

            let string_length_count = read_bounded_len_fast(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log string-length count exceeds its safety or input bound",
            )?;
            let mut total_string_bytes = 0usize;
            for _ in 0..string_length_count {
                let length = read_leb128_u32_fast(cursor)? as usize;
                total_string_bytes = total_string_bytes.checked_add(length).ok_or_else(|| {
                    wincode::error::invalid_value("log string-table length overflow")
                })?;
            }
            let string_bytes = read_bytes_bounded_fast(
                cursor,
                total_string_bytes,
                "log string-table byte lane exceeds its declared lengths",
            )?;
            if string_bytes.len() != total_string_bytes {
                return Err(wincode::error::invalid_value(
                    "log string-table lengths do not cover its byte lane exactly",
                ));
            }

            let data_array_count = read_bounded_len_fast(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log data-array count exceeds its safety or input bound",
            )?;
            let mut total_chunks = 0usize;
            for _ in 0..data_array_count {
                let chunk_count = read_leb128_u32_fast(cursor)? as usize;
                total_chunks = total_chunks.checked_add(chunk_count).ok_or_else(|| {
                    wincode::error::invalid_value("log data-table chunk-count overflow")
                })?;
            }
            if total_chunks > MAX_LOG_TABLE_ITEMS {
                return Err(wincode::error::invalid_value(
                    "log data-table chunk count exceeds its safety limit",
                ));
            }
            let chunk_length_count = read_bounded_len_fast(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log chunk-length count exceeds its safety or input bound",
            )?;
            if chunk_length_count != total_chunks {
                return Err(wincode::error::invalid_value(
                    "log data arrays do not cover the chunk-length lane exactly",
                ));
            }
            let mut total_data_bytes = 0usize;
            for _ in 0..chunk_length_count {
                let length = read_leb128_u32_fast(cursor)? as usize;
                total_data_bytes = total_data_bytes.checked_add(length).ok_or_else(|| {
                    wincode::error::invalid_value("log data-table byte length overflow")
                })?;
            }
            let data_bytes = read_bytes_bounded_fast(
                cursor,
                total_data_bytes,
                "log data byte lane exceeds its declared chunk lengths",
            )?;
            if data_bytes.len() != total_data_bytes {
                return Err(wincode::error::invalid_value(
                    "log chunk lengths do not cover the data byte lane exactly",
                ));
            }
            references.validate(string_length_count, data_array_count)
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn require_split_plane_consumed(
    plane: &'static str,
    remaining: &[u8],
) -> CompactV2MetadataProjectionResult<()> {
    if !remaining.is_empty() {
        return Err(CompactV2MetadataProjectionError::SplitPlaneTrailingBytes {
            plane,
            remaining: remaining.len(),
        });
    }
    Ok(())
}

#[inline]
fn get<'de, T: SchemaRead<'de, Cfg>>(cursor: &mut &'de [u8]) -> ReadResult<T::Dst> {
    T::get(&mut *cursor)
}

fn validate_limits(limits: CompactV2MetadataProjectionLimits) -> ReadResult<()> {
    if limits.total_message_accounts > MAX_COMPACT_V2_METADATA_ACCOUNTS {
        return Err(wincode::error::invalid_value(
            "total message account count exceeds the Compact V2 account cap",
        ));
    }
    if limits.top_level_instruction_count > MAX_COMPACT_V2_TOP_LEVEL_INSTRUCTIONS {
        return Err(wincode::error::invalid_value(
            "top-level instruction count exceeds the Compact V2 instruction cap",
        ));
    }
    if limits
        .expected_loaded_writable
        .checked_add(limits.expected_loaded_readonly)
        .is_none_or(|count| count > limits.total_message_accounts)
    {
        return Err(wincode::error::invalid_value(
            "expected loaded address count exceeds resolved message accounts",
        ));
    }
    Ok(())
}

#[inline]
fn read_len(cursor: &mut &[u8]) -> ReadResult<usize> {
    let len = get::<u64>(cursor)?;
    usize::try_from(len).map_err(|_| wincode::error::pointer_sized_decode_error())
}

#[inline]
fn read_bounded_len(cursor: &mut &[u8], maximum: usize, error: &'static str) -> ReadResult<usize> {
    let len = read_len(cursor)?;
    if len > maximum {
        return Err(wincode::error::invalid_value(error));
    }
    Ok(len)
}

#[inline]
fn read_bytes_bounded<'de>(
    cursor: &mut &'de [u8],
    maximum: usize,
    error: &'static str,
) -> ReadResult<&'de [u8]> {
    let len = read_bounded_len(cursor, maximum.min(cursor.len()), error)?;
    Ok(cursor.take_borrowed(len)?)
}

#[inline]
fn read_archive_string(cursor: &mut &[u8], maximum: usize) -> ReadResult<()> {
    let bytes = read_bytes_bounded(cursor, maximum, "string length exceeds its safety limit")?;
    std::str::from_utf8(bytes)
        .map_err(|_| wincode::error::invalid_value("string is not valid UTF-8"))?;
    Ok(())
}

#[inline]
fn validate_pubkey(value: CompactPubkey, registry_entries: u32) -> ReadResult<CompactPubkey> {
    if let CompactPubkey::Id(id) = value
        && (id == 0 || id > registry_entries)
    {
        return Err(wincode::error::invalid_value(
            "pubkey registry ID is outside the admitted registry",
        ));
    }
    Ok(value)
}

#[inline]
fn get_pubkey(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<CompactPubkey> {
    validate_pubkey(get::<CompactPubkey>(cursor)?, registry_entries)
}

#[inline]
fn get_optional_pubkey(
    cursor: &mut &[u8],
    registry_entries: u32,
) -> ReadResult<Option<CompactPubkey>> {
    get::<Option<CompactPubkey>>(cursor)?
        .map(|value| validate_pubkey(value, registry_entries))
        .transpose()
}

fn read_current_execution_status(
    cursor: &mut &[u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<CompactV2ExecutionStatus> {
    match get::<u8>(cursor)? {
        0 => Ok(CompactV2ExecutionStatus::Succeeded),
        1 => {
            let failed_outer_instruction_index = read_current_transaction_error(cursor, limits)?;
            Ok(CompactV2ExecutionStatus::Failed {
                failed_outer_instruction_index,
            })
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn read_current_transaction_error(
    cursor: &mut &[u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<Option<u8>> {
    match get::<u8>(cursor)? {
        8 => {
            let index = get::<u8>(cursor)?;
            validate_instruction_index(index, limits.top_level_instruction_count)?;
            skip_current_instruction_error(cursor)?;
            Ok(Some(index))
        }
        30 => {
            let index = get::<u8>(cursor)?;
            validate_instruction_index(index, limits.top_level_instruction_count)?;
            Ok(None)
        }
        31 | 35 => {
            let index = get::<u8>(cursor)?;
            validate_account_index(index, limits.total_message_accounts)?;
            Ok(None)
        }
        0..=38 => Ok(None),
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_current_instruction_error(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u8>(cursor)? {
        25 => {
            get::<u32>(cursor)?;
            Ok(())
        }
        44 => read_archive_string(cursor, MAX_ERROR_BYTES),
        0..=53 => Ok(()),
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn read_legacy_execution_status(
    cursor: &mut &[u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<CompactV2ExecutionStatus> {
    match get::<u8>(cursor)? {
        0 => Ok(CompactV2ExecutionStatus::Succeeded),
        1 => {
            let raw = read_bytes_bounded(
                cursor,
                MAX_ERROR_BYTES,
                "legacy transaction-error length exceeds its safety limit",
            )?;
            let failed_outer_instruction_index = parse_legacy_transaction_error(raw, limits)?;
            Ok(CompactV2ExecutionStatus::Failed {
                failed_outer_instruction_index,
            })
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn parse_legacy_transaction_error(
    bytes: &[u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<Option<u8>> {
    let mut cursor = bytes;
    let tag = read_fixed_u32(&mut cursor)?;
    let failed = match tag {
        8 => {
            let index = read_fixed_u8(&mut cursor)?;
            validate_instruction_index(index, limits.top_level_instruction_count)?;
            skip_legacy_instruction_error(&mut cursor)?;
            Some(index)
        }
        30 => {
            let index = read_fixed_u8(&mut cursor)?;
            validate_instruction_index(index, limits.top_level_instruction_count)?;
            None
        }
        31 | 35 => {
            let index = read_fixed_u8(&mut cursor)?;
            validate_account_index(index, limits.total_message_accounts)?;
            None
        }
        0..=38 => None,
        other => return Err(invalid_tag_encoding(other as usize)),
    };
    if !cursor.is_empty() {
        return Err(wincode::error::invalid_value(
            "legacy transaction error has trailing bytes",
        ));
    }
    Ok(failed)
}

fn skip_legacy_instruction_error(cursor: &mut &[u8]) -> ReadResult<()> {
    match read_fixed_u32(cursor)? {
        25 => {
            read_fixed_u32(cursor)?;
            Ok(())
        }
        44 if cursor.is_empty() => Ok(()), // Historical unit BorshIoError.
        44 => {
            let len = usize::try_from(read_fixed_u64(cursor)?)
                .map_err(|_| wincode::error::pointer_sized_decode_error())?;
            if len > MAX_ERROR_BYTES || len > cursor.len() {
                return Err(wincode::error::invalid_value(
                    "legacy Borsh error string exceeds its safety limit",
                ));
            }
            let bytes = cursor.take_borrowed(len)?;
            std::str::from_utf8(bytes).map_err(|_| {
                wincode::error::invalid_value("legacy Borsh error string is not valid UTF-8")
            })?;
            Ok(())
        }
        0..=53 => Ok(()),
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn read_fixed_u8(cursor: &mut &[u8]) -> ReadResult<u8> {
    Ok(cursor.take_array::<1>()?[0])
}

fn read_fixed_u32(cursor: &mut &[u8]) -> ReadResult<u32> {
    Ok(u32::from_le_bytes(cursor.take_array::<4>()?))
}

fn read_fixed_u64(cursor: &mut &[u8]) -> ReadResult<u64> {
    Ok(u64::from_le_bytes(cursor.take_array::<8>()?))
}

fn validate_instruction_index(index: u8, count: usize) -> ReadResult<()> {
    if usize::from(index) >= count {
        return Err(wincode::error::invalid_value(
            "transaction-error instruction index is outside top-level instructions",
        ));
    }
    Ok(())
}

fn validate_account_index(index: u8, count: usize) -> ReadResult<()> {
    if usize::from(index) >= count {
        return Err(wincode::error::invalid_value(
            "transaction-error account index is outside resolved message accounts",
        ));
    }
    Ok(())
}

fn skip_balances(cursor: &mut &[u8], maximum: usize) -> ReadResult<usize> {
    let count = read_bounded_len(
        cursor,
        maximum.min(cursor.len()),
        "balance count exceeds total message account count",
    )?;
    for _ in 0..count {
        get::<u64>(cursor)?;
    }
    Ok(count)
}

fn read_inner_instruction_groups<'de>(
    cursor: &mut &'de [u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<Option<Vec<ProjectedCompactV2InnerInstructionGroup<'de>>>> {
    match get::<u8>(cursor)? {
        0 => Ok(None),
        1 => {
            // Each group needs at least a one-byte index and one-byte vector length.
            let group_maximum = limits.top_level_instruction_count.min(cursor.len() / 2);
            let group_count = read_bounded_len(
                cursor,
                group_maximum,
                "CPI group count exceeds its semantic or input bound",
            )?;
            let mut groups = Vec::with_capacity(group_count);
            let mut previous_index = None;
            let mut total_instructions = 0usize;

            for _ in 0..group_count {
                let outer_instruction_index = get::<u32>(cursor)?;
                let outer_index = usize::try_from(outer_instruction_index)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                if outer_index >= limits.top_level_instruction_count {
                    return Err(wincode::error::invalid_value(
                        "CPI group index is outside top-level instructions",
                    ));
                }
                if previous_index.is_some_and(|previous| outer_instruction_index <= previous) {
                    return Err(wincode::error::invalid_value(
                        "CPI group indexes are not strictly increasing and unique",
                    ));
                }
                previous_index = Some(outer_instruction_index);

                // Each instruction needs at least four one-byte fields.
                let remaining_instruction_cap = MAX_COMPACT_V2_CPI_INSTRUCTIONS
                    .saturating_sub(total_instructions)
                    .min(cursor.len() / 4);
                let instruction_count = read_bounded_len(
                    cursor,
                    remaining_instruction_cap,
                    "CPI instruction count exceeds its safety or input bound",
                )?;
                total_instructions += instruction_count;
                let mut instructions = Vec::with_capacity(instruction_count);
                for _ in 0..instruction_count {
                    instructions.push(read_inner_instruction(
                        cursor,
                        limits.total_message_accounts,
                    )?);
                }
                groups.push(ProjectedCompactV2InnerInstructionGroup {
                    outer_instruction_index,
                    instructions,
                });
            }
            Ok(Some(groups))
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_inner_instruction_groups(
    cursor: &mut &[u8],
    limits: CompactV2MetadataProjectionLimits,
) -> ReadResult<Option<(u64, u64)>> {
    match get::<u8>(cursor)? {
        0 => Ok(None),
        1 => {
            let group_maximum = limits.top_level_instruction_count.min(cursor.len() / 2);
            let group_count = read_bounded_len(
                cursor,
                group_maximum,
                "CPI group count exceeds its semantic or input bound",
            )?;
            let mut previous_index = None;
            let mut total_instructions = 0usize;
            for _ in 0..group_count {
                let outer_instruction_index = get::<u32>(cursor)?;
                let outer_index = usize::try_from(outer_instruction_index)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                if outer_index >= limits.top_level_instruction_count {
                    return Err(wincode::error::invalid_value(
                        "CPI group index is outside top-level instructions",
                    ));
                }
                if previous_index.is_some_and(|previous| outer_instruction_index <= previous) {
                    return Err(wincode::error::invalid_value(
                        "CPI group indexes are not strictly increasing and unique",
                    ));
                }
                previous_index = Some(outer_instruction_index);
                let remaining_instruction_cap = MAX_COMPACT_V2_CPI_INSTRUCTIONS
                    .saturating_sub(total_instructions)
                    .min(cursor.len() / 4);
                let instruction_count = read_bounded_len(
                    cursor,
                    remaining_instruction_cap,
                    "CPI instruction count exceeds its safety or input bound",
                )?;
                total_instructions += instruction_count;
                for _ in 0..instruction_count {
                    read_inner_instruction(cursor, limits.total_message_accounts)?;
                }
            }
            Ok(Some((group_count as u64, total_instructions as u64)))
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn read_inner_instruction<'de>(
    cursor: &mut &'de [u8],
    total_message_accounts: usize,
) -> ReadResult<ProjectedCompactV2InnerInstruction<'de>> {
    let program_id_index = get::<u32>(cursor)?;
    let program_index = usize::try_from(program_id_index)
        .map_err(|_| wincode::error::pointer_sized_decode_error())?;
    if program_index >= total_message_accounts {
        return Err(wincode::error::invalid_value(
            "CPI program index is outside resolved message accounts",
        ));
    }

    // Repeated account indexes are legal, so the vector length is not bounded
    // by the number of distinct resolved message accounts. The borrowed slice
    // is still bounded by an independent safety cap and the remaining input.
    let accounts = read_bytes_bounded(
        cursor,
        MAX_COMPACT_V2_CPI_ACCOUNTS_PER_INSTRUCTION,
        "CPI account-index count exceeds its safety or input bound",
    )?;
    if accounts
        .iter()
        .any(|index| usize::from(*index) >= total_message_accounts)
    {
        return Err(wincode::error::invalid_value(
            "CPI account index is outside resolved message accounts",
        ));
    }
    let data = read_bytes_bounded(
        cursor,
        MAX_INNER_DATA_BYTES,
        "CPI data length exceeds its safety limit",
    )?;
    let stack_height = get::<Option<u32>>(cursor)?;
    if stack_height == Some(0) {
        return Err(wincode::error::invalid_value(
            "CPI stack height cannot be zero",
        ));
    }
    Ok(ProjectedCompactV2InnerInstruction {
        program_id_index,
        accounts,
        data,
        stack_height,
    })
}

fn skip_token_balances(
    cursor: &mut &[u8],
    maximum: usize,
    registry_entries: u32,
) -> ReadResult<()> {
    visit_token_owners(cursor, maximum, registry_entries, |_| {})
}

fn visit_token_owners(
    cursor: &mut &[u8],
    maximum: usize,
    registry_entries: u32,
    mut visit: impl FnMut(CompactPubkey),
) -> ReadResult<()> {
    // Six fields have a minimum one-byte representation.
    let count = read_bounded_len(
        cursor,
        maximum.min(cursor.len() / 6),
        "token-balance count exceeds its semantic or input bound",
    )?;
    for _ in 0..count {
        let account_index = usize::try_from(get::<u32>(cursor)?)
            .map_err(|_| wincode::error::pointer_sized_decode_error())?;
        if account_index >= maximum {
            return Err(wincode::error::invalid_value(
                "token-balance account index is outside resolved message accounts",
            ));
        }
        get_optional_pubkey(cursor, registry_entries)?; // mint
        if let Some(owner) = get_optional_pubkey(cursor, registry_entries)? {
            visit(owner);
        }
        get_optional_pubkey(cursor, registry_entries)?; // program
        get::<u64>(cursor)?;
        get::<u8>(cursor)?;
    }
    Ok(())
}

fn read_token_balances_into(
    cursor: &mut &[u8],
    maximum: usize,
    registry_entries: u32,
    balances: &mut Vec<CompactTokenBalance>,
) -> ReadResult<()> {
    let count = read_bounded_len(
        cursor,
        maximum.min(cursor.len() / 6),
        "token-balance count exceeds its semantic or input bound",
    )?;
    balances.clear();
    balances.reserve(count);
    for _ in 0..count {
        let account_index = get::<u32>(cursor)?;
        let account_position = usize::try_from(account_index)
            .map_err(|_| wincode::error::pointer_sized_decode_error())?;
        if account_position >= maximum {
            return Err(wincode::error::invalid_value(
                "token-balance account index is outside resolved message accounts",
            ));
        }
        balances.push(CompactTokenBalance {
            account_index,
            mint: get_optional_pubkey(cursor, registry_entries)?,
            owner: get_optional_pubkey(cursor, registry_entries)?,
            program_id: get_optional_pubkey(cursor, registry_entries)?,
            amount: get::<u64>(cursor)?,
            decimals: get::<u8>(cursor)?,
        });
    }
    Ok(())
}

fn skip_rewards(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    // Five fields have a minimum one-byte representation.
    let count = read_bounded_len(
        cursor,
        MAX_LOG_TABLE_ITEMS.min(cursor.len() / 5),
        "reward count exceeds its safety or input bound",
    )?;
    for _ in 0..count {
        get_pubkey(cursor, registry_entries)?;
        get::<i64>(cursor)?;
        get::<u64>(cursor)?;
        get::<i32>(cursor)?;
        get::<Option<u8>>(cursor)?;
    }
    Ok(())
}

fn read_loaded_addresses(
    cursor: &mut &[u8],
    expected: usize,
    registry_entries: u32,
) -> ReadResult<Vec<CompactPubkey>> {
    let count = read_bounded_len(
        cursor,
        expected.min(cursor.len()),
        "loaded address count exceeds the message lookup count or input bound",
    )?;
    if count != expected {
        return Err(wincode::error::invalid_value(
            "loaded address count does not equal the projected message lookup count",
        ));
    }
    let mut addresses = Vec::with_capacity(count);
    for _ in 0..count {
        addresses.push(get_pubkey(cursor, registry_entries)?);
    }
    Ok(addresses)
}

fn skip_loaded_addresses(
    cursor: &mut &[u8],
    expected: usize,
    registry_entries: u32,
) -> ReadResult<()> {
    visit_loaded_addresses(cursor, expected, registry_entries, |_| {})
}

fn visit_loaded_addresses(
    cursor: &mut &[u8],
    expected: usize,
    registry_entries: u32,
    mut visit: impl FnMut(CompactPubkey),
) -> ReadResult<()> {
    let count = read_bounded_len(
        cursor,
        expected.min(cursor.len()),
        "loaded address count exceeds the message lookup count or input bound",
    )?;
    if count != expected {
        return Err(wincode::error::invalid_value(
            "loaded address count does not equal the projected message lookup count",
        ));
    }
    for _ in 0..count {
        visit(get_pubkey(cursor, registry_entries)?);
    }
    Ok(())
}

fn finish_metadata(
    cursor: &mut &[u8],
    registry_entries: u32,
) -> CompactV2MetadataProjectionResult<()> {
    skip_return_data(cursor, registry_entries)?;
    get::<Option<u64>>(cursor)?; // compute_units_consumed
    get::<Option<u64>>(cursor)?; // cost_units
    if !cursor.is_empty() {
        return Err(CompactV2MetadataProjectionError::TrailingBytes(
            cursor.len(),
        ));
    }
    Ok(())
}

fn skip_return_data(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    match get::<u8>(cursor)? {
        0 => Ok(()),
        1 => {
            get_pubkey(cursor, registry_entries)?;
            read_bytes_bounded(
                cursor,
                MAX_INNER_DATA_BYTES,
                "return-data length exceeds its safety limit",
            )?;
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

#[derive(Default)]
struct LogReferences {
    maximum_string_id: Option<u32>,
    maximum_data_id: Option<u32>,
}

impl LogReferences {
    fn string(&mut self, id: u32) {
        self.maximum_string_id = Some(self.maximum_string_id.unwrap_or_default().max(id));
    }

    fn data(&mut self, id: u32) {
        self.maximum_data_id = Some(self.maximum_data_id.unwrap_or_default().max(id));
    }

    fn validate(&self, string_count: usize, data_count: usize) -> ReadResult<()> {
        if self
            .maximum_string_id
            .is_some_and(|id| id as usize >= string_count)
        {
            return Err(wincode::error::invalid_value(
                "log string reference is outside the string table",
            ));
        }
        if self
            .maximum_data_id
            .is_some_and(|id| id as usize >= data_count)
        {
            return Err(wincode::error::invalid_value(
                "log data reference is outside the data table",
            ));
        }
        Ok(())
    }
}

fn validate_pubkey_or_string(
    value: PubkeyOrString,
    registry_entries: u32,
    references: &mut LogReferences,
) -> ReadResult<()> {
    match value {
        PubkeyOrString::Pubkey(pubkey) => {
            validate_pubkey(pubkey, registry_entries)?;
        }
        PubkeyOrString::Text(id) => references.string(id),
    }
    Ok(())
}

fn validate_system_address(
    value: SystemAddress,
    registry_entries: u32,
    references: &mut LogReferences,
) -> ReadResult<()> {
    match value {
        SystemAddress::Pubkey(value) => {
            validate_pubkey_or_string(value, registry_entries, references)
        }
        SystemAddress::Debug { address, base } => {
            validate_pubkey_or_string(address, registry_entries, references)?;
            if let Some(base) = base {
                validate_pubkey_or_string(base, registry_entries, references)?;
            }
            Ok(())
        }
    }
}

fn validate_system_program_log(
    value: SystemProgramLog,
    registry_entries: u32,
    references: &mut LogReferences,
) -> ReadResult<()> {
    use SystemProgramLog as Log;
    match value {
        Log::CreateAddressMismatch {
            provided_addr,
            derived_addr,
        }
        | Log::TransferFromAddressMismatch {
            provided_addr,
            derived_addr,
        } => {
            validate_pubkey(provided_addr, registry_entries)?;
            validate_pubkey_or_string(derived_addr, registry_entries, references)
        }
        Log::CreateAccountAlreadyInUse { addr }
        | Log::AllocateAlreadyInUse { addr }
        | Log::AllocateToMustSign { addr }
        | Log::AllocateAccountAlreadyInUse { addr }
        | Log::AssignAccountMustSign { addr }
        | Log::CreateAccountAccountAlreadyInUse { addr } => {
            validate_system_address(addr, registry_entries, references)
        }
        Log::TransferFromMustSign { from } => {
            validate_pubkey(from, registry_entries)?;
            Ok(())
        }
        Log::NonceAccountMustBeWriteable { account, .. }
        | Log::NonceAccountMustBeSigner { account, .. }
        | Log::NonceAccountMustSign { account, .. }
        | Log::NonceAccountStateInvalid { account, .. } => {
            validate_pubkey_or_string(account, registry_entries, references)
        }
        Log::AuthorizeNonceAccount { msg } => {
            references.string(msg);
            Ok(())
        }
        Log::Instruction(_)
        | Log::AllocateRequestedTooLarge { .. }
        | Log::CreateAccountDataSizeLimitedInInnerInstructions { .. }
        | Log::TransferFromMustNotCarryData
        | Log::TransferInsufficient { .. }
        | Log::AdvanceNonceRecentBlockhashesEmpty
        | Log::InitializeNonceRecentBlockhashesEmpty
        | Log::NonceInsufficientLamports { .. }
        | Log::NonceCanOnlyAdvanceOncePerSlot { .. } => Ok(()),
    }
}

fn validate_token_2022_log(
    value: Token2022Log,
    registry_entries: u32,
    references: &mut LogReferences,
) -> ReadResult<()> {
    match value {
        Token2022Log::ErrorHarvestingFrom { account_key, error }
        | Token2022Log::ErrorHarvestingFrom2 { account_key, error }
        | Token2022Log::ErrorHarvestingFrom3 { account_key, error }
        | Token2022Log::ErrorHarvestingFrom4 { account_key, error } => {
            validate_pubkey(account_key, registry_entries)?;
            references.string(error);
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Skip one `ProgramLog` without constructing its allocation-bearing known
/// program variants. Numeric tables are validated after the event stream.
fn skip_program_log(
    cursor: &mut &[u8],
    registry_entries: u32,
    references: &mut LogReferences,
) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => {}
        1 => {
            get::<blockzilla_program_logs::program_logs::token::TokenLog>(cursor)?;
        }
        2 => {
            validate_token_2022_log(get::<Token2022Log>(cursor)?, registry_entries, references)?;
        }
        3 => {
            get::<blockzilla_program_logs::program_logs::associated_token_account::TokenLog>(
                cursor,
            )?;
        }
        4 => {
            use blockzilla_program_logs::program_logs::address_lookup_table::AddressLookupTableLog as Log;
            match get::<Log>(cursor)? {
                Log::NotARecentSlot {
                    untrusted_recent_slot,
                } => references.string(untrusted_recent_slot),
                Log::TableAddressMustMatchDerivedAddress { derived_table_key } => {
                    references.string(derived_table_key);
                }
                Log::ExtendedLookupTableLengthWouldExceedMaxCapacity {
                    new_table_addresses_len,
                    lookup_table_max_addresses,
                } => {
                    references.string(new_table_addresses_len);
                    references.string(lookup_table_max_addresses);
                }
                Log::TableCannotBeClosedUntilFullyDeactivatedInBlocks { remaining_blocks } => {
                    references.string(remaining_blocks);
                }
                Log::Error(_) | Log::Instruction(_) => {}
            }
        }
        5 => {
            use blockzilla_program_logs::program_logs::loader_v3::LoaderV3Log as Log;
            match get::<Log>(cursor)? {
                Log::WriteOverflow {
                    buffer_data_len,
                    end_offset,
                } => {
                    references.string(buffer_data_len);
                    references.string(end_offset);
                }
                Log::ExtendedProgramDataLengthExceedsMax {
                    new_len,
                    max_permitted_data_length,
                } => {
                    references.string(new_len);
                    references.string(max_permitted_data_length);
                }
                Log::DeployedProgram { program_key }
                | Log::DeployedProgramPlain { program_key }
                | Log::UpgradedProgram { program_key }
                | Log::UpgradedProgramPlain { program_key } => references.string(program_key),
                Log::NewAuthorityDebug { new_authority }
                | Log::NewAuthorityDebugPlain { new_authority }
                | Log::NewAuthorityDebug2 { new_authority } => references.string(new_authority),
                Log::ClosedUninitialized { key }
                | Log::ClosedBuffer { key }
                | Log::ClosedProgram { key } => references.string(key),
                Log::ExtendedProgramDataAccountBy { additional_bytes } => {
                    references.string(additional_bytes);
                }
                Log::Static(_) => {}
            }
        }
        6 => {
            use blockzilla_program_logs::program_logs::loader_v4::LoaderV4Log as Log;
            if let Log::InsufficientLamportsRequired { required_lamports } = get::<Log>(cursor)? {
                references.string(required_lamports);
            }
        }
        7 => {
            use blockzilla_program_logs::program_logs::memo::MemoLog as Log;
            match get::<Log>(cursor)? {
                Log::SignedByDebug { address } => references.string(address),
                Log::InvalidUtf8FromByte { valid_up_to } => references.string(valid_up_to),
                Log::MemoLenAndDebug { len, memo } => {
                    references.string(len);
                    references.string(memo);
                }
            }
        }
        8 => {
            use blockzilla_program_logs::program_logs::record::RecordLog as Log;
            let Log::ReallocatingPlusBytesDebug { bytes } = get::<Log>(cursor)?;
            references.string(bytes);
        }
        9 => {
            get::<blockzilla_program_logs::program_logs::transfer_hook::TransferHookLog>(cursor)?;
        }
        10 => {
            use blockzilla_program_logs::program_logs::account_compression::AccountCompressionLog as Log;
            match get::<Log>(cursor)? {
                Log::CanopyLengthMismatch {
                    canopy_bytes_len,
                    node_size,
                } => {
                    references.string(canopy_bytes_len);
                    references.string(node_size);
                }
                Log::FailedToLoadTypeSizeMismatch {
                    type_name,
                    data_len,
                    expected_size,
                } => {
                    references.string(type_name);
                    references.string(data_len);
                    references.string(expected_size);
                }
            }
        }
        11 => {
            use blockzilla_program_logs::program_logs::stake::StakeProgramLog as Log;
            if let Log::Error { msg } = get::<Log>(cursor)? {
                references.string(msg);
            }
        }
        12 => {
            use blockzilla_program_logs::program_logs::zk_elgamal_proof::ZkElgamalProofLog as Log;
            if let Log::ProofVerificationFailed { err } = get::<Log>(cursor)? {
                references.string(err);
            }
        }
        13 | 16 => references.string(get::<u32>(cursor)?),
        14 => {
            references.string(get::<u32>(cursor)?);
            get::<u32>(cursor)?;
            references.string(get::<u32>(cursor)?);
        }
        15 => {
            references.string(get::<u32>(cursor)?);
            get::<u32>(cursor)?;
            references.string(get::<u32>(cursor)?);
            get::<u32>(cursor)?;
            references.string(get::<u32>(cursor)?);
        }
        17 => skip_known_program_log(cursor)?,
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_known_program_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => skip_drift_log(cursor),
        1 => skip_okx_router_log(cursor),
        2 => skip_phoenix_perps_log(cursor),
        3 => skip_phoenix_v1_log(cursor),
        4 => {
            get::<blockzilla_program_logs::program_logs::known_programs::raydium_amm::RaydiumAmmLog>(
                cursor,
            )?;
            Ok(())
        }
        5 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::static_programs::StaticProgramLog,
            >(cursor)?;
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_drift_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => {
            read_bytes_bounded(
                cursor,
                MAX_INNER_DATA_BYTES,
                "known Drift log bytes exceed their safety limit",
            )?;
        }
        1 => {
            get::<u64>(cursor)?;
        }
        2 | 5 | 6 | 12 | 16 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        3 | 4 | 7..=11 | 13..=15 => {}
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_okx_router_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => {
            read_archive_string(cursor, MAX_INNER_DATA_BYTES)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<
                blockzilla_program_logs::program_logs::known_programs::okx_router::AmountInSpelling,
            >(cursor)?;
        }
        1 => read_archive_string(cursor, MAX_INNER_DATA_BYTES)?,
        2..=4 => {
            get::<u64>(cursor)?;
        }
        5 | 11 => {}
        6 | 7 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        8 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            read_archive_string(cursor, MAX_INNER_DATA_BYTES)?;
        }
        9 => {
            get::<u8>(cursor)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        10 => {
            get::<blockzilla_program_logs::program_logs::known_programs::okx_router::OkxRouteLabel>(
                cursor,
            )?;
        }
        12 => {
            get::<blockzilla_program_logs::program_logs::known_programs::okx_router::OkxMarker>(
                cursor,
            )?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_phoenix_perps_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => {
            read_bytes_bounded(
                cursor,
                MAX_INNER_DATA_BYTES,
                "known Phoenix log bytes exceed their safety limit",
            )?;
            Ok(())
        }
        1 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::phoenix_perps::PhoenixPerpsStaticLog,
            >(cursor)?;
            Ok(())
        }
        2 => {
            get::<u64>(cursor)?;
            Ok(())
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

fn skip_phoenix_v1_log(cursor: &mut &[u8]) -> ReadResult<()> {
    match get::<u32>(cursor)? {
        0 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::phoenix_v1::PhoenixInstructionLog,
            >(cursor)?;
        }
        1 => {
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
            get::<u64>(cursor)?;
        }
        2 => {
            read_archive_string(cursor, MAX_INNER_DATA_BYTES)?;
            get::<u64>(cursor)?;
        }
        3 => {
            get::<
                blockzilla_program_logs::program_logs::known_programs::phoenix_v1::PhoenixStaticLog,
            >(cursor)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_log_event(
    cursor: &mut &[u8],
    registry_entries: u32,
    references: &mut LogReferences,
) -> ReadResult<()> {
    match read_leb128_u32_fast(cursor)? {
        0 => validate_system_program_log(
            get::<SystemProgramLog>(cursor)?,
            registry_entries,
            references,
        )?,
        1 | 2 | 9..=13 | 38 | 39 | 43 => {}
        3 | 4 | 15 | 18 | 19 | 24..=27 | 40..=42 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
        }
        5 | 8 => skip_program_log(cursor, registry_entries, references)?,
        6 | 28 | 36 | 37 | 44 | 45 => references.string(read_leb128_u32_fast(cursor)?),
        29 | 32 | 33 => {
            read_leb128_u32_fast(cursor)?;
        }
        31 => references.data(read_leb128_u32_fast(cursor)?),
        7 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
            skip_program_log(cursor, registry_entries, references)?;
        }
        14 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
            read_u8_fast(cursor)?;
        }
        16 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
            read_leb128_u32_fast(cursor)?;
            read_leb128_u32_fast(cursor)?;
        }
        17 => {
            read_leb128_u32_fast(cursor)?;
            read_leb128_u32_fast(cursor)?;
        }
        20 | 21 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
            references.string(read_leb128_u32_fast(cursor)?);
        }
        22 | 23 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
            read_leb128_u32_fast(cursor)?;
        }
        30 => {
            skip_compact_pubkey_fast(cursor, registry_entries)?;
            references.data(read_leb128_u32_fast(cursor)?);
        }
        34 | 35 => {
            skip_optional_pubkey_fast(cursor, registry_entries)?;
        }
        other => return Err(invalid_tag_encoding(other as usize)),
    }
    Ok(())
}

fn skip_logs(cursor: &mut &[u8], registry_entries: u32) -> ReadResult<()> {
    match get::<u8>(cursor)? {
        0 => Ok(()),
        1 => {
            let mut references = LogReferences::default();
            let event_count = read_bounded_len(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log event count exceeds its safety or input bound",
            )?;
            for _ in 0..event_count {
                skip_log_event(cursor, registry_entries, &mut references)?;
            }

            let string_length_count = read_bounded_len(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log string-length count exceeds its safety or input bound",
            )?;
            let encoded_string_lengths = *cursor;
            let mut total_string_bytes = 0usize;
            for _ in 0..string_length_count {
                let length = usize::try_from(get::<u32>(cursor)?)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                total_string_bytes = total_string_bytes.checked_add(length).ok_or_else(|| {
                    wincode::error::invalid_value("log string-table length overflow")
                })?;
            }
            let string_bytes = read_bytes_bounded(
                cursor,
                total_string_bytes,
                "log string-table byte lane exceeds its declared lengths",
            )?;
            if string_bytes.len() != total_string_bytes {
                return Err(wincode::error::invalid_value(
                    "log string-table lengths do not cover its byte lane exactly",
                ));
            }
            let mut encoded_string_lengths = encoded_string_lengths;
            let mut offset = 0usize;
            for _ in 0..string_length_count {
                let length = usize::try_from(get::<u32>(&mut encoded_string_lengths)?)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                let end = offset.checked_add(length).ok_or_else(|| {
                    wincode::error::invalid_value("log string-table offset overflow")
                })?;
                std::str::from_utf8(&string_bytes[offset..end]).map_err(|_| {
                    wincode::error::invalid_value("log string-table entry is not valid UTF-8")
                })?;
                offset = end;
            }

            let data_array_count = read_bounded_len(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log data-array count exceeds its safety or input bound",
            )?;
            let mut total_chunks = 0usize;
            for _ in 0..data_array_count {
                let array = get::<DataArray>(cursor)?;
                let chunk_count = usize::try_from(array.chunk_count)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                total_chunks = total_chunks.checked_add(chunk_count).ok_or_else(|| {
                    wincode::error::invalid_value("log data-table chunk-count overflow")
                })?;
            }
            if total_chunks > MAX_LOG_TABLE_ITEMS {
                return Err(wincode::error::invalid_value(
                    "log data-table chunk count exceeds its safety limit",
                ));
            }
            let chunk_length_count = read_bounded_len(
                cursor,
                MAX_LOG_TABLE_ITEMS.min(cursor.len()),
                "log chunk-length count exceeds its safety or input bound",
            )?;
            if chunk_length_count != total_chunks {
                return Err(wincode::error::invalid_value(
                    "log data arrays do not cover the chunk-length lane exactly",
                ));
            }
            let mut total_data_bytes = 0usize;
            for _ in 0..chunk_length_count {
                let length = usize::try_from(get::<u32>(cursor)?)
                    .map_err(|_| wincode::error::pointer_sized_decode_error())?;
                total_data_bytes = total_data_bytes.checked_add(length).ok_or_else(|| {
                    wincode::error::invalid_value("log data-table byte length overflow")
                })?;
            }
            let data_bytes = read_bytes_bounded(
                cursor,
                total_data_bytes,
                "log data byte lane exceeds its declared chunk lengths",
            )?;
            if data_bytes.len() != total_data_bytes {
                return Err(wincode::error::invalid_value(
                    "log chunk lengths do not cover the data byte lane exactly",
                ));
            }
            references.validate(string_length_count, data_array_count)
        }
        other => Err(invalid_tag_encoding(other as usize)),
    }
}

// These destructures make an upstream metadata-lane shape change require a
// review of this field-by-field projector.
#[allow(dead_code)]
fn assert_metadata_shapes(
    metadata: CompactMetaV1,
    inner: CompactInnerInstruction,
    token: CompactTokenBalance,
    reward: CompactReward,
    return_data: CompactReturnData,
) {
    let CompactMetaV1 {
        err: _,
        fee: _,
        pre_balances: _,
        post_balances: _,
        inner_instructions: _,
        logs: _,
        pre_token_balances: _,
        post_token_balances: _,
        rewards: _,
        loaded_writable_addresses: _,
        loaded_readonly_addresses: _,
        return_data: _,
        compute_units_consumed: _,
        cost_units: _,
    } = metadata;
    let CompactInnerInstruction {
        program_id_index: _,
        accounts: _,
        data: _,
        stack_height: _,
    } = inner;
    let CompactTokenBalance {
        account_index: _,
        mint: _,
        owner: _,
        program_id: _,
        amount: _,
        decimals: _,
    } = token;
    let CompactReward {
        pubkey: _,
        lamports: _,
        post_balance: _,
        reward_type: _,
        commission: _,
    } = reward;
    let CompactReturnData {
        program_id: _,
        data: _,
    } = return_data;
}
