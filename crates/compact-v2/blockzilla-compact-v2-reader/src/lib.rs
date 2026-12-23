//! Read-only SDK for immutable Blockzilla Archive V2 generations.
//!
//! The reader binds filters to both the generation digest and registry hash,
//! validates publication metadata before exposing blocks, reads one independent
//! zstd frame at a time, and fetches signatures only for selected transactions.

mod account_references;
#[cfg(feature = "http")]
pub mod archive;
pub mod archive_integrity;
#[cfg(feature = "ed25519")]
pub mod archive_signatures;
pub mod blake3_batch;
pub mod blockhash;
mod compact_query;
pub mod count_projection;
mod cursor;
pub mod descriptor;
#[cfg(all(feature = "ed25519", target_arch = "x86_64"))]
pub mod ed25519_avx2;
#[cfg(feature = "ed25519")]
pub mod ed25519_batch;
mod error;
mod finalized_block;
#[cfg(feature = "http")]
pub mod firehose;
pub mod hot_block;
#[cfg(feature = "http")]
mod http;
#[cfg(feature = "http")]
mod http_cache;
pub mod manifest;
mod message_projection;
mod message_schema;
mod metadata_projection;
mod metadata_schema;
pub mod poh;
pub mod pubkey_registry;
pub mod query_keys;
mod reader;
mod registry_filter_cache;
pub mod retained_poh;
#[cfg(feature = "ed25519")]
mod signed_message_ed25519;
mod signed_message_wire;
pub mod signed_message {
    #[cfg(feature = "ed25519")]
    pub use crate::signed_message_ed25519::*;
    pub use crate::signed_message_wire::*;
}
pub mod signed_message_stream;
mod source;
pub mod source_decode;
pub mod token_events;
mod transaction_lookup;

pub use account_references::CompactV2AccountReferences;
#[cfg(feature = "ed25519")]
pub use archive_signatures::{
    ArchiveSignatureConfig, ArchiveSignatureError, ArchiveSignatureReport, SignatureResult,
    verify_archive_v2_signatures,
};
pub use blake3_batch::{
    DomainBlake3Batcher, StageSlotSink, blake3_hash_portable, hash_8_short_blake3,
};
pub use blockhash::{
    BLOCKHASH_RECORD_LEN, BlockhashResolver, BlockhashResolverError, MAX_BLOCKHASH_REGISTRY_BYTES,
    PREVIOUS_BLOCKHASH_CURRENT_RECORD_LEN, PREVIOUS_BLOCKHASH_LEGACY_RECORD_LEN,
    PREVIOUS_BLOCKHASH_TAIL_CAPACITY, PreviousBlockhash, PreviousBlockhashTail,
    PreviousBlockhashTailSchema, detect_previous_blockhash_tail, parse_blockhash_registry,
    parse_previous_blockhash_tail,
};
pub use blockzilla_archive_v2::{
    V3BlockSummaryCounts, V3Frame0BlockFilter, V3TxAccountScanMode, V3TxAccountScanScratch,
    V3TxAccountsRef, count_v3_block_rows_only, count_v3_block_with_scratch,
    v3_frame1_needs_frame2_for_accounts, visit_v3_block_tx_accounts_with_scratch,
};
pub use blockzilla_primitives::CompactPubkey;
pub use compact_query::{
    COMPACT_V2_PARALLEL_COMPRESSED_BUFFERS, COMPACT_V2_PARALLEL_MAX_BLOCKS_PER_BATCH,
    COMPACT_V2_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
    COMPACT_V2_PARTIAL_REGISTRY_PREFETCH_MIN_TRANSACTIONS,
    COMPACT_V2_PROJECTION_SCRATCH_RETAINED_BYTES, COMPACT_V2_QUERY_REGISTRY_RETAINED_KEY_BYTES,
    COMPACT_V2_REGISTRY_PREFETCH_READ_BYTES, CompactV2InstructionSource,
    CompactV2InstructionSourceError, CompactV2InstructionSourceResult,
    CompactV2ParallelRegistryMode, CompactV2ParallelRegistryReceipt, CompactV2ParallelScanConfig,
    CompactV2ParallelScanReceipt, CompactV2PipelineStage, CompactV2RegistryReadPolicy,
    DEFAULT_COMPACT_V2_FULL_REGISTRY_BYTES,
};
pub use cursor::{BlockCursor, BlockCursorIoStats, CursorBlock};
pub use descriptor::{
    ArchiveDescriptor, ArchiveIdentity, ArchiveObject, ArchiveSourceBinding,
    COMPACT_V2_OPTIONAL_OBJECTS, COMPACT_V2_REQUIRED_OBJECTS, mainnet_identity_for_slot,
};
#[cfg(feature = "ed25519")]
pub use ed25519_batch::{
    Ed25519BatchItem, Ed25519BatchScratch, Ed25519BatchZMode, MAX_DENSE_CACHE_ENTRIES,
    ValidatorPointCache, verify_ed25519_batch, verify_ed25519_batch_with_mode,
    verify_ed25519_single_strict,
};
pub use error::{Error, Result, SourceError};
pub use finalized_block::FinalizedArchiveBlock;
#[cfg(feature = "http")]
pub use http::{
    HttpJsonClient, HttpObjectIdentity, HttpObjectPathLayout, HttpRangeSource,
    HttpRangeSourceOptions, HttpRangeSourceStats, HttpRangeStream, HttpRequestSigner,
    HttpRequestToSign, HttpRetryPolicy, HttpRetryStats, S3Credentials, S3PayloadHash,
    S3SigV4Signer,
};
#[cfg(feature = "http")]
pub use http_cache::{
    CachedHttpRangeSource, DEFAULT_HTTP_CACHE_MAX_OBJECT_BYTES, DEFAULT_HTTP_CACHE_MAX_TOTAL_BYTES,
    HttpRangeCacheOptions, HttpRangeCachePlan, HttpRangeCacheStats,
    MAX_HTTP_CACHE_DOWNLOAD_RANGE_BYTES, create_http_cache_directory,
};
pub use manifest::{
    OperatorTrustedLocalDescriptor, OperatorTrustedLocalFile, TrustedGenerationIdentity,
};
pub use message_projection::{
    CompactV2MessageProjectionError, CompactV2MessageProjectionResult, CompactV2MessageProjector,
    MAX_COMPACT_V2_MESSAGE_ACCOUNTS, ProjectedCompactV2AddressTableLookup,
    ProjectedCompactV2Instruction, ProjectedCompactV2Message, ProjectedCompactV2MessageVersion,
    TokenMessageScan,
};
pub use message_schema::{
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_BYTES, COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_FILE,
    COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_SHA256, COMPACT_V2_CURRENT_MESSAGE_SCHEMA_MARKER_SIZE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_BYTES, COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_FILE,
    COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_SHA256, COMPACT_V2_MAY24_MESSAGE_SCHEMA_MARKER_SIZE,
    CompactV2MessageSchema, CompactV2MessageSchemaError, decode_compact_v2_message,
    detect_compact_v2_message_schema, select_compact_v2_message_schema,
    select_unpublished_compact_v2_message_schema,
};
pub use metadata_projection::{
    CompactV2ExecutionStatus, CompactV2MetadataProjectionError, CompactV2MetadataProjectionLimits,
    CompactV2MetadataProjectionResult, CompactV2MetadataProjector, MAX_COMPACT_V2_CPI_INSTRUCTIONS,
    MAX_COMPACT_V2_METADATA_ACCOUNTS, MAX_COMPACT_V2_TOP_LEVEL_INSTRUCTIONS,
    ProjectedCompactV2InnerInstruction, ProjectedCompactV2InnerInstructionGroup,
    ProjectedCompactV2Metadata, ProjectedCompactV2TokenBalances,
};
pub use metadata_schema::{
    COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_BYTES, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_FILE,
    COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SHA256, COMPACT_V2_LEGACY_METADATA_SCHEMA_MARKER_SIZE,
    CompactV2MetadataSchema, CompactV2MetadataSchemaError, decode_compact_v2_metadata,
    detect_compact_v2_metadata_schema, normalize_historical_metadata_bytes,
    select_compact_v2_metadata_schema, select_unpublished_compact_v2_metadata_schema,
};
pub use pubkey_registry::{
    MmapPubkeyRegistry, PubkeySliceResolver, advise_file_dontneed_range, advise_file_sequential,
};
pub use reader::{
    ArchiveFormatVersion, ArchiveGenerationDescriptor, ArchiveReader, ArchiveReaderSourceKind,
    BlockIterator, BorrowedBlockStream, BorrowedBlockStreamIoStats, BorrowedDecodedBlock,
    BorrowedDecodedTxRowIter, BorrowedTransaction, CompiledPubkeyFilter, DecodedBlock,
    DefinitiveV3SlotIndex, GenerationBinding, HashVerification, IndeterminateReason,
    MAX_NETWORK_INPUT_BUFFER_BYTES, MAX_NETWORK_INPUT_WORKERS,
    MAX_ORDERED_PARALLEL_BLOCKS_PER_BATCH, MAX_ORDERED_PARALLEL_COMPRESSED_BUFFERS,
    MAX_ORDERED_PARALLEL_DECODE_WORKERS, MAX_ORDERED_PARALLEL_RETAINED_DECOMPRESSED_BYTES,
    MAX_ORDERED_PARALLEL_TRANSACTIONS_PER_BATCH, MAX_ORDERED_PARALLEL_UNCOMPRESSED_BATCH_BYTES,
    MetadataState, NetworkInputConfig, OpenOptions, OrderedParallelBlockConfig,
    OrderedParallelBlockStats, ProgramInvocationMatch, PubkeyReferenceMatch, RecycledBlockScratch,
    RecycledBlockStats, ScanIterator, ScannedBlock, ScannedTransaction,
    SelectorIndeterminateReason, SelectorOutcome, SignatureReference, TokenBalanceMatch,
    TransactionMatch, V3FrameMode, ValidatedGeneration, compact_v2_first_slot,
    validate_generation_structure,
};
pub use registry_filter_cache::RegistryFilterCacheStats;
pub use signed_message::{
    InstructionDataCandidate, InstructionDataEncoding, MAX_SIGNED_MESSAGE_CANDIDATE_COMBINATIONS,
    MAX_VOTE_HASH_REGISTRY_BYTES, ResolvedAddressTableLookup, SelectedSignedMessage,
    SignedInstruction, SignedInstructionCandidates, SignedMessage, SignedMessageCandidates,
    SignedMessageError, SignedMessageVersion, SignedTransactionConfig, VOTE_HASH_RECORD_LEN,
    VoteHashKind, VoteHashRegistry, VoteHashResolver, reconstruct_canonical_instruction_data_into,
    reconstruct_instruction_data, reconstruct_instruction_data_candidates,
    reconstruct_instruction_data_canonical, select_signed_message_candidate,
    serialize_signed_message, serialize_signed_message_into,
};
#[cfg(feature = "ed25519")]
pub use signed_message::{select_signed_message_candidate_ed25519, verify_ed25519_signatures};
pub use signed_message_stream::{
    SignedMessageSink, SignedMessageStreamError, SignedMessageStreamMode,
    SignedMessageStreamOutcome, SignedMessageStreamResult, SignedMessageStreamScratch,
    stream_compact_v2_signed_message,
};
pub use source::{
    LocalRangeSource, OverlayRangeSource, PinnedLocalObjectIdentity, PinnedLocalRangeSource,
    PinnedLocalRangeSourceStats, RangeSource, SourceResult,
};
pub use transaction_lookup::LocatedArchiveTransaction;

#[cfg(feature = "http")]
pub use archive::{
    CompactV2Archive, CompactV2ArchiveReaderVisitor, CompactV2LocalDescriptor,
    CompactV2OpenOptions, CompactV2TransportKind, CompactV2TransportReceipt, V3AccountTxHit,
    V3AccountTxRoles, V3AccountTxScanOptions, V3FilteredTransactionScanStats, V3MatchedTransaction,
    V3TransactionMatchKind,
};
