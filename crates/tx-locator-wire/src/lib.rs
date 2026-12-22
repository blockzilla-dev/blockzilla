//! `wasm32`-clean shared wire protocol, `BZAX01` byte-range shard reader, and Compact V2
//! single-tx / batch-tx slot-slicing planner shared between native `blockzilla-get-transaction`
//! and Cloudflare Workers (`blockzilla-get-block`).

pub mod bzax02;
pub mod bzax_range;
pub mod slot_slice;
pub mod wire;

pub use bzax02::{
    BZAX02_ACCOUNT_RECORD_BYTES, BZAX02_ACCOUNTS_FILE, BZAX02_ACCOUNTS_FIXED_HEADER_BYTES,
    BZAX02_ACCOUNTS_HEADER_BYTES, BZAX02_ACCOUNTS_MAGIC, BZAX02_ACCOUNTS_PREFIX_TABLE_BYTES,
    BZAX02_BLOCK_TIMES_FILE, BZAX02_BLOCK_TIMES_HEADER_BYTES, BZAX02_BLOCK_TIMES_MAGIC,
    BZAX02_DEFAULT_CHUNK_MAX_TXS, BZAX02_DEFAULT_CHUNK_SLOTS, BZAX02_FLAG_HAS_BLOCK_TIMES,
    BZAX02_FLAG_HAS_PDA_INDEX, BZAX02_FLAG_HAS_SKIP_TABLE, BZAX02_FLAG_VOTES_EXCLUDED,
    BZAX02_META_FILE, BZAX02_META_SCHEMA, BZAX02_MULTI_SKIP_BIT, BZAX02_POSTINGS_FILE,
    BZAX02_POSTINGS_HEADER_BYTES, BZAX02_POSTINGS_MAGIC, BZAX02_PREFIX_TABLE_LEN,
    BZAX02_SKIP_RECORD_BYTES, BZAX02_SKIPS_FILE, BZAX02_SKIPS_HEADER_BYTES, BZAX02_SKIPS_MAGIC,
    BZAX02_SLOT_REL_MASK, BZAX02_VERSION, BZPD01_LINK_RECORD_BYTES, BZPD01_LINKS_FILE,
    BZPD01_LINKS_HEADER_BYTES, BZPD01_LINKS_MAGIC, BZPD01_META_FILE, BZPD01_PROGRAMS_FILE,
    BZPD01_PROGRAMS_HEADER_BYTES, BZPD01_PROGRAMS_MAGIC, BZPD01_VERSION,
    BZPD01_WALLET_RECORD_BYTES, BZPD01_WALLETS_FILE, BZPD01_WALLETS_FIXED_HEADER_BYTES,
    BZPD01_WALLETS_HEADER_BYTES, BZPD01_WALLETS_MAGIC, Bzax02AccountRecord, Bzax02AccountsHeader,
    Bzax02ChunkEncoderScratch, Bzax02EpochMeta, Bzax02SkipBlock, Bzpd01LinkRecord,
    Bzpd01WalletRecord, Bzpd01WalletsHeader, SPL_TOKEN_PROGRAM_BYTES, TOKEN_2022_PROGRAM_BYTES,
    bzax02_account_bucket_byte_range, bzpd01_wallet_bucket_byte_range,
    classify_fwpda_relation_kind, decode_bzax02_block_times, decode_bzax02_skip_blocks,
    decode_bzpd01_links, decode_bzpd01_programs, decode_prefix_table_16,
    encode_bzax02_block_times_header, encode_bzax02_packed_chunk_append,
    encode_bzax02_posting_chunk_into, encode_bzax02_posting_chunk_reusing,
    encode_bzax02_postings_header, encode_bzax02_skips_header, encode_bzpd01_links_header,
    encode_bzpd01_programs, pack_bzax02_loc, pda_evidence_priority, pubkey_prefix_16,
    search_bzax02_account_bucket, search_bzpd01_wallet_bucket, unpack_bzax02_err,
    unpack_bzax02_slot_rel, unpack_bzax02_tx_index,
};

pub use bzax_range::{
    ADDRESS_SHARD_MAGIC, AccountTxPosting, AddressIndexStats, BZAX_FOOTER_LEN, BzaxReadPlan,
    DEFAULT_SKIP_BLOCK_SLOTS, MAX_PAGE_SLOTS, OrientedAccountStream, ParsedAddressQueryBounds,
    PlannedAccountStream, RegisteredPda, ShardAccountEntry, ShardDirectoryV1, ShardSkipBlock,
    append_decoded_block_postings, append_decoded_block_postings_slice, decode_bzax_skip_block,
    decode_bzax_skip_block_into, locator_in_bounds, merge_stream_slices_into_page,
    merge_streams_into_page, parse_bzax_directory, parse_bzax_footer, parse_request_bounds,
    plan_bzax_reads, select_overlapping_blocks, validate_bzax_header_magic,
};
pub use slot_slice::{
    CoalescedByteRange, CompactTxRowMeta, PlannedSlotFetch, SlotTxBatchPlan, TxSliceSpec,
    coalesce_signature_ranges, compute_tx_slices,
};
#[cfg(feature = "compact-v2-slice")]
pub use slot_slice::{HotBlockTxSlice, slice_hot_block_blob};
pub use wire::{
    ALPENGLOW_FIRST_SLOT, AddressTxPageBuilder, AddressTxPageV1, COMMITMENT_CONFIRMED,
    COMMITMENT_FINALIZED, COMMITMENT_PROCESSED, DecodedAddressTxPage, DecodedSlotEntry,
    DecodedSlotHits, DecodedTxEntry, FLAG_DESCENDING, FLAG_HAS_BLOCK_TIMES, FLAG_HAS_MORE,
    FLAG_HAS_RELATED_ACCOUNTS, FLAG_HAS_STATUS_BITMAP, GetMessageStatusRequestV1,
    GetMessageStatusResponseV1, GetTransactionStatusRequestV1, GetTransactionStatusResponseV1,
    GetTransactionsForAddressRequestV1, GetTransactionsRequestV1, MAX_RPC_WINCODE_BYTES,
    MSG_STATUS_EXPIRED, MSG_STATUS_FLAG_INCLUDE_SIGNATURE, MSG_STATUS_FLAG_INCLUDE_VOTES,
    MSG_STATUS_FLAG_SEARCH_HISTORY, MSG_STATUS_FOUND, MSG_STATUS_NOT_FOUND, MessageOccurrenceV1,
    MessageStatusHintV1, PageTxInput, PdaScopeV1, Pubkey32, RECENT_BLOCKHASH_WINDOW,
    RELATION_GENERIC, RELATION_NONCE_OR_MULTISIG, RELATION_PDA_SEED, RELATION_SPL_TOKEN_ATA,
    RELATION_STAKE_AUTHORITY, RELATION_TOKEN_2022_ATA, REQ_FLAG_DESCENDING,
    REQ_FLAG_INCLUDE_BLOCK_TIMES, REQ_FLAG_INCLUDE_STATUS_BITMAP, RecentBlockhashCheck,
    RecentBlockhashesV1, RelatedAccountMeta, RelatedAccountV1, SINGLE_TX_FLAG_HAS_ERROR,
    SINGLE_TX_FLAG_HAS_METADATA, SINGLE_TX_FLAG_MESSAGE_V0, SINGLE_TX_FLAG_MESSAGE_V1,
    SINGLE_TX_FLAG_META_SCHEMA_LEGACY, SOLANA_VALID_BLOCKHASH_AGE, SingleTxBundleV1, SlotTag,
    TX_ERR_FAILED, TX_ERR_OK, TX_ERR_UNKNOWN, TX_REQ_FLAG_BASE64_ENCODING, TX_REQ_FLAG_SUPPORT_V0,
    TX_REQ_FLAG_SUPPORT_V1, TX_REQ_FLAG_SUPPORT_V2, TX_STATUS_EXPIRED,
    TX_STATUS_FLAG_INCLUDE_SIGNATURE, TX_STATUS_FLAG_INCLUDE_VOTES, TX_STATUS_FLAG_SEARCH_HISTORY,
    TX_STATUS_FOUND, TX_STATUS_NOT_FOUND, TransactionOccurrenceV1, TransactionStatusHintV1,
    TxAccountRefTag, TxLocator, VisitedPageEvent, WINCODE_CONTENT_TYPE, WIRE_VERSION_V1,
    decode_wincode_bounded, encode_message_status_response_slice, encode_wincode,
    encode_wincode_into, format_pubkey_bs58, parse_pubkey_bs58, parse_tx_locator,
    relation_kind_name, write_pubkey_bs58,
};
