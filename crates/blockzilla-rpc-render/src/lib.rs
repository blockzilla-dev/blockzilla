//! Shared zero-allocation Solana RPC JSON, Base64, and Wincode (`SingleTxBundleV1`) renderer
//! for both Cloudflare Workers (`wasm32-unknown-unknown`) and native targets (`x86_64` / `aarch64`).

pub mod base58;
pub mod error;
pub mod fast_base64;
pub mod ix_reconstruct;
pub mod logs;
pub mod resolver;
pub mod rpc_json;
pub mod wire_tx;
pub mod writer;

pub use blockzilla_archive_v2::wire_decode::{
    MessageKind, MessageScratch, MetaScratch, RefScanScratch, ScratchInstruction, ScratchIxData,
    ScratchLookup, scan_metadata_refs_current,
};
pub use error::{
    write_instruction_error, write_optional_transaction_error, write_stored_transaction_error,
    write_transaction_status,
};
pub use ix_reconstruct::{
    compute_budget_instruction_stack, reconstruct_owned_ix_data_into,
    reconstruct_scratch_ix_data_into, system_instruction_bytes_into,
    write_owned_instruction_data_base58, write_scratch_instruction_data_base58,
};
pub use logs::{write_log_messages, write_program_log_with_resolver};
pub use resolver::{RpcKeyResolver, V3TxResolveResolver, VoteHashKind};
pub use rpc_json::{
    GetBlockOptions, SIGNATURE_BYTES, TransactionDetails, TransactionEncoding, TxRenderError,
    TxRenderOptions, check_supported_version, collect_owned_metadata_pubkey_ids,
    encode_single_tx_bundle_v1, encode_v3_tx_bundle_unresolved, is_reserved_readonly_account_bytes,
    message_kind, message_kind_version_number, peek_current_message_kind, rpc_block_time,
    ui_amount_number, write_account_key_object, write_account_key_objects,
    write_block_header_fields, write_compact_pubkey_array, write_compact_reward,
    write_compact_rewards, write_inner_instructions_owned, write_json_rpc_success_prefix,
    write_json_rpc_success_suffix, write_json_rpc_success_suffix_raw_id, write_message_owned,
    write_message_scratch, write_metadata_owned, write_metadata_scratch,
    write_resolved_recent_blockhash, write_return_data, write_reward_partitions,
    write_signatures_array, write_token_balances, write_transaction_config, write_ui_token_amount,
    write_version_field,
};
pub use wire_tx::{
    MAX_TRANSACTION_WIRE_BYTES, WireScratch, encode_wire_transaction_into,
    fill_message_scratch_wire_bytes, fill_message_wire_bytes, write_transaction_base64,
};
pub use writer::{JSON_STREAM_CHUNK_BYTES, JSON_STREAM_CHUNK_HEADROOM, JsonByteWriter};
