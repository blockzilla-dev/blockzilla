//! Shared Solana wire codecs used by Blockzilla and source adapters.
//!
//! These codecs preserve the existing signed transaction, execution metadata
//! and source metadata encodings. CAR transport and reconstruction are owned
//! by the separate source adapter.

pub mod blockmarker;
#[cfg(feature = "protobuf")]
mod convert_metadata;
#[cfg(feature = "protobuf")]
pub mod metadata_decoder;
pub mod short_vec;
pub mod slot_meta;
pub mod stored_transaction;
pub mod versioned_transaction;

#[cfg(feature = "protobuf")]
#[path = "generated/solana.storage.confirmed_block.rs"]
pub mod confirmed_block;

#[cfg(feature = "protobuf")]
#[doc(hidden)]
#[path = "generated/quick_protobuf/mod.rs"]
pub mod confirmed_block_borrowed;
