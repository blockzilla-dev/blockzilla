//! Resolver abstraction decoupling RPC rendering from storage backends (Cloudflare Worker
//! `FullAccessData` vs native mmap `EpochArchive` vs inline single-block fixtures).

use crate::{base58::encode_quoted_32, writer::JsonByteWriter};
use blockzilla_archive_v2::ArchiveV2VoteHashRef;
use blockzilla_compact::OwnedCompactRecentBlockhash;
use blockzilla_primitives::{CompactPubkey, PubkeyResolver};

/// Which hash column a compact vote-hash reference resolves against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteHashKind {
    Bank,
    BlockId,
    Aux,
}

/// Monomorphized dictionary resolver used by all shared RPC JSON / Base64 / Wincode renderers.
pub trait RpcKeyResolver: PubkeyResolver {
    /// Resolve a `CompactPubkey` (`Id` or `Raw`) to its exact 32-byte value.
    fn resolve_compact_pubkey(&mut self, key: CompactPubkey) -> Result<[u8; 32], String>;

    /// Write a JSON-quoted Base58 pubkey (`"..."`) directly into `w`.
    ///
    /// Backends with a per-slot quoted Base58 table (such as the Worker's `Resolver`) can
    /// override this; other backends inherit `JsonByteWriter`'s 256-slot `EncodedJsonKey` cache.
    #[inline]
    fn write_quoted_pubkey(
        &mut self,
        w: &mut JsonByteWriter,
        key: CompactPubkey,
    ) -> Result<(), String> {
        let bytes = self.resolve_compact_pubkey(key)?;
        w.base58_32(&bytes);
        Ok(())
    }

    /// Resolve a `CompactPubkey` to JSON-quoted Base58 bytes (`"..."`) for callers that inspect
    /// the Base58 text before writing (e.g. `is_reserved_readonly_account_bytes`).
    #[inline]
    fn resolve_pubkey_quoted<'b>(
        &'b mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN + 2],
    ) -> Result<&'b [u8], String> {
        let bytes = self.resolve_compact_pubkey(key)?;
        Ok(encode_quoted_32(&bytes, raw_buf))
    }

    /// Resolve a `CompactPubkey` inside program logs to unquoted Base58 bytes.
    ///
    /// Returns `Err(())` when `CompactPubkey::Id(0)` or an unresolvable ID is encountered,
    /// triggering Agave-compatible empty-log rollback.
    #[inline]
    fn resolve_log_pubkey_bytes<'b>(
        &'b mut self,
        key: CompactPubkey,
        raw_buf: &'b mut [u8; five8::BASE58_ENCODED_32_MAX_LEN],
    ) -> Result<&'b [u8], ()> {
        match key {
            CompactPubkey::Id(0) => Err(()),
            CompactPubkey::Id(id) => {
                let bytes = self.resolve_pubkey(id).ok_or(())?;
                let len = five8::encode_32(&bytes, raw_buf) as usize;
                Ok(&raw_buf[..len])
            }
            CompactPubkey::Raw(bytes) => {
                let len = five8::encode_32(&bytes, raw_buf) as usize;
                Ok(&raw_buf[..len])
            }
        }
    }

    /// Resolve an `OwnedCompactRecentBlockhash` (`Id` or `Nonce`) to 32 bytes.
    fn resolve_recent_blockhash(
        &mut self,
        value: &OwnedCompactRecentBlockhash,
    ) -> Result<[u8; 32], String>;

    /// Resolve a compact vote-hash reference (`Zero`, `Raw`, or `Block(block_id)`).
    fn resolve_vote_hash_ref(
        &self,
        value: ArchiveV2VoteHashRef,
        kind: VoteHashKind,
    ) -> Result<[u8; 32], String>;
}

/// Zero-allocation O(1) `RpcKeyResolver` backed directly by a decoded `BZV3TX01`
/// [`blockzilla_archive_v2::BorrowedV3TxResolveInfo`].
pub struct V3TxResolveResolver<'a> {
    pub resolve_info: &'a blockzilla_archive_v2::BorrowedV3TxResolveInfo<'a>,
}

impl<'a> V3TxResolveResolver<'a> {
    #[inline]
    pub const fn new(resolve_info: &'a blockzilla_archive_v2::BorrowedV3TxResolveInfo<'a>) -> Self {
        Self { resolve_info }
    }
}

impl PubkeyResolver for V3TxResolveResolver<'_> {
    #[inline]
    fn resolve_pubkey(&self, id: u32) -> Option<[u8; 32]> {
        self.resolve_info.pubkey(id)
    }
}

impl RpcKeyResolver for V3TxResolveResolver<'_> {
    #[inline]
    fn resolve_compact_pubkey(&mut self, key: CompactPubkey) -> Result<[u8; 32], String> {
        match key {
            CompactPubkey::Id(id) => self
                .resolve_info
                .pubkey(id)
                .ok_or_else(|| format!("missing tx-local pubkey id {id} in V3TxResolveInfo")),
            CompactPubkey::Raw(bytes) => Ok(bytes),
        }
    }

    #[inline]
    fn resolve_recent_blockhash(
        &mut self,
        value: &OwnedCompactRecentBlockhash,
    ) -> Result<[u8; 32], String> {
        match value {
            OwnedCompactRecentBlockhash::Id(_) => self
                .resolve_info
                .recent_blockhash
                .ok_or_else(|| "missing recent_blockhash in V3TxResolveInfo".to_string()),
            OwnedCompactRecentBlockhash::Nonce(bytes) => Ok(*bytes),
        }
    }

    #[inline]
    fn resolve_vote_hash_ref(
        &self,
        value: ArchiveV2VoteHashRef,
        kind: VoteHashKind,
    ) -> Result<[u8; 32], String> {
        // `X3`: fail closed consistently with Worker & WASM on switch_proof_hash referencing a block id.
        if matches!(kind, VoteHashKind::Aux)
            && let ArchiveV2VoteHashRef::Block(block_id) = value
        {
            return Err(format!(
                "aux vote hash unexpectedly references block id {block_id}"
            ));
        }
        blockzilla_archive_v2::resolve_v3_tx_vote_hash_ref(
            self.resolve_info,
            value,
            matches!(kind, VoteHashKind::BlockId),
        )
    }
}
