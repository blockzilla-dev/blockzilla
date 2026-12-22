pub mod blockhash_builder;
pub mod compact_v2;
pub mod get_block;
pub mod render;
pub mod wire;

pub use blockhash_builder::{
    BlockhashBuildReport, build_blockhash_index_from_archive, discover_archive_epochs,
    read_epoch_blockhashes, read_latest_recent_blockhashes,
};

pub use compact_v2::{
    LocalCompactV2Resolver, ResolvedJsonBatch, scan_compact_v2_epoch_signatures,
    scan_single_block_zst_signatures,
};
pub use get_block::{RemoteGetBlockMode, RemoteGetBlockResolver};
pub use render::{GetTransactionOptions, ResolvedTransaction, TransactionEncoding};
pub use wire::{
    encode_wire_transaction, extract_first_signature_from_wire, extract_message_hash_from_wire,
    extract_message_hash_from_wire_with_algo, extract_txid_from_wire, extract_wire_message,
    split_wire_transaction, split_wire_transaction_any,
};

use anyhow::Result;
use tx_index::{MessageHash32, Pubkey32, Signature64, TxLocator};

/// A search over the candidates of an index. An index can give a wrong candidate, so an error of
/// one candidate does not stop the search. It is the result only if no candidate is a hit.
#[derive(Default)]
pub struct CandidateSearch {
    first_error: Option<anyhow::Error>,
}

impl CandidateSearch {
    /// Returns the hit of one candidate, or keeps its error.
    pub fn hit<T>(&mut self, result: Result<Option<T>>) -> Option<T> {
        result.unwrap_or_else(|error| {
            self.first_error.get_or_insert(error);
            None
        })
    }

    /// Ends a search without a hit.
    pub fn finish(self) -> Result<()> {
        self.first_error.map_or(Ok(()), Err)
    }
}

/// Chained transaction resolver: tries local zero-hop Compact V2 first, then falls back to remote `getBlock`.
#[derive(Default)]
pub struct ChainedResolver {
    pub local: LocalCompactV2Resolver,
    pub remote: Option<RemoteGetBlockResolver>,
}

impl ChainedResolver {
    pub fn new(local: LocalCompactV2Resolver, remote: Option<RemoteGetBlockResolver>) -> Self {
        Self { local, remote }
    }

    /// Without a remote source, the local source gets each slot. Thus an epoch that it cannot read
    /// (`I8`: Definitive V3 files) is an error and not a missing transaction.
    fn asks_local(&self, slot: u64) -> bool {
        self.remote.is_none() || self.local.covers_slot(slot)
    }

    pub async fn resolve_by_signature(
        &self,
        slot: u64,
        tx_index: u16,
        expected_sig: &Signature64,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        if self.asks_local(slot)
            && let Some(res) =
                self.local
                    .resolve_by_signature(slot, tx_index, expected_sig, opts)?
        {
            return Ok(Some(res));
        }
        if let Some(remote) = &self.remote {
            return remote
                .resolve_by_signature(slot, tx_index, expected_sig, opts)
                .await;
        }
        Ok(None)
    }

    pub async fn resolve_by_message_hash(
        &self,
        slot: u64,
        tx_index: u16,
        expected_msg_hash: &MessageHash32,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        self.resolve_by_message_hash_with_sig_ordinal(slot, tx_index, None, expected_msg_hash, opts)
            .await
    }

    pub async fn resolve_by_message_hash_with_sig_ordinal(
        &self,
        slot: u64,
        tx_index: u16,
        sig_ordinal: Option<u32>,
        expected_msg_hash: &MessageHash32,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        if self.asks_local(slot)
            && let Some(res) = self.local.resolve_by_message_hash_with_sig_ordinal(
                slot,
                tx_index,
                sig_ordinal,
                expected_msg_hash,
                opts,
            )?
        {
            return Ok(Some(res));
        }
        if let Some(remote) = &self.remote {
            return remote
                .resolve_by_message_hash(slot, tx_index, expected_msg_hash, opts)
                .await;
        }
        Ok(None)
    }

    /// Resolve exact `u32` `tx_index` within `slot` from `sig_ordinal` (for mega-block overflow sentinels).
    pub fn resolve_tx_index_by_sig_ordinal(
        &self,
        slot: u64,
        sig_ordinal: u32,
    ) -> Result<Option<u32>> {
        if self.asks_local(slot) {
            return self
                .local
                .resolve_tx_index_by_sig_ordinal(slot, sig_ordinal);
        }
        Ok(None)
    }

    /// Direct O(1) finalized transaction fetch by canonical `TxLocator(slot, tx_index)`.
    pub async fn resolve_by_locator(
        &self,
        locator: TxLocator,
        opts: GetTransactionOptions,
    ) -> Result<Option<ResolvedTransaction>> {
        if self.asks_local(locator.slot())
            && let Some(res) = self.local.resolve_by_locator(locator, opts)?
        {
            return Ok(Some(res));
        }
        if let Some(remote) = &self.remote {
            return remote.resolve_by_locator(locator, opts).await;
        }
        Ok(None)
    }

    /// Zero-AST direct JSON byte fetch by canonical `TxLocator(slot, tx_index)`.
    pub async fn resolve_by_locator_json_bytes(
        &self,
        locator: TxLocator,
        opts: GetTransactionOptions,
    ) -> Result<Option<Vec<u8>>> {
        if self.asks_local(locator.slot())
            && let Some(bytes) = self.local.resolve_by_locator_json_bytes(locator, opts)?
        {
            return Ok(Some(bytes));
        }
        if let Some(remote) = &self.remote
            && let Some(res) = remote.resolve_by_locator(locator, opts).await?
        {
            return Ok(Some(serde_json::to_vec(&res.into_solana_rpc_value())?));
        }
        Ok(None)
    }

    /// Batched zero-AST direct JSON byte fetch into one contiguous byte arena.
    pub async fn resolve_batch_by_locators_json_bytes(
        &self,
        locators: &[TxLocator],
        opts: GetTransactionOptions,
    ) -> Result<ResolvedJsonBatch> {
        if locators.is_empty() {
            return Ok(ResolvedJsonBatch::default());
        }
        if self.remote.is_none() {
            return self
                .local
                .resolve_batch_by_locators_json_bytes(locators, opts);
        }

        let mut local_locs = Vec::new();
        let mut local_positions = Vec::new();
        let mut remote_locs = Vec::new();
        let mut remote_positions = Vec::new();
        for (pos, &loc) in locators.iter().enumerate() {
            if self.local.covers_slot(loc.slot()) {
                local_locs.push(loc);
                local_positions.push(pos);
            } else {
                remote_locs.push(loc);
                remote_positions.push(pos);
            }
        }

        let mut out = if local_locs.len() == locators.len() {
            let local_batch = self
                .local
                .resolve_batch_by_locators_json_bytes(&local_locs, opts)?;
            for (pos, range) in local_batch.ranges.iter().enumerate() {
                if range.is_none() {
                    remote_locs.push(locators[pos]);
                    remote_positions.push(pos);
                }
            }
            local_batch
        } else {
            let mut combined = ResolvedJsonBatch {
                buf: Vec::with_capacity(locators.len().saturating_mul(2048)),
                ranges: vec![None; locators.len()],
            };
            if !local_locs.is_empty() {
                let local_batch = self
                    .local
                    .resolve_batch_by_locators_json_bytes(&local_locs, opts)?;
                let base_offset = combined.buf.len();
                combined.buf.extend_from_slice(&local_batch.buf);
                for (pos, (loc, range)) in local_positions
                    .into_iter()
                    .zip(local_locs.into_iter().zip(local_batch.ranges))
                {
                    if let Some((s, e)) = range {
                        combined.ranges[pos] = Some((base_offset + s, base_offset + e));
                    } else {
                        remote_locs.push(loc);
                        remote_positions.push(pos);
                    }
                }
            }
            combined
        };

        if !remote_locs.is_empty()
            && let Some(remote) = &self.remote
        {
            let remote_hits = remote.resolve_batch_by_locators(&remote_locs, opts).await?;
            for (pos, (_, hit)) in remote_positions.into_iter().zip(remote_hits) {
                if let Some(tx) = hit {
                    let start = out.buf.len();
                    serde_json::to_writer(&mut out.buf, &tx.into_solana_rpc_value())?;
                    out.ranges[pos] = Some((start, out.buf.len()));
                }
            }
        }
        Ok(out)
    }

    /// Batched finalized transaction fetch: groups by `slot` so each block frame is decoded once.
    pub async fn resolve_batch_by_locators(
        &self,
        locators: &[TxLocator],
        opts: GetTransactionOptions,
    ) -> Result<Vec<(TxLocator, Option<ResolvedTransaction>)>> {
        let mut results: Vec<Option<ResolvedTransaction>> = vec![None; locators.len()];
        let mut local_locs = Vec::new();
        let mut local_positions = Vec::new();
        let mut remote_locs = Vec::new();
        let mut remote_positions = Vec::new();

        for (pos, &loc) in locators.iter().enumerate() {
            if self.asks_local(loc.slot()) {
                local_locs.push(loc);
                local_positions.push(pos);
            } else if self.remote.is_some() {
                remote_locs.push(loc);
                remote_positions.push(pos);
            }
        }

        if !local_locs.is_empty() {
            let local_hits = self.local.resolve_batch_by_locators(&local_locs, opts)?;
            for (pos, (loc, hit)) in local_positions.into_iter().zip(local_hits) {
                if hit.is_some() {
                    results[pos] = hit;
                } else if self.remote.is_some() {
                    remote_locs.push(loc);
                    remote_positions.push(pos);
                }
            }
        }

        if !remote_locs.is_empty()
            && let Some(remote) = &self.remote
        {
            let remote_hits = remote.resolve_batch_by_locators(&remote_locs, opts).await?;
            for (pos, (_, hit)) in remote_positions.into_iter().zip(remote_hits) {
                results[pos] = hit;
            }
        }

        Ok(locators.iter().copied().zip(results).collect())
    }

    /// Dense-slot filtered fetch: decodes `slot` once and returns only transactions touching `account`.
    pub async fn resolve_slot_for_account(
        &self,
        slot: u64,
        account: &Pubkey32,
        opts: GetTransactionOptions,
    ) -> Result<Vec<ResolvedTransaction>> {
        if self.asks_local(slot) {
            return self.local.resolve_slot_for_account(slot, account, opts);
        }
        if let Some(remote) = &self.remote {
            return remote.resolve_slot_for_account(slot, account, opts).await;
        }
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use blockzilla_compact_v2_reader::manifest::BLOCKS_FILE;
    use serde_json::json;
    use std::path::Path;
    use tx_index::parse_signature;

    const EPOCH: u64 = 1_000;
    const SLOT: u64 = EPOCH * tx_index::SLOTS_PER_EPOCH + 7;

    fn first_tx() -> TxLocator {
        TxLocator::try_new(SLOT, 0).unwrap()
    }

    /// An archive root with one epoch folder that has only one file of the Definitive V3 layout.
    fn v3_only_archive(epoch: u64, file: &str) -> (tempfile::TempDir, LocalCompactV2Resolver) {
        let root = tempfile::tempdir().unwrap();
        let epoch_dir = root.path().join(format!("epoch-{epoch}"));
        std::fs::create_dir(&epoch_dir).unwrap();
        std::fs::write(epoch_dir.join(file), b"v3").unwrap();
        let mut local = LocalCompactV2Resolver::new();
        local.set_archive_root(root.path(), 1);
        (root, local)
    }

    /// Calls each lookup function for one transaction. The value is `true` for a hit.
    async fn lookups(
        chained: &ChainedResolver,
        locator: TxLocator,
    ) -> [(&'static str, Result<bool>); 8] {
        let (slot, opts) = (locator.slot(), GetTransactionOptions::default());
        let index = u16::try_from(locator.tx_index()).unwrap();
        [
            (
                "resolve_by_signature",
                chained
                    .resolve_by_signature(slot, index, &[7; 64], opts)
                    .await
                    .map(|found| found.is_some()),
            ),
            (
                "resolve_by_message_hash",
                chained
                    .resolve_by_message_hash(slot, index, &[7; 32], opts)
                    .await
                    .map(|found| found.is_some()),
            ),
            (
                "resolve_tx_index_by_sig_ordinal",
                chained
                    .resolve_tx_index_by_sig_ordinal(slot, 0)
                    .map(|found| found.is_some()),
            ),
            (
                "resolve_by_locator",
                chained
                    .resolve_by_locator(locator, opts)
                    .await
                    .map(|found| found.is_some()),
            ),
            (
                "resolve_by_locator_json_bytes",
                chained
                    .resolve_by_locator_json_bytes(locator, opts)
                    .await
                    .map(|found| found.is_some()),
            ),
            (
                "resolve_batch_by_locators_json_bytes",
                chained
                    .resolve_batch_by_locators_json_bytes(&[locator], opts)
                    .await
                    .map(|batch| batch.found_count() != 0),
            ),
            (
                "resolve_batch_by_locators",
                chained
                    .resolve_batch_by_locators(&[locator], opts)
                    .await
                    .map(|batch| batch.iter().any(|(_, found)| found.is_some())),
            ),
            (
                "resolve_slot_for_account",
                chained
                    .resolve_slot_for_account(slot, &[7; 32], opts)
                    .await
                    .map(|found| !found.is_empty()),
            ),
        ]
    }

    /// `Ok(None)` becomes `result: null`, and a client reads this as "no such transaction".
    #[tokio::test]
    async fn an_epoch_with_only_v3_files_is_an_error_and_not_a_missing_transaction() {
        for file in ["slot_offsets.bin", "blocks.zstd", "blocks-000.zstd"] {
            for has_live_chunk in [false, true] {
                let (root, mut local) = v3_only_archive(EPOCH, file);
                if has_live_chunk {
                    let span = u64::from(tx_index::SHRED_CHUNK_SLOTS);
                    let first = SLOT / span * span;
                    let chunk = root.path().join(format!(
                        "live/epoch-{EPOCH}/chunk-{first:012}-{:012}",
                        first + span - 1
                    ));
                    std::fs::create_dir_all(&chunk).unwrap();
                    std::fs::write(chunk.join(BLOCKS_FILE), b"").unwrap();
                    local.set_shred_root(root.path().join("live"));
                    assert!(local.covers_slot(SLOT));
                }
                let local_path = root.path().to_string_lossy().into_owned();
                let silent: Vec<_> = lookups(&ChainedResolver::new(local, None), first_tx())
                    .await
                    .into_iter()
                    .filter(|(_, result)| {
                        // The transaction server sends this text to its clients.
                        !result.as_ref().is_err_and(|error| {
                            let text = error.to_string();
                            text.contains("Definitive V3 layout") && !text.contains(&local_path)
                        })
                    })
                    .map(|(name, result)| format!("{name}: {result:?}"))
                    .collect();
                assert!(silent.is_empty(), "{file} {has_live_chunk}: {silent:#?}");
            }
        }
    }

    /// The V3 folder of an epoch says nothing about a block that is available as Compact V2.
    #[tokio::test]
    async fn an_absent_index_of_a_compact_v2_block_is_a_missing_transaction() {
        let (_root, mut local) = v3_only_archive(822, "slot_offsets.bin");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");
        let slot = local.add_single_block_zst(fixture).unwrap();
        assert_eq!(slot / tx_index::SLOTS_PER_EPOCH, 822);
        let absent = TxLocator::try_new(slot, 60_000).unwrap();
        for (name, result) in lookups(&ChainedResolver::new(local, None), absent).await {
            // This function reads only epoch folders.
            if name != "resolve_tx_index_by_sig_ordinal" {
                assert!(matches!(result, Ok(false)), "{name}: {result:?}");
            }
        }
    }

    #[tokio::test]
    async fn an_absent_epoch_is_a_missing_transaction() {
        let root = tempfile::tempdir().unwrap();
        let mut local = LocalCompactV2Resolver::new();
        local.set_archive_root(root.path(), 1);
        let found = ChainedResolver::new(local, None)
            .resolve_by_locator(first_tx(), GetTransactionOptions::default())
            .await
            .unwrap();
        assert!(found.is_none());
    }

    /// The local V3 files must not hide a remote source that can answer.
    #[tokio::test]
    async fn the_remote_source_answers_for_an_epoch_with_only_v3_files() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let len = stream.read(&mut request).unwrap();
            let body = r#"{"jsonrpc":"2.0","result":null,"id":1}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            String::from_utf8_lossy(&request[..len]).into_owned()
        });

        let (_root, local) = v3_only_archive(EPOCH, "slot_offsets.bin");
        let remote =
            RemoteGetBlockResolver::new(url, None, RemoteGetBlockMode::BlockzillaHttp).unwrap();
        let found = ChainedResolver::new(local, Some(remote))
            .resolve_by_locator(first_tx(), GetTransactionOptions::default())
            .await
            .unwrap();
        assert!(found.is_none());
        let request = server.join().unwrap();
        assert!(
            request.starts_with(&format!("GET /block/{SLOT}.json")),
            "{request}"
        );
    }

    #[test]
    fn wire_roundtrip_legacy_and_v1_extracts_sig_and_message_hash() {
        let sig = [7u8; 64];
        let legacy_msg = [0x01, 0x00, 0x01, 0x01];
        let legacy_wire = encode_wire_transaction(&[sig], &legacy_msg, false).unwrap();
        let (got_sig, got_msg) = split_wire_transaction(&legacy_wire, Some(false)).unwrap();
        assert_eq!(got_sig, sig);
        assert_eq!(got_msg, legacy_msg);

        // Minimal SIMD-0385 V1 message: 0x81, header(1,0,0), config_mask=0 (4B),
        // lifetime_specifier/blockhash (32B), num_ix=0 (1B), num_addresses=1 (1B), key0 (32B).
        let mut v1_msg = Vec::new();
        v1_msg.extend_from_slice(&[0x81, 1, 0, 0]);
        v1_msg.extend_from_slice(&0u32.to_le_bytes());
        v1_msg.extend_from_slice(&[9u8; 32]);
        v1_msg.push(0); // num_instructions
        v1_msg.push(1); // num_addresses
        v1_msg.extend_from_slice(&[5u8; 32]);
        let v1_wire = encode_wire_transaction(&[sig], &v1_msg, true).unwrap();
        let (got_v1_sig, got_v1_msg) = split_wire_transaction(&v1_wire, None).unwrap();
        assert_eq!(got_v1_sig, sig);
        assert_eq!(got_v1_msg, v1_msg.as_slice());
    }

    #[test]
    fn local_and_remote_get_block_resolvers_verify_exact_signature() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");
        let mut local = LocalCompactV2Resolver::new();
        let slot = local.add_single_block_zst(&fixture).unwrap();
        assert_eq!(slot, 355_294_915);

        let sig0 =
            parse_signature("2WNppH75XMwfRjvZyri366Sygm7LPSiWdDS4XPKqKL9ie9Vv6YQ3zvWfvZVNpsBH6WqNBmUawknGEx8quQ2bTDSd")
                .unwrap();

        let tx_b64 = local
            .resolve_by_signature(
                slot,
                0,
                &sig0,
                GetTransactionOptions {
                    encoding: TransactionEncoding::Base64,
                    max_supported_transaction_version: Some(0),
                    ..GetTransactionOptions::default()
                },
            )
            .unwrap()
            .unwrap();
        let b64_str = tx_b64.transaction[0].as_str().unwrap().to_owned();
        let msg_hash0 = tx_b64.message_hash.unwrap();

        // Also verify SHA-256 message hash resolution & fail-closed cross-algo rejection.
        let sha_opts = GetTransactionOptions {
            encoding: TransactionEncoding::Base64,
            max_supported_transaction_version: Some(0),
            hash_algo: tx_index::MessageHashAlgo::Sha256,
        };
        let tx_b64_sha = local
            .resolve_by_signature(slot, 0, &sig0, sha_opts)
            .unwrap()
            .unwrap();
        let sha_hash0 = tx_b64_sha.message_hash.unwrap();
        assert_ne!(sha_hash0, msg_hash0);
        assert!(
            local
                .resolve_by_message_hash(slot, 0, &sha_hash0, sha_opts)
                .unwrap()
                .is_some()
        );
        assert!(
            local
                .resolve_by_message_hash(
                    slot,
                    0,
                    &sha_hash0,
                    GetTransactionOptions {
                        encoding: TransactionEncoding::Base64,
                        max_supported_transaction_version: Some(0),
                        hash_algo: tx_index::MessageHashAlgo::Blake3,
                    },
                )
                .unwrap()
                .is_none()
        );

        // Wrong signature must fail closed (return None).
        let mut wrong_sig = sig0;
        wrong_sig[0] ^= 1;
        assert!(
            local
                .resolve_by_signature(slot, 0, &wrong_sig, GetTransactionOptions::default())
                .unwrap()
                .is_none()
        );

        // Verify RemoteGetBlockResolver URL construction + getBlock JSON slicing & cryptographic verification.
        let remote = RemoteGetBlockResolver::new(
            "https://getblock.example.internal",
            None,
            RemoteGetBlockMode::BlockzillaHttp,
        )
        .unwrap();
        assert_eq!(
            remote.build_blockzilla_url(
                slot,
                GetTransactionOptions {
                    encoding: TransactionEncoding::Base64,
                    max_supported_transaction_version: Some(0),
                    ..GetTransactionOptions::default()
                },
            ),
            "https://getblock.example.internal/block/355294915.json?encoding=base64&maxSupportedTransactionVersion=0"
        );

        let mock_block = json!({
            "blockTime": 1700000000i64,
            "transactions": [
                {
                    "transaction": [b64_str, "base64"],
                    "meta": { "err": null, "fee": 5000 },
                    "version": "legacy"
                }
            ]
        });
        let remote_hit = RemoteGetBlockResolver::resolve_by_signature_from_block_value(
            &mock_block,
            slot,
            0,
            &sig0,
        )
        .unwrap()
        .unwrap();
        assert_eq!(remote_hit.signature, sig0);
        assert_eq!(remote_hit.message_hash, Some(msg_hash0));
        assert_eq!(
            BASE64
                .decode(remote_hit.transaction[0].as_str().unwrap())
                .unwrap(),
            BASE64
                .decode(tx_b64.transaction[0].as_str().unwrap())
                .unwrap()
        );

        let remote_msg_hit =
            RemoteGetBlockResolver::resolve_by_message_hash_from_base64_block_value(
                &mock_block,
                slot,
                0,
                &msg_hash0,
            )
            .unwrap()
            .unwrap();
        assert_eq!(remote_msg_hit.signature, sig0);

        let remote_sha_hit =
            RemoteGetBlockResolver::resolve_by_message_hash_from_base64_block_value_with_algo(
                &mock_block,
                slot,
                0,
                &sha_hash0,
                tx_index::MessageHashAlgo::Sha256,
            )
            .unwrap()
            .unwrap();
        assert_eq!(remote_sha_hit.signature, sig0);
        assert_eq!(remote_sha_hit.message_hash, Some(sha_hash0));

        // Wrong signature or wrong message hash fails closed on remote payload too.
        assert!(
            RemoteGetBlockResolver::resolve_by_signature_from_block_value(
                &mock_block,
                slot,
                0,
                &wrong_sig
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn locator_batch_and_dense_slot_account_filter_on_real_fixture() {
        use tx_index::{
            AddressTxStore, DecodedSlotHits, GetTransactionsForAddressRequestV1,
            MemoryAddressTxStore, PdaScopeV1, REQ_FLAG_DESCENDING, REQ_FLAG_INCLUDE_STATUS_BITMAP,
            WIRE_VERSION_V1, parse_pubkey_bs58,
        };

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");
        let mut local = LocalCompactV2Resolver::new();
        let slot = local.add_single_block_zst(&fixture).unwrap();
        let opts = GetTransactionOptions {
            encoding: TransactionEncoding::Json,
            max_supported_transaction_version: Some(0),
            ..GetTransactionOptions::default()
        };

        // Direct locator lookup + batch grouped lookup
        let loc0 = TxLocator::try_new(slot, 0).unwrap();
        let loc2 = TxLocator::try_new(slot, 2).unwrap();
        let loc_oob = TxLocator::try_new(slot, 999_999).unwrap();

        let single0 = local.resolve_by_locator(loc0, opts).unwrap().unwrap();
        assert_eq!(single0.slot, slot);
        assert_eq!(single0.tx_index, 0);

        let batch = local
            .resolve_batch_by_locators(&[loc2, loc0, loc_oob], opts)
            .unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0].0, loc2);
        assert_eq!(batch[0].1.as_ref().unwrap().tx_index, 2);
        assert_eq!(batch[1].0, loc0);
        assert_eq!(batch[1].1.as_ref().unwrap().signature, single0.signature);
        assert!(batch[2].1.is_none());

        // Ingest the real mainnet block into MemoryAddressTxStore and verify parity with resolve_slot_for_account!
        let mut store = MemoryAddressTxStore::new();
        let count = local
            .ingest_single_blocks_into_address_store(&mut store)
            .unwrap();
        assert!(count > 10);

        let first_key_b58 = single0
            .transaction
            .pointer("/message/accountKeys/0")
            .and_then(|v| v.as_str())
            .unwrap();
        let first_pk = parse_pubkey_bs58(first_key_b58).unwrap();

        let direct_hits = local
            .resolve_slot_for_account(slot, &first_pk, opts)
            .unwrap();
        assert!(!direct_hits.is_empty());

        let page = store
            .query_address_page(&GetTransactionsForAddressRequestV1 {
                version: WIRE_VERSION_V1,
                flags: REQ_FLAG_DESCENDING | REQ_FLAG_INCLUDE_STATUS_BITMAP,
                pubkey: first_pk,
                pda_scope: PdaScopeV1::None,
                cursor: 0,
                until_cursor: 0,
                max_slots: 100,
                max_inline_offsets: 10_000,
            })
            .unwrap()
            .decode_entries()
            .unwrap();
        assert_eq!(page.slots.len(), 1);
        let indexed_tx_idxs: Vec<u32> = match &page.slots[0].hits {
            DecodedSlotHits::Single(tx) => vec![tx.locator.tx_index()],
            DecodedSlotHits::Inline(txs) => txs.iter().map(|t| t.locator.tx_index()).collect(),
            DecodedSlotHits::Summary { .. } => panic!("unexpected summary"),
        };
        let direct_tx_idxs: Vec<u32> = direct_hits.iter().map(|t| t.tx_index).collect();
        assert_eq!(indexed_tx_idxs, direct_tx_idxs);
    }

    #[test]
    fn direct_json_bytes_matches_resolved_rpc_value_exact_on_real_fixture() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");
        let mut local = LocalCompactV2Resolver::new();
        let slot = local.add_single_block_zst(&fixture).unwrap();
        let locs: Vec<TxLocator> = (0..32u32)
            .map(|i| TxLocator::try_new(slot, i * 10).unwrap())
            .collect();

        for encoding in [TransactionEncoding::Json, TransactionEncoding::Base64] {
            let opts = GetTransactionOptions {
                encoding,
                max_supported_transaction_version: Some(1),
                ..GetTransactionOptions::default()
            };
            let ref_batch = local.resolve_batch_by_locators(&locs, opts).unwrap();
            let raw_batch = local
                .resolve_batch_by_locators_json_bytes(&locs, opts)
                .unwrap();
            assert_eq!(ref_batch.len(), raw_batch.ranges.len());

            for (i, ((loc, ref_tx), _)) in ref_batch.into_iter().zip(&raw_batch.ranges).enumerate()
            {
                let raw_slice = raw_batch.slice(i);
                match (ref_tx, raw_slice) {
                    (Some(expected), Some(bytes)) => {
                        let got_val: serde_json::Value = serde_json::from_slice(bytes)
                            .unwrap_or_else(|e| {
                                panic!(
                                    "invalid JSON at idx {i} ({loc}) encoding {encoding:?}: {e}\n{}",
                                    String::from_utf8_lossy(bytes)
                                )
                            });
                        let exp_bytes =
                            serde_json::to_vec(&expected.into_solana_rpc_value()).unwrap();
                        let exp_val: serde_json::Value =
                            serde_json::from_slice(&exp_bytes).unwrap();
                        assert_eq!(
                            got_val, exp_val,
                            "JSON mismatch at idx {i} ({loc}) encoding {encoding:?}"
                        );
                    }
                    (None, None) => {}
                    (a, b) => panic!(
                        "presence mismatch at idx {i}: expected {}, got {}",
                        a.is_some(),
                        b.is_some()
                    ),
                }
            }

            // Also verify single-tx API parity
            let single_bytes = local
                .resolve_by_locator_json_bytes(locs[0], opts)
                .unwrap()
                .unwrap();
            let single_ref_bytes = serde_json::to_vec(
                &local
                    .resolve_by_locator(locs[0], opts)
                    .unwrap()
                    .unwrap()
                    .into_solana_rpc_value(),
            )
            .unwrap();
            let single_ref: serde_json::Value = serde_json::from_slice(&single_ref_bytes).unwrap();
            let single_got: serde_json::Value = serde_json::from_slice(&single_bytes).unwrap();
            assert_eq!(single_got, single_ref);
        }
    }
}
