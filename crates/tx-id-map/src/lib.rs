pub mod address_indexer;
pub mod format;
pub mod nas_indexer;
pub mod recompute;

pub use address_indexer::{
    AddressEpochIndexOptions, AddressEpochIndexReport, DEFAULT_STAGE2_CHUNK_CAP, HddGate,
    HddGatePermit, build_address_index_for_epoch,
};

pub use format::{
    HASH_SIDECAR_MAGIC, HASH_SIDECAR_RECORD_BYTES, HashSidecarReader, HashSidecarWriter,
    ID_MAP_MAGIC, ID_MAP_RECORD_BYTES, IdMapCatalog, IdMapMeta, IdMapReader, IdMapRecord,
    IdMapSlotEntry, IdMapWriter, export_csv, export_jsonl,
};
pub use nas_indexer::{
    NasIndexOptions, NasIndexReport, NasOutputMode, extract_shred_chunk_live_entries,
    extract_shred_chunk_live_entries_with_algo, run_nas_epoch_indexer,
    run_nas_epoch_indexer_pipelined, run_nas_epoch_indexer_to_spiller,
    run_nas_epoch_indexer_with_stage1,
};
pub use recompute::{
    RecomputeOptions, RecomputeStats, build_id_map_from_compact_v2_epoch,
    build_id_map_from_single_block_zst,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };
    use tx_index::{MessageHashAlgo, parse_signature};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "blockzilla-idmap-test-{}-{}",
                std::process::id(),
                n
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn builds_verifies_queries_and_exports_sample_block_id_map() {
        let dir = TempDir::new();
        let out_path = dir.0.join("slot355294915.bzid");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../bench/sample-block/fixtures/block.compact-v2.zst");

        let (meta, stats) = build_id_map_from_single_block_zst(
            &fixture,
            822,
            &out_path,
            RecomputeOptions {
                verify_all_ed25519: true,
                threads: Some(2),
                sync: false,
                hash_algo: MessageHashAlgo::Blake3,
            },
        )
        .unwrap();

        assert_eq!(meta.tx_count, 2969);
        assert_eq!(stats.ed25519_verified, 2969);

        let reader = IdMapReader::open(&out_path, true).unwrap();
        let (sig0, msg0) = reader.get_at(355_294_915, 0).unwrap().unwrap();
        let expected_sig0 =
            parse_signature("2WNppH75XMwfRjvZyri366Sygm7LPSiWdDS4XPKqKL9ie9Vv6YQ3zvWfvZVNpsBH6WqNBmUawknGEx8quQ2bTDSd")
                .unwrap();
        assert_eq!(sig0, expected_sig0);

        let mut catalog = IdMapCatalog::new();
        catalog.add(reader);
        assert_eq!(
            catalog
                .resolve_signature_for_message_hash(355_294_915, 0, &msg0)
                .unwrap(),
            Some(sig0)
        );
        assert_eq!(
            catalog
                .resolve_message_hash_for_signature(355_294_915, 0, &sig0)
                .unwrap(),
            Some(msg0)
        );

        let reader2 = IdMapReader::open(&out_path, false).unwrap();
        let mut csv_out = Vec::new();
        let rows = export_csv(&reader2, &mut csv_out).unwrap();
        assert_eq!(rows, 2969);
        let csv_text = String::from_utf8(csv_out).unwrap();
        assert!(csv_text.starts_with("slot,tx_index,signature,message_hash\n355294915,0,"));

        // Verify SHA-256 single-block BZID01 round-trip tags hash_algo and differs from BLAKE3.
        let sha_out = dir.0.join("slot355294915-sha256.bzid");
        let (sha_meta, sha_stats) = build_id_map_from_single_block_zst(
            &fixture,
            822,
            &sha_out,
            RecomputeOptions {
                verify_all_ed25519: false,
                threads: Some(2),
                sync: false,
                hash_algo: MessageHashAlgo::Sha256,
            },
        )
        .unwrap();
        assert_eq!(sha_meta.hash_algo, MessageHashAlgo::Sha256);
        assert_eq!(sha_meta.tx_count, 2969);
        assert_eq!(sha_stats.transactions, 2969);
        let sha_reader = IdMapReader::open(&sha_out, true).unwrap();
        assert_eq!(sha_reader.meta().hash_algo, MessageHashAlgo::Sha256);
        let (sha_sig0, sha_msg0) = sha_reader.get_at(355_294_915, 0).unwrap().unwrap();
        assert_eq!(sha_sig0, expected_sig0);
        assert_ne!(sha_msg0, msg0);
    }
}
