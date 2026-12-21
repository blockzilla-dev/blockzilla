use super::*;
use crate::Resolved;
use blockzilla_archive_v2::ArchiveV2BlockAccessBlockhash;
use blockzilla_get_block::{
    foundation_protocol::PendingLocatorV1,
    slot_references::SlotReferences,
    slot_resolution::{
        LocatorV1, NamedSourceObject, ResolutionHotRow, ResolutionV1, SourceObjectIdentity,
    },
};
use http_body_util::BodyExt;
use std::path::PathBuf;
use std::sync::{Mutex, atomic::AtomicUsize};
use tower::ServiceExt;

const TOKEN: &str = "private-resolution-test-token-012345";
const PREFIX: &str = "compact-v2/fixture";
const GEN: &str = "fixture-generation";
const SLOT: u64 = 432_002;

fn raw_fixture() -> (Vec<u8>, usize) {
    let block = blockzilla_archive_v2::ArchiveV2HotBlockBlob {
        consensus_block_id: None,
        block_markers: Vec::new(),
        header: blockzilla_archive_v2::ArchiveV2HotBlockHeader {
            slot: SLOT,
            parent_slot: SLOT - 1,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: None,
            block_height: None,
            rewards: None,
        },
        tx_count: 0,
        tx_rows: vec![],
        message_bytes: vec![],
        metadata_bytes: vec![],
    };
    let bytes =
        wincode::config::serialize(&block, blockzilla_primitives::wincode_leb128_config()).unwrap();
    (zstd::bulk::compress(&bytes, 1).unwrap(), bytes.len())
}

fn pending() -> PendingLocatorV1 {
    let (frame, decoded) = raw_fixture();
    PendingLocatorV1 {
        version: 1,
        source_prefix: PREFIX.into(),
        generation: GEN.into(),
        epoch: 1,
        hot: ResolutionHotRow {
            block_id: 1,
            slot: SLOT,
            compressed_offset: 12,
            compressed_len: frame.len() as u32,
            uncompressed_len: decoded as u32,
            tx_count: 0,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 0,
        },
        message_schema: 0,
        metadata_schema: 0,
        blocks: SourceObjectIdentity {
            length: 128,
            etag: "\"hot-etag\"".into(),
        },
        signatures: SourceObjectIdentity {
            length: 0,
            etag: "\"sig-etag\"".into(),
        },
    }
}

fn request_value() -> ResolveRequestV1 {
    ResolveRequestV1 {
        version: 1,
        source: pending(),
        hot_sha256: "ab".repeat(32),
        references: SlotReferences {
            slot: SLOT,
            parent_slot: SLOT - 1,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            signature_counts: vec![],
            pubkeys: vec![],
            blockhashes: vec![0, 1],
            votes: vec![],
        },
    }
}

struct MockCatalog {
    calls: AtomicUsize,
}
impl ResolutionCatalog for MockCatalog {
    fn source_prefix(&self) -> &str {
        PREFIX
    }
    fn generation(&self) -> &str {
        GEN
    }
    fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>> {
        Ok((slot == SLOT).then(pending))
    }
    fn has_epoch(&self, epoch: u64) -> bool {
        epoch == SLOT / crate::catalog::SLOTS
    }
    fn archived_blockhash(&self, slot: u64) -> Result<Option<[u8; 32]>> {
        Ok((slot == SLOT).then_some([5; 32]))
    }
    fn resolve(&self, request: &ResolveRequestV1) -> Result<Resolved> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        ensure!(request.source == pending(), "wrong source");
        let source = pending();
        let locator = LocatorV1 {
            version: 1,
            source_prefix: source.source_prefix,
            generation: source.generation,
            epoch: 1,
            hot: source.hot,
            parent_slot: SLOT - 1,
            blockhash: [5; 32],
            previous_blockhash: [4; 32],
            message_schema: 0,
            metadata_schema: 0,
            blocks: source.blocks.clone(),
            signatures: source.signatures.clone(),
        };
        let objects = vec![
            NamedSourceObject {
                name: "archive-v2-blocks.zstd".into(),
                identity: source.blocks,
            },
            NamedSourceObject {
                name: "signatures.bin".into(),
                identity: source.signatures,
            },
        ];
        Ok(Resolved {
            resolution: ResolutionV1::from_resolved_tables(
                locator,
                objects,
                &[],
                &[],
                &[
                    ArchiveV2BlockAccessBlockhash {
                        id: 0,
                        blockhash: [4; 32],
                    },
                    ArchiveV2BlockAccessBlockhash {
                        id: 1,
                        blockhash: [5; 32],
                    },
                ],
                &[],
            )
            .map_err(anyhow::Error::msg)?,
            pread_calls: 3,
            pread_bytes: 128,
        })
    }
}

fn app() -> (Router, Arc<MockCatalog>) {
    let catalog = Arc::new(MockCatalog {
        calls: AtomicUsize::new(0),
    });
    (router(catalog.clone(), TOKEN, 0, 2).unwrap(), catalog)
}

fn get_request(path: &str) -> Request {
    Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("x-bz-foundation-protocol", "1")
        .header("x-bz-foundation-generation", GEN)
        .header("x-bz-foundation-source-prefix", PREFIX)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn checked_archive_lookup_enqueues_only_an_unmirrored_epoch() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path().canonicalize().unwrap();
    let app = || {
        router_with_archive_miss(
            Arc::new(MockCatalog {
                calls: AtomicUsize::new(0),
            }),
            TOKEN,
            0,
            2,
            None,
            Some(dir.clone()),
        )
        .unwrap()
    };
    let mut wrong_token = get_request("/v1/block/864000");
    wrong_token.headers_mut().remove("authorization");
    let mut wrong_source = get_request("/v1/block/864000");
    wrong_source
        .headers_mut()
        .remove("x-bz-foundation-generation");
    for request in [
        wrong_token,
        wrong_source,
        get_request("/v1/block/invalid"),
        get_request("/v1/block/864000?slot=864001"),
        get_request("/v1/block/9007199254740992"),
        get_request("/v1/block/432003"),
    ] {
        let _ = app().oneshot(request).await.unwrap();
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    let marker = dir.join("epoch-2");
    let response = app()
        .oneshot(get_request("/v1/block/864000"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()["x-bz-foundation-result"], "not_cached");
    assert_eq!(std::fs::metadata(&marker).unwrap().len(), 0);

    // Use a fresh router to prove deduplication also survives reader restarts.
    std::fs::write(&marker, b"existing marker").unwrap();
    let response = app()
        .oneshot(get_request("/v1/block/864001"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(std::fs::read(&marker).unwrap(), b"existing marker");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}

fn post_request(body: Vec<u8>, mode: &str) -> Request {
    let mut request = get_request("/v1/resolve");
    *request.method_mut() = axum::http::Method::POST;
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, REQUEST_TYPE.parse().unwrap());
    request
        .headers_mut()
        .insert("x-bz-foundation-read-mode", mode.parse().unwrap());
    request.headers_mut().insert(
        "x-bz-foundation-request-sha256",
        hex::encode(Sha256::digest(&body)).parse().unwrap(),
    );
    *request.body_mut() = Body::from(body);
    request
}

async fn bytes(response: Response) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}

fn recent_uri(frame: &blockzilla_bank_stream_v2::Frame, commitment: &str) -> String {
    format!(
        "/v1/recent/100?blockhash={}&commitment={commitment}&cursor={}&bank_id=7&source_session={}",
        crate::recent::encode_hash(&frame.envelope.event.bank.blockhash),
        frame.cursor,
        frame.source.session_id
    )
}

#[tokio::test]
async fn recent_http_passes_original_processed_and_finalized_frames() {
    let f = crate::recent::tests::fixture();
    let catalog = Arc::new(MockCatalog {
        calls: AtomicUsize::new(0),
    });
    let app = router_with_recent(catalog.clone(), TOKEN, 0, 2, Some(Arc::new(f.client))).unwrap();
    for commitment in ["processed", "finalized"] {
        let response = app
            .clone()
            .oneshot(get_request(&recent_uri(&f.frame, commitment)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-bz-foundation-result"], "recent");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            recent::CONTENT_TYPE
        );
        assert_eq!(response.headers()["x-bz-foundation-commitment"], commitment);
        assert_eq!(response.headers()["x-bz-foundation-sha256"], f.frame.sha256);
        let metadata: crate::recent::RecentMetadata = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(response.headers()["x-bz-recent-metadata"].as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(metadata.cursor, f.frame.cursor);
        assert_eq!(metadata.source, f.frame.source);
        assert_eq!(bytes(response).await, f.frame.wire);
    }
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn finalized_slot_http_returns_original_frame_with_verifiable_root_control() {
    let f = crate::recent::tests::fixture();
    let catalog = Arc::new(MockCatalog {
        calls: AtomicUsize::new(0),
    });
    let app = router_with_recent(catalog.clone(), TOKEN, 0, 2, Some(Arc::new(f.client))).unwrap();
    let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        response.headers()["x-bz-foundation-commitment"],
        "finalized"
    );
    assert_eq!(response.headers()["x-bz-foundation-result"], "recent");
    assert_eq!(
        response.headers()["x-bz-finalized-producer-generation"],
        "a".repeat(64)
    );
    assert_eq!(response.headers()["x-bz-foundation-sha256"], f.frame.sha256);
    let root = blockzilla_bank_stream_v2::decode(
        URL_SAFE_NO_PAD
            .decode(response.headers()["x-bz-finalized-root"].as_bytes())
            .unwrap()
            .into(),
    )
    .unwrap();
    assert_eq!(root.envelope.event.kind, "root");
    assert_eq!(root.source, f.frame.source);
    root.envelope.event.matches_payload(&f.frame).unwrap();
    let metadata: crate::recent::RecentMetadata = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(response.headers()["x-bz-recent-metadata"].as_bytes())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(metadata.blockhash, crate::recent::encode_hash(&[100; 32]));
    assert_eq!(metadata.commitment, "finalized");
    assert_eq!(bytes(response).await, f.frame.wire);
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn finalized_slot_http_preserves_checked_misses_and_rejects_invalid_requests() {
    let f = crate::recent::tests::fixture();
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(f.client)),
    )
    .unwrap();
    let response = app
        .clone()
        .oneshot(get_request(&format!("/v1/finalized/{SLOT}")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()["x-bz-foundation-result"], "not_cached");
    assert_eq!(
        response.headers()["x-bz-recent-blockhash"],
        crate::recent::encode_hash(&[5; 32])
    );
    let value: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(value["source"], serde_json::to_value(pending()).unwrap());
    let response = app
        .clone()
        .oneshot(get_request("/v1/finalized/99"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(response).await).unwrap()["source"],
        serde_json::Value::Null
    );
    for uri in [
        "/v1/finalized/100?rewards=true",
        "/v1/finalized/9007199254740992",
    ] {
        let response = app.clone().oneshot(get_request(uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
    let mut request = get_request("/v1/finalized/100");
    request.headers_mut().remove("authorization");
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut request = get_request("/v1/finalized/100");
    request.headers_mut().remove("x-bz-foundation-generation");
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::CONFLICT
    );
}

#[tokio::test]
async fn finalized_slot_http_corrupt_root_is_unavailable_not_an_archive_miss() {
    let f = crate::recent::tests::fixture();
    f.db.execute("DELETE FROM feed_events WHERE sequence=3", [])
        .unwrap();
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(f.client)),
    )
    .unwrap();
    let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn finalized_slot_http_unrooted_bank_is_conflict_not_an_archive_miss() {
    let f = crate::recent::tests::fixture();
    f.db.execute("UPDATE banks SET state='confirmed'", [])
        .unwrap();
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(f.client)),
    )
    .unwrap();
    let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(response).await).unwrap()["reason"],
        "not_finalized"
    );
}

#[tokio::test]
async fn finalized_slot_http_returns_verified_native_locator_after_local_retirement() {
    let (directory, f, expected) = crate::native_archive::tests::fixture();
    f.db.execute("DELETE FROM banks", []).unwrap();
    f.db.execute("DELETE FROM feed_events", []).unwrap();
    let recent = RecentClient::new(crate::recent::RecentConfig {
        bank_source_root: f.root.path().canonicalize().unwrap(),
        payload_root: f.root.path().join("processed").canonicalize().unwrap(),
        source: f.frame.source.clone(),
        producer_generation: "a".repeat(64),
        native_archive_catalog: Some(directory.path().join("archive.sqlite")),
        ledger_compact: None,
    })
    .unwrap();
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(recent)),
    )
    .unwrap();
    let response = app
        .clone()
        .oneshot(get_request("/v1/finalized/100"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()["x-bz-foundation-result"], "not_cached");
    assert_eq!(
        response.headers()["x-bz-finalized-producer-generation"],
        "a".repeat(64)
    );
    let value: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(value["source"], serde_json::Value::Null);
    assert_eq!(
        value["native_archive"],
        serde_json::to_value(expected).unwrap()
    );
    std::fs::remove_file(directory.path().join("archive.sqlite")).unwrap();
    let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
}

fn ledger_app(
    action: &str,
    wall: u64,
    native_failed: bool,
) -> (
    Router,
    crate::recent::tests::Fixture,
    tempfile::TempDir,
    crate::ledger_compact::Config,
) {
    let f = crate::recent::tests::fixture();
    if native_failed {
        std::fs::write(f.root.path().join("STATUS.json"), br#"{"state":"FAILED"}"#).unwrap();
    } else {
        f.db.execute("DELETE FROM banks", []).unwrap();
        f.db.execute("DELETE FROM feed_events", []).unwrap();
    }
    let (directory, config) = crate::ledger_compact::tests::fixture(action, wall);
    let recent = RecentClient::new(crate::recent::RecentConfig {
        bank_source_root: f.root.path().canonicalize().unwrap(),
        payload_root: f.root.path().join("processed").canonicalize().unwrap(),
        source: f.frame.source.clone(),
        producer_generation: "a".repeat(64),
        native_archive_catalog: None,
        ledger_compact: Some(config.clone()),
    })
    .unwrap();
    let miss_dir = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("epoch-misses");
    std::fs::create_dir(&miss_dir).unwrap();
    let app = router_with_archive_miss(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(recent)),
        Some(miss_dir),
    )
    .unwrap();
    (app, f, directory, config)
}

#[tokio::test]
async fn ledger_fallback_uses_checked_sources_with_a_healthy_or_failed_feed() {
    for native_failed in [false, true] {
        let (app, _native, _directory, config) = ledger_app("emit", 1000, native_failed);
        let response = app
            .clone()
            .oneshot(get_request(&format!("/v1/finalized/{SLOT}")))
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::NOT_FOUND,
            "admitted historical archive must precede ledger work"
        );
        assert_eq!(
            response.headers()["x-bz-recent-blockhash"],
            crate::recent::encode_hash(&[5; 32])
        );
        let archive: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
        assert_eq!(archive["source"], serde_json::to_value(pending()).unwrap());
        assert!(!config.ledger.join("helper.pid").exists());

        let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        for (name, value) in [
            ("x-bz-foundation-result", "ledger_compact"),
            ("x-bz-foundation-protocol", "1"),
            ("x-bz-foundation-generation", GEN),
            ("x-bz-foundation-source-prefix", PREFIX),
            ("x-bz-foundation-commitment", "finalized"),
            ("x-bz-foundation-cache", "BYPASS"),
            ("x-bz-ledger-generation", "ledger-compact-v1"),
            ("content-type", crate::ledger_compact::CONTENT_TYPE),
            ("cache-control", "no-store"),
        ] {
            assert_eq!(response.headers()[name], value);
        }
        assert_eq!(
            response.headers()["x-bz-finalized-producer-generation"],
            "a".repeat(64)
        );
        assert!(response.headers().get("x-bz-recent-metadata").is_none());
        assert!(response.headers().get("x-bz-finalized-root").is_none());
        let metadata: crate::ledger_compact::Metadata = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(response.headers()["x-bz-ledger-metadata"].as_bytes())
                .unwrap(),
        )
        .unwrap();
        let sha = response.headers()["x-bz-foundation-sha256"].clone();
        let len = response.headers()[header::CONTENT_LENGTH].clone();
        let body = bytes(response).await;
        assert_eq!(metadata.slot, 100);
        assert_eq!(metadata.sha256, hex::encode(Sha256::digest(&body)));
        assert_eq!(metadata.length, body.len() as u64);
        assert_eq!(sha, metadata.sha256);
        assert_eq!(len, body.len().to_string());
        assert!(metadata.rooted && metadata.metadata_complete);
    }
}

#[tokio::test]
async fn ledger_fallback_errors_do_not_become_archive_misses() {
    for (native_failed, action, code, reason) in [
        (false, "absent", StatusCode::NOT_FOUND, "not_cached"),
        (
            true,
            "absent",
            StatusCode::SERVICE_UNAVAILABLE,
            "archive_lookup_required",
        ),
        (true, "unrooted", StatusCode::CONFLICT, "not_finalized"),
        (
            true,
            "incomplete",
            StatusCode::SERVICE_UNAVAILABLE,
            "ledger_compact_unavailable",
        ),
    ] {
        let (app, _native, directory, _config) = ledger_app(action, 1000, native_failed);
        let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
        assert_eq!(response.status(), code);
        let value: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
        assert_eq!(value["reason"], reason);
        assert_eq!(
            directory.path().join("epoch-misses/epoch-0").exists(),
            action == "absent"
        );
    }
}

#[tokio::test]
async fn failed_feed_does_not_allow_unpinned_requests_or_native_recovery() {
    let (app, native, _directory, config) = ledger_app("emit", 1000, true);
    for (header, status) in [
        ("authorization", StatusCode::UNAUTHORIZED),
        ("x-bz-foundation-generation", StatusCode::CONFLICT),
    ] {
        let mut request = get_request("/v1/finalized/100");
        request.headers_mut().remove(header);
        assert_eq!(app.clone().oneshot(request).await.unwrap().status(), status);
    }
    let uri = recent_uri(&native.frame, "processed");
    let response = app.clone().oneshot(get_request(&uri)).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
    assert!(response.headers().get("x-bz-ledger-generation").is_none());

    let path = native.root.path().join("FEED.json");
    let original_feed = std::fs::read(&path).unwrap();
    let mut feed: serde_json::Value = serde_json::from_slice(&original_feed).unwrap();
    feed["producer_generation"] = json!("b".repeat(64));
    std::fs::write(&path, serde_json::to_vec(&feed).unwrap()).unwrap();
    let response = app
        .clone()
        .oneshot(get_request("/v1/finalized/100"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");

    std::fs::write(path, original_feed).unwrap();
    std::fs::write(
        native.root.path().join("STATUS.json"),
        br#"{"state":"RUNNING"}"#,
    )
    .unwrap();
    std::fs::write(native.artifact.join("signatures.bin"), [43]).unwrap();
    let response = app.oneshot(get_request("/v1/finalized/100")).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
    assert!(!config.ledger.join("helper.pid").exists());
}

#[tokio::test]
async fn cancelling_ledger_http_holds_capacity_until_the_helper_exits() {
    struct Release(PathBuf);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.0, []);
        }
    }
    let (app, _native, _directory, config) = ledger_app("wait_release", 3000, false);
    let release = Release(config.ledger.join("release"));
    let task = tokio::spawn(app.clone().oneshot(get_request("/v1/finalized/100")));
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !config.ledger.join("helper.pid").exists() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let response = app.clone().oneshot(get_request("/v1/info")).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(value["available_permits"], 1);
    let busy = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        app.clone().oneshot(get_request("/v1/finalized/100")),
    )
    .await
    .expect("helper busy gate must reject without starting another child")
    .unwrap();
    assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes(busy).await).unwrap()["reason"],
        "ledger_compact_unavailable"
    );
    drop(release);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let response = app.clone().oneshot(get_request("/v1/info")).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
            if value["available_permits"] == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let pid = std::fs::read_to_string(config.ledger.join("helper.pid"))
        .unwrap()
        .parse::<i32>()
        .unwrap();
    assert_eq!(
        unsafe { libc::kill(pid, 0) },
        -1,
        "helper must be reaped before capacity is returned"
    );
}

#[tokio::test]
async fn recent_finalized_miss_binds_archive_hash_before_any_r2_read() {
    let f = crate::recent::tests::fixture();
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(f.client)),
    )
    .unwrap();
    let hash = crate::recent::encode_hash(&[5; 32]);
    let uri = format!("/v1/recent/{SLOT}?blockhash={hash}&commitment=finalized");
    let response = app.clone().oneshot(get_request(&uri)).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()["x-bz-foundation-result"], "not_cached");
    assert_eq!(response.headers()["x-bz-recent-blockhash"], hash);
    let body: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["source"], serde_json::to_value(pending()).unwrap());
    let bad = uri.replace(&hash, &crate::recent::encode_hash(&[6; 32]));
    let response = app.oneshot(get_request(&bad)).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let body: serde_json::Value = serde_json::from_slice(&bytes(response).await).unwrap();
    assert_eq!(body["reason"], "blockhash_mismatch");
}

#[tokio::test]
async fn recent_expired_processed_and_corrupt_payload_never_return_archive_miss() {
    let f = crate::recent::tests::fixture();
    let uri = recent_uri(&f.frame, "processed");
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(f.client)),
    )
    .unwrap();
    let expired = uri.replace(&f.frame.sha256, &"b".repeat(64));
    let response = app.clone().oneshot(get_request(&expired)).await.unwrap();
    assert_eq!(response.status(), StatusCode::GONE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
    std::fs::write(f.artifact.join("signatures.bin"), [43]).unwrap();
    let response = app.oneshot(get_request(&uri)).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-bz-foundation-result"], "unavailable");
}

#[tokio::test]
async fn recent_is_opt_in_and_requires_pins_authentication_and_complete_processed_identity() {
    let (app, _) = app();
    let response = app
        .oneshot(get_request(
            "/v1/recent/100?blockhash=invalid&commitment=processed",
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let f = crate::recent::tests::fixture();
    let app = router_with_recent(
        Arc::new(MockCatalog {
            calls: AtomicUsize::new(0),
        }),
        TOKEN,
        0,
        2,
        Some(Arc::new(f.client)),
    )
    .unwrap();
    let mut req = get_request(&recent_uri(&f.frame, "processed"));
    req.headers_mut().remove("authorization");
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut req = get_request(&recent_uri(&f.frame, "processed"));
    req.headers_mut().remove("x-bz-foundation-generation");
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    let uri = format!(
        "/v1/recent/100?blockhash={}&commitment=processed",
        crate::recent::encode_hash(&[100; 32])
    );
    assert_eq!(
        app.oneshot(get_request(&uri)).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn cancelling_recent_http_does_not_release_a_running_blocking_job_permit() {
    cancelling_native_http_keeps_its_blocking_permit(false).await;
}

#[tokio::test]
async fn cancelling_finalized_http_does_not_release_a_running_blocking_job_permit() {
    cancelling_native_http_keeps_its_blocking_permit(true).await;
}

async fn cancelling_native_http_keeps_its_blocking_permit(finalized_by_slot: bool) {
    use std::sync::Condvar;

    struct ReleaseOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let (released, ready) = &*self.0;
            *released.lock().unwrap() = true;
            ready.notify_all();
        }
    }
    struct LatchCatalog {
        entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl ResolutionCatalog for LatchCatalog {
        fn source_prefix(&self) -> &str {
            PREFIX
        }
        fn generation(&self) -> &str {
            GEN
        }
        fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>> {
            if let Some(signal) = self.entered.lock().unwrap().take() {
                let _ = signal.send(());
            }
            let (released, ready) = &*self.release;
            let (released, _) = ready
                .wait_timeout_while(
                    released.lock().unwrap(),
                    std::time::Duration::from_secs(5),
                    |done| !*done,
                )
                .unwrap();
            ensure!(*released, "test blocking latch timed out");
            Ok((slot == SLOT).then(pending))
        }
        fn archived_blockhash(&self, slot: u64) -> Result<Option<[u8; 32]>> {
            Ok((slot == SLOT).then_some([5; 32]))
        }
        fn resolve(&self, _: &ResolveRequestV1) -> Result<Resolved> {
            anyhow::bail!("resolution is not part of this recent-read test")
        }
    }
    let f = crate::recent::tests::fixture();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let release_on_drop = ReleaseOnDrop(release.clone());
    let (entered, wait_entered) = tokio::sync::oneshot::channel();
    let catalog = Arc::new(LatchCatalog {
        entered: Mutex::new(Some(entered)),
        release,
    });
    let app = router_with_recent(catalog, TOKEN, 0, 1, Some(Arc::new(f.client))).unwrap();
    let uri = if finalized_by_slot {
        format!("/v1/finalized/{SLOT}")
    } else {
        format!(
            "/v1/recent/{SLOT}?blockhash={}&commitment=finalized",
            crate::recent::encode_hash(&[5; 32])
        )
    };
    let task = tokio::spawn(app.clone().oneshot(get_request(&uri)));
    tokio::time::timeout(std::time::Duration::from_secs(2), wait_entered)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());

    let info = app.clone().oneshot(get_request("/v1/info")).await.unwrap();
    let info: serde_json::Value = serde_json::from_slice(&bytes(info).await).unwrap();
    assert_eq!(
        info["available_permits"], 0,
        "cancelled HTTP caller must not free a running job's capacity"
    );
    let rejected = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        app.clone().oneshot(get_request(&uri)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    let rejected: serde_json::Value = serde_json::from_slice(&bytes(rejected).await).unwrap();
    assert_eq!(rejected["reason"], "recent_capacity_unavailable");

    drop(release_on_drop);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let info = app.clone().oneshot(get_request("/v1/info")).await.unwrap();
            let info: serde_json::Value = serde_json::from_slice(&bytes(info).await).unwrap();
            if info["available_permits"] == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn typed_miss_has_pinned_offsets_and_body_digest_and_no_resolve_call() {
    let (app, catalog) = app();
    let response = app
        .clone()
        .oneshot(get_request(&format!("/v1/block/{SLOT}")))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(response.headers()["x-bz-foundation-result"], "not_cached");
    assert_eq!(response.headers()["x-bz-foundation-source-prefix"], PREFIX);
    let sha = response.headers()["x-bz-foundation-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let length = response.headers()[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let body = bytes(response).await;
    assert_eq!(length, body.len());
    assert_eq!(sha, hex::encode(Sha256::digest(&body)));
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["source"], serde_json::to_value(pending()).unwrap());
    let other = app.oneshot(get_request("/v1/block/1")).await.unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes(other).await).unwrap();
    assert!(value["source"].is_null());
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn resolution_wire_is_verified_and_every_mode_resolves_without_cache() {
    let (app, catalog) = app();
    let body = serde_json::to_vec(&request_value()).unwrap();
    let request_sha = hex::encode(Sha256::digest(&body));
    let first = app
        .clone()
        .oneshot(post_request(body.clone(), "normal"))
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    for (name, value) in [
        ("content-type", RESPONSE_TYPE),
        ("x-bz-foundation-result", "resolution"),
        ("x-bz-foundation-commitment", "finalized"),
        ("x-bz-foundation-signatures", "archive"),
        ("x-bz-foundation-cache", "BYPASS"),
        ("x-bz-foundation-pread-calls", "3"),
        ("x-bz-foundation-pread-bytes", "128"),
    ] {
        assert_eq!(first.headers()[name], value);
    }
    assert_eq!(
        first.headers()["x-bz-foundation-request-sha256"],
        request_sha
    );
    assert!(
        !first.headers()["x-bz-foundation-locator"]
            .to_str()
            .unwrap()
            .contains('=')
    );
    let sha = first.headers()["x-bz-foundation-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let first_bytes = bytes(first).await;
    assert_eq!(sha, hex::encode(Sha256::digest(&first_bytes)));
    let checked = slot_resolution::decode_checked(&first_bytes).unwrap();
    blockzilla_get_block::slot_references::validate_resolution(
        &checked,
        &request_value().references,
    )
    .unwrap();
    let hit = app
        .clone()
        .oneshot(post_request(body, "source"))
        .await
        .unwrap();
    assert_eq!(hit.headers()["x-bz-foundation-cache"], "BYPASS");
    assert_eq!(hit.headers()["x-bz-foundation-pread-calls"], "3");
    assert_eq!(bytes(hit).await, first_bytes);
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 2);
    let info = app.oneshot(get_request("/v1/info")).await.unwrap();
    let info: serde_json::Value = serde_json::from_slice(&bytes(info).await).unwrap();
    assert_eq!(info["cache_storage"], "none");
    assert_eq!(info["cache"]["hits"], 0);
    assert_eq!(info["local_pread_calls"], 6);
}

#[tokio::test]
async fn every_mode_bypasses_result_cache_for_repeated_and_changed_requests() {
    let (app, catalog) = app();
    let body = serde_json::to_vec(&request_value()).unwrap();
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(post_request(body.clone(), "full-cold"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
    }
    let response = app
        .clone()
        .oneshot(post_request(body.clone(), "normal"))
        .await
        .unwrap();
    assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
    let response = app
        .clone()
        .oneshot(post_request(body.clone(), "full-cold"))
        .await
        .unwrap();
    assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
    let mut whitespace = body.clone();
    whitespace.push(b' ');
    let response = app
        .clone()
        .oneshot(post_request(whitespace, "normal"))
        .await
        .unwrap();
    assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
    let mut changed = request_value();
    changed.hot_sha256 = "cd".repeat(32);
    let response = app
        .clone()
        .oneshot(post_request(
            serde_json::to_vec(&changed).unwrap(),
            "normal",
        ))
        .await
        .unwrap();
    assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
    let response = app.oneshot(post_request(body, "normal")).await.unwrap();
    assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 7);
}

#[tokio::test]
async fn auth_source_digest_size_and_typed_id_failures_do_not_read_tables() {
    let (app, catalog) = app();
    let body = serde_json::to_vec(&request_value()).unwrap();
    let mut request = post_request(body.clone(), "normal");
    request.headers_mut().remove(header::AUTHORIZATION);
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut request = post_request(body.clone(), "normal");
    request
        .headers_mut()
        .insert("x-bz-foundation-generation", "other".parse().unwrap());
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    let mut request = post_request(body.clone(), "normal");
    request.headers_mut().insert(
        "x-bz-foundation-request-sha256",
        "00".repeat(32).parse().unwrap(),
    );
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let mut request = post_request(body.clone(), "normal");
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let request = post_request(vec![b' '; MAX_REQUEST_BYTES + 1], "normal");
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let mut value = request_value();
    value.references.blockhashes = vec![1];
    assert_eq!(
        app.clone()
            .oneshot(post_request(serde_json::to_vec(&value).unwrap(), "normal"))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    value = request_value();
    value.source.blocks.etag = "\"changed\"".into();
    assert_eq!(
        app.oneshot(post_request(serde_json::to_vec(&value).unwrap(), "normal"))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn capacity_is_acquired_before_body_read_and_shared_with_get() {
    struct SlowCatalog {
        inner: MockCatalog,
        entered: tokio::sync::Notify,
        release: (Mutex<bool>, std::sync::Condvar),
    }
    impl ResolutionCatalog for SlowCatalog {
        fn source_prefix(&self) -> &str {
            PREFIX
        }
        fn generation(&self) -> &str {
            GEN
        }
        fn pending(&self, slot: u64) -> Result<Option<PendingLocatorV1>> {
            self.inner.pending(slot)
        }
        fn resolve(&self, request: &ResolveRequestV1) -> Result<Resolved> {
            self.entered.notify_one();
            let (lock, signal) = &self.release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = signal.wait(released).unwrap();
            }
            self.inner.resolve(request)
        }
    }
    let catalog = Arc::new(SlowCatalog {
        inner: MockCatalog {
            calls: AtomicUsize::new(0),
        },
        entered: tokio::sync::Notify::new(),
        release: (Mutex::new(false), std::sync::Condvar::new()),
    });
    let app = router(catalog.clone(), TOKEN, 0, 1).unwrap();
    let body = serde_json::to_vec(&request_value()).unwrap();
    let first = tokio::spawn(app.clone().oneshot(post_request(body, "normal")));
    catalog.entered.notified().await;
    let blocked_post = app
        .clone()
        .oneshot(post_request(vec![b' '; MAX_REQUEST_BYTES + 1], "normal"))
        .await
        .unwrap()
        .status();
    let blocked_get = app
        .clone()
        .oneshot(get_request(&format!("/v1/block/{SLOT}")))
        .await
        .unwrap()
        .status();
    *catalog.release.0.lock().unwrap() = true;
    catalog.release.1.notify_all();
    let first = first.await.unwrap().unwrap();
    assert_eq!(blocked_post, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked_get, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(
        app.oneshot(get_request(&format!("/v1/block/{SLOT}")))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

fn raw_request(body: Vec<u8>, slot: u64) -> Request {
    let mut request = post_request(body, "normal");
    *request.uri_mut() = format!("/v1/resolve-block/{slot}").parse().unwrap();
    request.headers_mut().insert(
        header::CONTENT_TYPE,
        direct::HOT_REQUEST_TYPE.parse().unwrap(),
    );
    request
}

#[tokio::test]
async fn raw_hot_and_typed_ids_return_the_same_resolution_without_cache_or_signatures() {
    let (app, catalog) = app();
    let (raw, _) = raw_fixture();
    let typed = app
        .clone()
        .oneshot(post_request(
            serde_json::to_vec(&request_value()).unwrap(),
            "normal",
        ))
        .await
        .unwrap();
    assert_eq!(typed.status(), StatusCode::OK);
    let expected = bytes(typed).await;
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(raw_request(raw.clone(), SLOT))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-bz-foundation-cache"], "BYPASS");
        assert_eq!(
            response.headers()["x-bz-foundation-request-sha256"],
            hex::encode(Sha256::digest(&raw))
        );
        assert_eq!(response.headers()["x-bz-foundation-pread-calls"], "3");
        for name in [
            "x-bz-foundation-cpu-micros",
            "x-bz-foundation-decompress-cpu-micros",
            "x-bz-foundation-hot-decode-cpu-micros",
            "x-bz-foundation-collect-cpu-micros",
            "x-bz-foundation-table-resolve-cpu-micros",
            "x-bz-foundation-encode-cpu-micros",
        ] {
            assert!(
                response.headers()[name]
                    .to_str()
                    .unwrap()
                    .parse::<u64>()
                    .is_ok()
            );
        }
        assert_eq!(bytes(response).await, expected);
    }
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 3);
    let info = app.oneshot(get_request("/v1/info")).await.unwrap();
    let info: serde_json::Value = serde_json::from_slice(&bytes(info).await).unwrap();
    assert_eq!(info["cache"]["enabled"], false);
    assert_eq!(info["cache"]["bytes"], 0);
    assert_eq!(info["raw_block_resolves"], 2);
    assert_eq!(info["raw_signature_bytes_read"], 0);
}

#[tokio::test]
async fn raw_hot_rejects_wrong_sha_lengths_frames_and_source_before_table_reads() {
    let (app, catalog) = app();
    let (raw, _) = raw_fixture();
    let mut wrong_sha = raw_request(raw.clone(), SLOT);
    wrong_sha.headers_mut().insert(
        "x-bz-foundation-request-sha256",
        "00".repeat(32).parse().unwrap(),
    );
    assert_eq!(
        app.clone().oneshot(wrong_sha).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.clone()
            .oneshot(raw_request(raw[..raw.len() - 1].to_vec(), SLOT))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(raw_request(vec![0; raw.len()], SLOT))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(raw_request(raw.clone(), 1))
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let mut no_auth = raw_request(raw.clone(), SLOT);
    no_auth.headers_mut().remove(header::AUTHORIZATION);
    assert_eq!(
        app.clone().oneshot(no_auth).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let mut wrong_source = raw_request(raw.clone(), SLOT);
    wrong_source.headers_mut().insert(
        "x-bz-foundation-source-prefix",
        "compact-v2/other".parse().unwrap(),
    );
    assert_eq!(
        app.clone().oneshot(wrong_source).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.oneshot(raw_request(vec![0; direct::MAX_HOT_BYTES + 1], SLOT))
            .await
            .unwrap()
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(catalog.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn a_nonzero_result_cache_budget_is_rejected() {
    let catalog = Arc::new(MockCatalog {
        calls: AtomicUsize::new(0),
    });
    assert!(router(catalog, TOKEN, 1, 1).is_err());
}

#[tokio::test]
async fn v3_4frame_resolve_block_skips_frames_2_and_3_and_pubkey_id_endpoint_works() {
    use blockzilla_archive_v2::{
        ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD, ArchiveV2HotBlockBlob,
        ArchiveV2HotBlockHeader, ArchiveV2HotBlockIndexRow, encode_v3_frames_from_hot_block,
        write_archive_v3_hot_block_index,
    };
    use blockzilla_registry::registry::KeyIndex;
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("epoch-1");
    std::fs::create_dir(&dir).unwrap();
    let block = ArchiveV2HotBlockBlob {
        consensus_block_id: None,
        block_markers: Vec::new(),
        header: ArchiveV2HotBlockHeader {
            slot: SLOT,
            parent_slot: SLOT - 1,
            blockhash_id: 1,
            previous_blockhash_id: 0,
            block_time: Some(1_700_000_000),
            block_height: Some(10),
            rewards: None,
        },
        tx_count: 0,
        tx_rows: vec![],
        message_bytes: vec![],
        metadata_bytes: vec![],
    };
    let mut parts = encode_v3_frames_from_hot_block(&block).unwrap();
    let f1_z = zstd::bulk::compress(&parts.frame1_bytes, 6).unwrap();
    let f2_z = zstd::bulk::compress(&parts.frame2_bytes, 6).unwrap();
    let f3_z = zstd::bulk::compress(&parts.frame3_bytes, 6).unwrap();
    parts.frame0.slot_stored_lens = [f1_z.len() as u32, f2_z.len() as u32, f3_z.len() as u32];
    let mut f0_raw = Vec::new();
    parts.frame0.encode_into(&mut f0_raw).unwrap();
    let f0_z = zstd::bulk::compress(&f0_raw, 6).unwrap();
    let mut compressed = Vec::new();
    compressed.extend_from_slice(&f0_z);
    compressed.extend_from_slice(&f1_z);
    compressed.extend_from_slice(&f2_z);
    compressed.extend_from_slice(&f3_z);
    let total_uncomp =
        f0_raw.len() + parts.frame1_bytes.len() + parts.frame2_bytes.len() + parts.frame3_bytes.len();

    let rows = [
        ArchiveV2HotBlockIndexRow {
            block_id: 0,
            slot: SLOT - 1,
            compressed_offset: 0,
            compressed_len: 4,
            uncompressed_len: 40,
            tx_count: 0,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 0,
        },
        ArchiveV2HotBlockIndexRow {
            block_id: 1,
            slot: SLOT,
            compressed_offset: 4,
            compressed_len: compressed.len() as u32,
            uncompressed_len: total_uncomp as u32,
            tx_count: 0,
            first_tx_ordinal: 0,
            first_signature_ordinal: 0,
            signature_count: 0,
        },
    ];
    let total_blob = 4u64 + compressed.len() as u64;
    write_archive_v3_hot_block_index(
        &dir.join("archive-v2-blocks.index"),
        total_blob,
        6,
        ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD,
        &rows,
    )
    .unwrap();
    let target_pk = [0x42u8; 32];
    let other_pk = [0x77u8; 32];
    let keys = vec![[0x11u8; 32], target_pk];
    std::fs::write(dir.join("registry.bin"), [keys[0], keys[1]].concat()).unwrap();
    KeyIndex::build_from_slice_low_memory(&keys)
        .write(&dir.join("registry.mphf"))
        .unwrap();
    std::fs::write(
        dir.join("blockhash_registry.bin"),
        [[0x01u8; 32], [0x02u8; 32]].concat(),
    )
    .unwrap();
    std::fs::write(dir.join("vote_hash_registry.bin"), [0u8; 130]).unwrap();
    let mut objects = Vec::new();
    for name in [
        "archive-v2-blocks.index",
        "registry.bin",
        "registry.mphf",
        "blockhash_registry.bin",
        "vote_hash_registry.bin",
    ] {
        let p = dir.join(name);
        let b = std::fs::read(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444)).unwrap();
        objects.push(json!({
            "name": name,
            "identity": {"length": b.len(), "etag": format!("\"{name}\"")},
            "relative_path": format!("epoch-1/{name}"),
            "sha256": hex::encode(Sha256::digest(&b)),
        }));
    }
    objects.push(json!({"name": "archive-v2-blocks.zstd", "identity": {"length": total_blob, "etag": "\"blocks\""}}));
    objects.push(json!({"name": "signatures.bin", "identity": {"length": 0, "etag": "\"sigs\""}}));
    let manifest_path = temp.path().join("catalog.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&json!({
            "version": 1,
            "source_prefix": PREFIX,
            "generation": GEN,
            "epochs": [{
                "epoch": 1,
                "message_schema": 0,
                "metadata_schema": 0,
                "tail_schema": "hash_and_slot40",
                "objects": objects,
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let catalog = Arc::new(crate::catalog::Catalog::load(temp.path(), &manifest_path).unwrap());
    let app = router(catalog, TOKEN, 0, 4).unwrap();

    // 1. POST /v1/resolve-block/:slot on 4-frame V3 compressed payload succeeds via Frame-0/1 fast path
    let resolved = app
        .clone()
        .oneshot(raw_request(compressed.clone(), SLOT))
        .await
        .unwrap();
    assert_eq!(resolved.status(), StatusCode::OK);
    assert_eq!(resolved.headers()["x-bz-foundation-result"], "resolution");

    // 2. GET /v1/pubkey-id/{epoch}/{base58} -> exact hit (id=2)
    let mut b58_buf = [0u8; 44];
    let b58_len = five8::encode_32(&target_pk, &mut b58_buf) as usize;
    let b58 = std::str::from_utf8(&b58_buf[..b58_len]).unwrap();
    let hit = app
        .clone()
        .oneshot(get_request(&format!("/v1/pubkey-id/1/{b58}")))
        .await
        .unwrap();
    assert_eq!(hit.status(), StatusCode::OK);
    assert_eq!(hit.headers()["x-bz-foundation-result"], "pubkey_id");
    let hit_json: serde_json::Value = serde_json::from_slice(&bytes(hit).await).unwrap();
    assert_eq!(hit_json["pubkeyId"], 2);
    assert_eq!(hit_json["coverage"], "exact_mphf");

    // 3. GET /v1/pubkey-id/{epoch}/{hex} -> exact miss (null)
    let miss = app
        .clone()
        .oneshot(get_request(&format!(
            "/v1/pubkey-id/1/{}",
            hex::encode(other_pk)
        )))
        .await
        .unwrap();
    assert_eq!(miss.status(), StatusCode::OK);
    let miss_json: serde_json::Value = serde_json::from_slice(&bytes(miss).await).unwrap();
    assert!(miss_json["pubkeyId"].is_null());

    // 4. Uncovered epoch returns 404
    let uncov = app
        .clone()
        .oneshot(get_request(&format!("/v1/pubkey-id/9/{b58}")))
        .await
        .unwrap();
    assert_eq!(uncov.status(), StatusCode::NOT_FOUND);

    // 5. Unauthorized request returns 401
    let mut unauth = get_request(&format!("/v1/pubkey-id/1/{b58}"));
    unauth.headers_mut().remove(header::AUTHORIZATION);
    assert_eq!(
        app.clone().oneshot(unauth).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 6. Add BZSR01 slot-refs sidecar and verify single-RTT GET /v1/block/:slot returns
    //    200 OK SlotResolutionV1 with X-BZ-Foundation-Cache: SLOT_REFS and 0 preads!
    use crate::slot_refs::{
        SLOT_REFS_DATA, SLOT_REFS_INDEX, SlotRefsIndexRow, encode_frame, encode_index_header,
        encode_index_row,
    };
    let refs_prev = SlotReferences {
        slot: SLOT - 1,
        parent_slot: SLOT - 2,
        blockhash_id: 0,
        previous_blockhash_id: 0,
        signature_counts: vec![],
        pubkeys: vec![],
        blockhashes: vec![0],
        votes: vec![],
    };
    let refs_cur = SlotReferences {
        slot: SLOT,
        parent_slot: SLOT - 1,
        blockhash_id: 1,
        previous_blockhash_id: 0,
        signature_counts: vec![],
        pubkeys: vec![1, 2],
        blockhashes: vec![0, 1],
        votes: vec![],
    };
    let mut sr_data = Vec::new();
    let mut sr_rows = Vec::new();
    let mut fbuf = Vec::new();
    for r in [&refs_prev, &refs_cur] {
        encode_frame(r, &mut fbuf).unwrap();
        let comp = zstd::bulk::compress(&fbuf, 3).unwrap();
        sr_rows.push(SlotRefsIndexRow {
            offset: sr_data.len() as u64,
            compressed_len: comp.len() as u32,
            uncompressed_len: fbuf.len() as u32,
        });
        sr_data.extend_from_slice(&comp);
    }
    let mut sr_idx = encode_index_header(2, sr_data.len() as u64).to_vec();
    for row in &sr_rows {
        sr_idx.extend_from_slice(&encode_index_row(*row));
    }
    std::fs::write(dir.join(SLOT_REFS_DATA), &sr_data).unwrap();
    std::fs::write(dir.join(SLOT_REFS_INDEX), &sr_idx).unwrap();

    let direct_cat = Arc::new(crate::catalog::Catalog::load(temp.path(), &manifest_path).unwrap());
    let direct_app = router(direct_cat, TOKEN, 0, 4).unwrap();

    let mut direct_req = get_request(&format!("/v1/block/{SLOT}"));
    direct_req.headers_mut().insert(
        header::ACCEPT,
        format!("{RESPONSE_TYPE}, application/json").parse().unwrap(),
    );
    let direct_resp = direct_app.clone().oneshot(direct_req).await.unwrap();
    assert_eq!(direct_resp.status(), StatusCode::OK);
    assert_eq!(direct_resp.headers()["x-bz-foundation-result"], "resolution");
    assert_eq!(direct_resp.headers()["x-bz-foundation-cache"], "SLOT_REFS");
    assert_eq!(direct_resp.headers()["x-bz-foundation-pread-calls"], "0");
    assert_eq!(direct_resp.headers()[header::CONTENT_TYPE], RESPONSE_TYPE);
    let direct_bytes = bytes(direct_resp).await;
    let checked = slot_resolution::decode_checked(&direct_bytes).unwrap();
    assert_eq!(checked.locator_ref().hot.slot, SLOT);
    assert_eq!(checked.locator_ref().blockhash, [0x02u8; 32]);
    assert_eq!(checked.locator_ref().previous_blockhash, [0x01u8; 32]);

    // ?pending=1 forces standard 404 not_cached pending locator even when slot-refs exists
    let mut pending_req = get_request(&format!("/v1/block/{SLOT}?pending=1"));
    pending_req.headers_mut().insert(
        header::ACCEPT,
        format!("{RESPONSE_TYPE}, application/json").parse().unwrap(),
    );
    let pending_resp = direct_app.clone().oneshot(pending_req).await.unwrap();
    assert_eq!(pending_resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        pending_resp.headers()["x-bz-foundation-result"],
        "not_cached"
    );

    // Skipped slot in a slot-refs epoch returns 404 not_cached with source: null
    let mut skip_req = get_request(&format!("/v1/block/{}", SLOT + 1));
    skip_req.headers_mut().insert(
        header::ACCEPT,
        format!("{RESPONSE_TYPE}, application/json").parse().unwrap(),
    );
    let skip_resp = direct_app.oneshot(skip_req).await.unwrap();
    assert_eq!(skip_resp.status(), StatusCode::NOT_FOUND);
    let skip_json: serde_json::Value = serde_json::from_slice(&bytes(skip_resp).await).unwrap();
    assert!(skip_json["source"].is_null());

    // 7. Replace slot-refs with BZF001 frame0.{index,zstd} (exact compressed Frame 0 copy!)
    //    and verify BOTH BZV3RES1, legacy SlotResolutionV1 (cache=FRAME0), and zero-R2 /v1/frame0!
    use blockzilla_archive_v2::{
        FRAME0_SIDECAR_DATA, FRAME0_SIDECAR_INDEX, Frame0IndexRow, encode_frame0_index_header,
        encode_frame0_index_row,
    };
    use blockzilla_get_block::v3_resolution::{V3_RESOLUTION_CONTENT_TYPE, V3SlotResolutionV1};
    std::fs::remove_file(dir.join(SLOT_REFS_DATA)).unwrap();
    std::fs::remove_file(dir.join(SLOT_REFS_INDEX)).unwrap();
    let f0_rows = [
        Frame0IndexRow {
            offset: 0,
            compressed_len: 0,
            uncompressed_len: 0,
        },
        Frame0IndexRow {
            offset: 0,
            compressed_len: f0_z.len() as u32,
            uncompressed_len: f0_raw.len() as u32,
        },
    ];
    let mut f0_idx = encode_frame0_index_header(2, f0_z.len() as u64).to_vec();
    for r in &f0_rows {
        f0_idx.extend_from_slice(&encode_frame0_index_row(*r));
    }
    std::fs::write(dir.join(FRAME0_SIDECAR_DATA), &f0_z).unwrap();
    std::fs::write(dir.join(FRAME0_SIDECAR_INDEX), &f0_idx).unwrap();

    let f0_cat = Arc::new(crate::catalog::Catalog::load(temp.path(), &manifest_path).unwrap());
    let f0_app = router(f0_cat, TOKEN, 0, 4).unwrap();

    // 7a. Content-negotiated BZV3RES1 packed resolution
    let mut v3_req = get_request(&format!("/v1/block/{SLOT}"));
    v3_req.headers_mut().insert(
        header::ACCEPT,
        format!("{V3_RESOLUTION_CONTENT_TYPE}, {RESPONSE_TYPE}, application/json")
            .parse()
            .unwrap(),
    );
    let v3_resp = f0_app.clone().oneshot(v3_req).await.unwrap();
    assert_eq!(v3_resp.status(), StatusCode::OK);
    assert_eq!(v3_resp.headers()["x-bz-foundation-result"], "resolution");
    assert_eq!(v3_resp.headers()["x-bz-foundation-cache"], "FRAME0");
    assert_eq!(v3_resp.headers()["x-bz-foundation-pread-calls"], "0");
    assert_eq!(
        v3_resp.headers()[header::CONTENT_TYPE],
        V3_RESOLUTION_CONTENT_TYPE
    );
    let v3_bytes = bytes(v3_resp).await;
    let v3_res = V3SlotResolutionV1::decode_checked(&v3_bytes, PREFIX, GEN, SLOT).unwrap();
    assert_eq!(v3_res.frame0_compressed_len, f0_z.len() as u32);
    assert_eq!(v3_res.slot_stored_lens, parts.frame0.slot_stored_lens);
    v3_res
        .verify_against_frame0(&parts.frame0, &parts.frame0.signature_counts)
        .unwrap();

    // 7b. Legacy SlotResolutionV1 also resolves directly from frame0.zstd (cache=FRAME0)
    let mut leg_req = get_request(&format!("/v1/block/{SLOT}"));
    leg_req.headers_mut().insert(
        header::ACCEPT,
        format!("{RESPONSE_TYPE}, application/json").parse().unwrap(),
    );
    let leg_resp = f0_app.clone().oneshot(leg_req).await.unwrap();
    assert_eq!(leg_resp.status(), StatusCode::OK);
    assert_eq!(leg_resp.headers()["x-bz-foundation-cache"], "FRAME0");
    assert_eq!(leg_resp.headers()[header::CONTENT_TYPE], RESPONSE_TYPE);

    // 7c. Zero-R2 GET /v1/frame0/{slot}?pubkey=<b58>&signatures=1
    let f0_resp = f0_app
        .clone()
        .oneshot(get_request(&format!(
            "/v1/frame0/{SLOT}?pubkey={b58}&signatures=1"
        )))
        .await
        .unwrap();
    assert_eq!(f0_resp.status(), StatusCode::OK);
    assert_eq!(f0_resp.headers()["x-bz-foundation-result"], "frame0");
    assert_eq!(f0_resp.headers()["x-bz-foundation-cache"], "FRAME0");
    let f0_json: serde_json::Value = serde_json::from_slice(&bytes(f0_resp).await).unwrap();
    assert_eq!(f0_json["result"]["slot"], SLOT);
    assert_eq!(f0_json["result"]["source"], "bz2_frame0_mmap");
    assert_eq!(f0_json["result"]["filterCoverage"], "exact_mphf");
    assert_eq!(f0_json["result"]["matchedPubkeyId"], 2);
    assert_eq!(f0_json["result"]["containsPubkey"], false);
    assert!(f0_json["result"]["blockhash"].is_string());
    assert!(f0_json["result"]["previousBlockhash"].is_string());
    assert!(f0_json["result"]["signatureCountsRle"].is_array());

    // 7d. Zero-syscall binary POST /v1/resolve-ids (pubkeys + positive & negative blockhashes)
    let mut bzid = Vec::new();
    bzid.extend_from_slice(b"BZID\x01\x00\x00\x00");
    bzid.extend_from_slice(&1u32.to_le_bytes()); // epoch 1
    bzid.extend_from_slice(&2u16.to_le_bytes()); // 2 pubkeys
    bzid.extend_from_slice(&2u16.to_le_bytes()); // 2 blockhashes (0 and -1)
    bzid.extend_from_slice(&0u16.to_le_bytes()); // 0 votes
    bzid.extend_from_slice(&0u16.to_le_bytes()); // pad
    bzid.extend_from_slice(&1u32.to_le_bytes()); // pubkey id 1
    bzid.extend_from_slice(&2u32.to_le_bytes()); // pubkey id 2
    bzid.extend_from_slice(&0i32.to_le_bytes()); // blockhash id 0
    bzid.extend_from_slice(&1i32.to_le_bytes()); // blockhash id 1
    let ids_req = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/resolve-ids")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-bz-foundation-protocol", "1")
        .header("x-bz-foundation-generation", GEN)
        .header("x-bz-foundation-source-prefix", PREFIX)
        .body(Body::from(bzid))
        .unwrap();
    let ids_resp = f0_app.clone().oneshot(ids_req).await.unwrap();
    assert_eq!(ids_resp.status(), StatusCode::OK);
    let ids_body = bytes(ids_resp).await;
    assert_eq!(ids_body.len(), 8 + 2 * 32 + 2 * 32);
    assert_eq!(&ids_body[0..8], b"BZIR\x01\x00\x00\x00");
    assert_eq!(&ids_body[8..8 + 32], &keys[0]);
    assert_eq!(&ids_body[8 + 32..8 + 64], &keys[1]);
    // Uncovered epoch returns 404 so Worker falls back to R2
    let mut bzid_miss = Vec::new();
    bzid_miss.extend_from_slice(b"BZID\x01\x00\x00\x00");
    bzid_miss.extend_from_slice(&9u32.to_le_bytes()); // epoch 9 (uncovered)
    bzid_miss.extend_from_slice(&0u16.to_le_bytes());
    bzid_miss.extend_from_slice(&0u16.to_le_bytes());
    bzid_miss.extend_from_slice(&0u16.to_le_bytes());
    bzid_miss.extend_from_slice(&0u16.to_le_bytes());
    let miss_req = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/resolve-ids")
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-bz-foundation-protocol", "1")
        .header("x-bz-foundation-generation", GEN)
        .header("x-bz-foundation-source-prefix", PREFIX)
        .body(Body::from(bzid_miss))
        .unwrap();
    assert_eq!(f0_app.oneshot(miss_req).await.unwrap().status(), StatusCode::NOT_FOUND);
}
