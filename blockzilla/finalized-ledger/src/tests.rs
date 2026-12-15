use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use blockzilla_account_bridge_protocol::{
    ArchiveBlockEnvelope, ArchiveBlockPayloadV1, ArchiveEntry, ArchiveShredGroup,
    ArchiveTransaction, LedgerStatus, Operation, Response, ResponseData, SlotBlockhash,
    SlotChainRelation, SlotInspection, SlotStateCode, SlotStates, SourceIdentity, read_request,
    write_response,
};
use blockzilla_compact_v2_reader::{
    ArchiveReader, HashVerification, LocalRangeSource, OpenOptions, TrustedGenerationIdentity,
};
use blockzilla_finalized_chunks::{
    CHUNK_BUNDLES_FILE, CHUNK_COUNTS_FILE, CHUNK_EXTRAS_FILE, CHUNK_INDEX_FILE,
    CHUNK_MANIFEST_FILE, ChunkCatalogLookup, ChunkCatalogReader, ChunkManifestV1, ChunkSlotKind,
    ChunkStorageMode, DEGRADED_SOURCE_RPC_ONLY, EPOCH_ARCHIVE_FILES, LocalChunkSource,
    SLOTS_PER_EPOCH, chunk_dir_name, compact,
};
use sha2::{Digest, Sha256};

use crate::admin_rpc::{self, HistoricalRecoveryPhase, HistoricalRecoveryStatus};
use crate::drain::{CatalogOptions, DrainConfig, PurgeOptions, run_drain};
use crate::notify::{TelegramConfig, redact_token};
use crate::r2::{R2ChunkSource, R2Client, R2Settings};
use crate::recovery::{GapFailureReceipt, GapFallbackPolicy, GapFallbackStatus, GapRecoveryConfig};

fn source_identity() -> SourceIdentity {
    SourceIdentity {
        genesis_hash: hash_b58(1),
        node_identity: hash_b58(2),
        instance_id: "validator-instance-01".into(),
        agave_revision: "v4.4.2-blockzilla".into(),
    }
}

fn hash_b58(byte: u8) -> String {
    // Simple canonical 32-byte base58 via standard alphabet using fixed 32-byte arrays.
    let mut digits = [0u8; 45];
    // Use known valid base58 encoding by encoding with manual base58 helper.
    let raw = [byte; 32];
    encode_base58(&raw, &mut digits)
}

fn encode_base58(input: &[u8], _scratch: &mut [u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut zeros = 0;
    while zeros < input.len() && input[zeros] == 0 {
        zeros += 1;
    }
    let mut b58 = vec![0u8; (input.len() - zeros) * 138 / 100 + 1];
    let mut length = 0;
    for &byte in &input[zeros..] {
        let mut carry = byte as u32;
        let mut i = 0;
        for elem in b58.iter_mut().rev() {
            if carry == 0 && i >= length {
                break;
            }
            carry += 256 * (*elem as u32);
            *elem = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        length = i;
    }
    let start = b58.iter().position(|&v| v != 0).unwrap_or(b58.len());
    let mut out = String::with_capacity(zeros + b58.len() - start);
    for _ in 0..zeros {
        out.push('1');
    }
    for &digit in &b58[start..] {
        out.push(ALPHABET[digit as usize] as char);
    }
    out
}

fn build_legacy_tx(sig: [u8; 64], keys: &[[u8; 32]], recent_blockhash: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(1); // 1 signature
    out.extend_from_slice(&sig);
    out.extend_from_slice(&[1, 0, 1]); // header
    out.push(keys.len() as u8);
    for k in keys {
        out.extend_from_slice(k);
    }
    out.extend_from_slice(&recent_blockhash);
    out.push(1); // 1 ix
    out.push(1); // program_id_index
    out.push(1); // accounts len
    out.push(0); // account[0]
    out.push(2); // data len
    out.extend_from_slice(&[0xaa, 0xbb]);
    out
}

fn make_envelope(
    slot: u64,
    parent_slot: u64,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    tx_sig: [u8; 64],
    recent_bh: [u8; 32],
) -> ArchiveBlockEnvelope {
    let payload = ArchiveBlockPayloadV1 {
        slot,
        parent_slot,
        blockhash,
        previous_blockhash,
        block_time: Some(1_700_000_000 + slot as i64),
        block_height: Some(slot - SLOTS_PER_EPOCH + 100),
        consensus_block_id: [0x99; 32],
        markers: vec![],
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 5,
            hash: blockhash,
            tx_count: 1,
            signature_count: 1,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 2,
        }],
        transactions: vec![ArchiveTransaction {
            wire_bytes: build_legacy_tx(tx_sig, &[[0x11; 32], [0x22; 32]], recent_bh),
            // Empty proto decodes as default TransactionStatusMeta (err=None, fee=0).
            status_proto: vec![],
        }],
    };
    let raw = payload.encode().unwrap();
    let sha = hex::encode(Sha256::digest(&raw));
    let compressed = zstd::bulk::compress(&raw, 1).unwrap();
    ArchiveBlockEnvelope {
        slot,
        parent_slot,
        blockhash: encode_base58(&blockhash, &mut []),
        previous_blockhash: encode_base58(&previous_blockhash, &mut []),
        consensus_block_id: encode_base58(&[0x99; 32], &mut []),
        payload_uncompressed_len: raw.len() as u32,
        payload_sha256: sha,
        payload_zstd_base64: STANDARD.encode(compressed),
    }
}

#[derive(Clone)]
struct StoredObject {
    body: Vec<u8>,
    etag: String,
    sha256_meta: Option<String>,
}

/// Minimal in-process loopback S3/R2 HTTP server supporting PUT, HEAD, GET,
/// and ListObjectsV2 (`list-type=2&prefix=...`).
struct MockR2Server {
    endpoint: String,
    bucket: String,
    objects: Arc<Mutex<HashMap<String, StoredObject>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockR2Server {
    fn start(bucket: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let objects: Arc<Mutex<HashMap<String, StoredObject>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let objs_clone = objects.clone();
        let stop_clone = stop.clone();
        let bucket_owned = bucket.to_owned();

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let _ = handle_http_conn(&mut stream, &bucket_owned, &objs_clone);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            endpoint: format!("http://{addr}"),
            bucket: bucket.to_owned(),
            objects,
            stop,
            handle: Some(handle),
        }
    }

    fn settings(&self, prefix: &str) -> R2Settings {
        R2Settings {
            endpoint: self.endpoint.clone(),
            bucket: self.bucket.clone(),
            prefix: prefix.to_owned(),
            region: "auto".into(),
            access_key: "test-ak".into(),
            secret_key: "test-sk".into(),
            allow_http_loopback: true,
        }
    }
}

impl Drop for MockR2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_http_conn(
    stream: &mut std::net::TcpStream,
    bucket: &str,
    objects: &Arc<Mutex<HashMap<String, StoredObject>>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body)?;
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let bucket_prefix = format!("/{bucket}");
    let key = path
        .strip_prefix(&bucket_prefix)
        .unwrap_or("")
        .trim_start_matches('/')
        .to_owned();

    match method {
        "PUT" => {
            let etag = format!("\"{}\"", hex::encode(&Sha256::digest(&body)[..16]));
            let sha_meta = headers.get("x-amz-meta-blockzilla-sha256").cloned();
            objects.lock().unwrap().insert(
                key,
                StoredObject {
                    body,
                    etag: etag.clone(),
                    sha256_meta: sha_meta,
                },
            );
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )?;
        }
        "DELETE" => {
            objects.lock().unwrap().remove(&key);
            stream.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
        }
        "HEAD" => {
            let guard = objects.lock().unwrap();
            if let Some(obj) = guard.get(&key) {
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\n",
                    obj.body.len(),
                    obj.etag
                );
                if let Some(sha) = &obj.sha256_meta {
                    resp.push_str(&format!("x-amz-meta-blockzilla-sha256: {sha}\r\n"));
                }
                resp.push_str("Connection: close\r\n\r\n");
                stream.write_all(resp.as_bytes())?;
            } else {
                stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
        }
        "GET" if key.is_empty() && query.contains("list-type=2") => {
            let prefix_param = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("prefix="))
                .map(percent_decode)
                .unwrap_or_default();
            let guard = objects.lock().unwrap();
            let mut matched: Vec<&String> = guard
                .keys()
                .filter(|k| k.starts_with(&prefix_param))
                .collect();
            matched.sort();
            let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
            for k in matched {
                xml.push_str(&format!("<Contents><Key>{k}</Key></Contents>"));
            }
            xml.push_str("</ListBucketResult>");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                xml.len(),
                xml
            )?;
        }
        "GET" => {
            let guard = objects.lock().unwrap();
            if let Some(obj) = guard.get(&key) {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {}\r\nConnection: close\r\n\r\n",
                    obj.body.len(),
                    obj.etag
                )?;
                stream.write_all(&obj.body)?;
            } else {
                stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )?;
            }
        }
        _ => {
            stream.write_all(
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
        }
    }
    stream.flush()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn end_to_end_drain_r2_catalog_evict_purge_and_streaming_compact() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let ledger_dir = root.path().join("ledger");
    std::fs::create_dir(&ledger_dir).unwrap();
    let admin_sock = ledger_dir.join("admin.rpc");
    let output_dir = root.path().join("finalized-chunks");
    let catalog_path = root.path().join("chunk_catalog.sqlite");
    let archive_out = root.path().join("epoch-1-archive");

    let s0 = SLOTS_PER_EPOCH; // 432_000
    let parent_bh = [0x40; 32];
    let bh0 = [0x41; 32];
    let bh2 = [0x42; 32];
    let bh4 = [0x44; 32];
    let bh7 = [0x47; 32];

    let envelopes = HashMap::from([
        (s0, make_envelope(s0, s0 - 1, bh0, parent_bh, [0xd0; 64], parent_bh)),
        (s0 + 2, make_envelope(s0 + 2, s0, bh2, bh0, [0xd2; 64], bh0)),
        (s0 + 4, make_envelope(s0 + 4, s0 + 2, bh4, bh2, [0xd4; 64], bh2)),
        (s0 + 7, make_envelope(s0 + 7, s0 + 4, bh7, bh4, [0xd7; 64], bh4)),
    ]);

    // 1. Start mock Agave native-account-bridge Unix server.
    let bridge_stop = Arc::new(AtomicBool::new(false));
    let bridge_stop_clone = bridge_stop.clone();
    let bridge_listener = UnixListener::bind(&bridge_sock).unwrap();
    bridge_listener.set_nonblocking(true).unwrap();
    let bridge_handle = thread::spawn(move || {
        while !bridge_stop_clone.load(Ordering::Relaxed) {
            match bridge_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let req = read_request(&mut stream).unwrap();
                    let data = match &req.operation {
                        Operation::GetLedgerStatus => ResponseData::GetLedgerStatus {
                            status: LedgerStatus {
                                lowest_slot: s0,
                                lowest_cleanup_slot: s0 - 10,
                                // Rooted past s0 + 7 + 8 = s0 + 15 so 2 chunks of 4 slots seal!
                                max_root: s0 + 15,
                                highest_slot: Some(s0 + 20),
                            },
                        },
                        Operation::GetSlotStates {
                            start_slot,
                            end_slot,
                        } => {
                            let mut states = Vec::new();
                            for slot in *start_slot..=*end_slot {
                                let code = if envelopes.contains_key(&slot) {
                                    SlotStateCode::RootedFull
                                } else if slot == s0 + 3 {
                                    SlotStateCode::NonRoot
                                } else {
                                    SlotStateCode::Absent
                                };
                                states.push(code);
                            }
                            ResponseData::GetSlotStates {
                                states: SlotStates {
                                    start_slot: *start_slot,
                                    end_slot: *end_slot,
                                    states,
                                },
                            }
                        }
                        Operation::GetAncestorBlockhashes { before_slot, .. } => {
                            assert_eq!(*before_slot, s0);
                            ResponseData::GetAncestorBlockhashes {
                                ancestors: vec![SlotBlockhash {
                                    slot: s0 - 1,
                                    blockhash: encode_base58(&parent_bh, &mut []),
                                }],
                            }
                        }
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } => {
                            if *include_markers {
                                // Carrier slot without footer markers -> triggers parent-chain fallback.
                                ResponseData::InspectSlot {
                                    inspection: SlotInspection {
                                        slot: *slot,
                                        state: SlotStateCode::RootedFull,
                                        parent_slot: Some(*slot - 1),
                                        blockhash: Some(hash_b58(0x55)),
                                        chain_relation: None,
                                        markers_base64: None,
                                    },
                                }
                            } else {
                                let next_root = if *slot < s0 + 2 {
                                    s0 + 2
                                } else if *slot < s0 + 4 {
                                    s0 + 4
                                } else {
                                    s0 + 7
                                };
                                ResponseData::InspectSlot {
                                    inspection: SlotInspection {
                                        slot: *slot,
                                        state: if *slot == s0 + 3 {
                                            SlotStateCode::NonRoot
                                        } else {
                                            SlotStateCode::Absent
                                        },
                                        parent_slot: None,
                                        blockhash: None,
                                        chain_relation: Some(SlotChainRelation::JumpsOver {
                                            next_root,
                                        }),
                                        markers_base64: None,
                                    },
                                }
                            }
                        }
                        Operation::GetArchiveBlock { slot, .. } => ResponseData::GetArchiveBlock {
                            block: envelopes.get(slot).cloned().expect("block envelope"),
                        },
                        other => panic!("unexpected bridge op {other:?}"),
                    };
                    let resp = Response::ok(&req, source_identity(), data);
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 2. Start mock Agave admin.rpc Unix server recording blockstorePurge slots.
    let purged_slots = Arc::new(Mutex::new(Vec::<u64>::new()));
    let purged_clone = purged_slots.clone();
    let admin_stop = Arc::new(AtomicBool::new(false));
    let admin_stop_clone = admin_stop.clone();
    let admin_listener = UnixListener::bind(&admin_sock).unwrap();
    admin_listener.set_nonblocking(true).unwrap();
    let admin_handle = thread::spawn(move || {
        while !admin_stop_clone.load(Ordering::Relaxed) {
            match admin_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut line = String::new();
                    BufReader::new(stream.try_clone().unwrap())
                        .read_line(&mut line)
                        .unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    assert_eq!(req["method"], "blockstorePurge");
                    let slot = req["params"][0].as_u64().unwrap();
                    purged_clone.lock().unwrap().push(slot);
                    stream
                        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}\n")
                        .unwrap();
                    stream.flush().unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 3. Start mock S3/R2 HTTP server.
    let r2_server = MockR2Server::start("blockzilla-test");
    let r2_settings = r2_server.settings("finalized-chunks/mainnet");

    // 4. Run drain-chunks in `--once` mode: seals 2 chunks (4 slots each), uploads
    // to R2, commits catalog, evicts local bulk payloads, and triggers admin.rpc purge!
    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(50),
        r2: Some(r2_settings.clone()),
        catalog: Some(CatalogOptions {
            path: catalog_path.clone(),
            generation: "gen-e2e-1".into(),
            prefix: "finalized-chunks/mainnet".into(),
        }),
        evict_local_payloads: true,
        purge: Some(PurgeOptions {
            ledger_dir: ledger_dir.clone(),
            safety_tail: 300,
            rpc_timeout: Duration::from_secs(5),
        }),
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("run_drain end-to-end");

    assert_eq!(summary.chunks_sealed, 2);
    assert_eq!(summary.blocks_sealed, 4);
    assert_eq!(summary.skips_sealed, 3);
    assert_eq!(summary.forks_sealed, 1);
    assert_eq!(summary.highest_sealed_slot, Some(s0 + 7));
    assert_eq!(summary.highest_purged_slot, Some(s0 + 7 - 300));
    assert_eq!(r2_server.objects.lock().unwrap().len(), 10);

    // Verify admin.rpc received both monotonic blockstorePurge calls behind safety_tail=300!
    assert_eq!(
        *purged_slots.lock().unwrap(),
        vec![s0 + 3 - 300, s0 + 7 - 300]
    );

    // Verify local bulk payloads were evicted while index + manifest remain on disk!
    let c1_dir = output_dir
        .join("epoch-1")
        .join(chunk_dir_name(s0, s0 + 3));
    assert!(!c1_dir.join(CHUNK_BUNDLES_FILE).exists());
    assert!(!c1_dir.join(CHUNK_EXTRAS_FILE).exists());
    assert!(!c1_dir.join(CHUNK_COUNTS_FILE).exists());
    assert!(c1_dir.join(CHUNK_INDEX_FILE).is_file());
    assert!(c1_dir.join(CHUNK_MANIFEST_FILE).is_file());

    // Verify SQLite catalog resolves R2 range locators and ProvenSkip / AbandonedFork!
    let canonical_catalog = catalog_path.canonicalize().unwrap();
    match ChunkCatalogReader::lookup(
        &canonical_catalog,
        "gen-e2e-1",
        "finalized-chunks/mainnet",
        s0 + 2,
    )
    .unwrap()
    .unwrap()
    {
        ChunkCatalogLookup::ProducedBlock {
            storage_mode,
            bundles_etag,
            ..
        } => {
            assert_eq!(storage_mode, ChunkStorageMode::R2);
            assert!(bundles_etag.is_some());
        }
        other => panic!("expected R2 ProducedBlock, got {other:?}"),
    }
    assert_eq!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            "gen-e2e-1",
            "finalized-chunks/mainnet",
            s0 + 3,
        )
        .unwrap(),
        Some(ChunkCatalogLookup::Skipped {
            epoch: 1,
            kind: ChunkSlotKind::AbandonedFork,
        })
    );

    // 5. Compact epoch 1 range streaming DIRECTLY over HTTP from mock R2 (zero local bulk files!).
    let archive_out_clone = archive_out.clone();
    let report = tokio::task::spawn_blocking(move || {
        let r2_client = R2Client::new(r2_settings).unwrap();
        let r2_source = R2ChunkSource::new(r2_client);
        compact::compact_range_from_chunks(&r2_source, 1, s0, s0 + 7, &archive_out_clone, 1, None)
    })
    .await
    .unwrap()
    .expect("streaming compaction from R2");
    assert_eq!(report.chunks_processed, 2);
    assert_eq!(report.blocks, 4);
    assert_eq!(report.skips, 3);
    assert_eq!(report.forks, 1);
    assert_eq!(report.transactions, 4);

    for file in EPOCH_ARCHIVE_FILES {
        assert!(archive_out.join(file).is_file(), "missing {file}");
    }

    // Open compacted output with real Compact V2 reader!
    let reader = ArchiveReader::open_trusted(
        LocalRangeSource::new(&archive_out),
        TrustedGenerationIdentity {
            cluster_id: "mainnet-beta".into(),
            epoch: 1,
            generation_id: "r2-stream-test".into(),
            slots_per_epoch: SLOTS_PER_EPOCH,
        },
        OpenOptions {
            hash_verification: HashVerification::SizesOnly,
            ..OpenOptions::default()
        },
    )
    .expect("ArchiveReader::open_trusted on R2-streamed compaction");
    assert_eq!(reader.index().rows.len(), 4);
    assert_eq!(reader.read_signature_ordinal(0).unwrap(), [0xd0; 64]);
    assert_eq!(reader.read_signature_ordinal(3).unwrap(), [0xd7; 64]);

    bridge_stop.store(true, Ordering::Relaxed);
    admin_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
    admin_handle.join().unwrap();
}

#[tokio::test]
async fn admin_rpc_blockstore_purge_surfaces_jsonrpc_errors() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("admin.rpc");
    let listener = UnixListener::bind(&sock).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        stream
            .write_all(
                b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"slot ahead of max root\"}}\n",
            )
            .unwrap();
        stream.flush().unwrap();
    });
    let err = admin_rpc::blockstore_purge(dir.path(), 999_999, Duration::from_secs(5))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("slot ahead of max root"));
    server.join().unwrap();
}

struct MockHttpJsonServer {
    url: String,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpJsonServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str) -> (u16, String) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_clone = requests.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let path = req_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("/")
                            .to_owned();
                        let mut content_len = 0usize;
                        loop {
                            let mut line = String::new();
                            reader.read_line(&mut line).unwrap();
                            let trimmed = line.trim_end_matches(['\r', '\n']);
                            if trimmed.is_empty() {
                                break;
                            }
                            if let Some((k, v)) = trimmed.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; content_len];
                        if content_len > 0 {
                            reader.read_exact(&mut body).unwrap();
                        }
                        let body_str = String::from_utf8_lossy(&body).into_owned();
                        reqs_clone.lock().unwrap().push((path.clone(), body_str.clone()));
                        let (status, resp_body) = handler(&path, &body_str);
                        let reason = if status == 200 { "OK" } else { "Error" };
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.flush();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url: format!("http://{addr}"),
            requests,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpJsonServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn spawn_mock_live_bridge_at_tip(
    bridge_sock: &std::path::Path,
    lowest_slot: u64,
    envelopes: HashMap<u64, ArchiveBlockEnvelope>,
    max_root: u64,
) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let listener = UnixListener::bind(bridge_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let req = read_request(&mut stream).unwrap();
                    let data = match &req.operation {
                        Operation::GetLedgerStatus => ResponseData::GetLedgerStatus {
                            status: LedgerStatus {
                                lowest_slot,
                                lowest_cleanup_slot: lowest_slot,
                                max_root,
                                highest_slot: Some(max_root + 4),
                            },
                        },
                        Operation::GetSlotStates {
                            start_slot,
                            end_slot,
                        } => {
                            let states = (*start_slot..=*end_slot)
                                .map(|slot| {
                                    if envelopes.contains_key(&slot) {
                                        SlotStateCode::RootedFull
                                    } else {
                                        SlotStateCode::Absent
                                    }
                                })
                                .collect();
                            ResponseData::GetSlotStates {
                                states: SlotStates {
                                    start_slot: *start_slot,
                                    end_slot: *end_slot,
                                    states,
                                },
                            }
                        }
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } => {
                            if *include_markers {
                                ResponseData::InspectSlot {
                                    inspection: SlotInspection {
                                        slot: *slot,
                                        state: SlotStateCode::RootedFull,
                                        parent_slot: Some(*slot - 1),
                                        blockhash: Some(hash_b58(0x55)),
                                        chain_relation: None,
                                        markers_base64: None,
                                    },
                                }
                            } else {
                                let next_root = envelopes
                                    .keys()
                                    .copied()
                                    .filter(|k| *k > *slot)
                                    .min()
                                    .unwrap_or(max_root);
                                ResponseData::InspectSlot {
                                    inspection: SlotInspection {
                                        slot: *slot,
                                        state: SlotStateCode::Absent,
                                        parent_slot: None,
                                        blockhash: None,
                                        chain_relation: Some(SlotChainRelation::JumpsOver {
                                            next_root,
                                        }),
                                        markers_base64: None,
                                    },
                                }
                            }
                        }
                        Operation::GetArchiveBlock { slot, .. } => ResponseData::GetArchiveBlock {
                            block: envelopes.get(slot).cloned().expect("live envelope"),
                        },
                        other => panic!("unexpected live bridge op {other:?}"),
                    };
                    let resp = Response::ok(&req, source_identity(), data);
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (stop, handle)
}

#[tokio::test]
async fn restart_gap_drains_live_immediately_and_wait_for_car_writes_receipt_and_alerts_telegram() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let ledger_dir = root.path().join("ledger");
    std::fs::create_dir(&ledger_dir).unwrap();
    let admin_sock = ledger_dir.join("admin.rpc");
    let output_dir = root.path().join("finalized-chunks");

    let s0 = SLOTS_PER_EPOCH; // 432_000
    // Gap is [s0 ..= s0 + 3]; validator restarted from fresh snapshot at s0 + 4!
    let live_start = s0 + 4;
    let bh2 = [0x42; 32];
    let bh4 = [0x44; 32];
    let bh7 = [0x47; 32];
    let live_envelopes = HashMap::from([
        (
            live_start,
            make_envelope(live_start, s0 + 2, bh4, bh2, [0xe4; 64], bh2),
        ),
        (
            live_start + 3,
            make_envelope(live_start + 3, live_start, bh7, bh4, [0xe7; 64], bh4),
        ),
    ]);
    let (bridge_stop, bridge_handle) =
        spawn_mock_live_bridge_at_tip(&bridge_sock, live_start, live_envelopes, live_start + 12);

    // Mock admin.rpc: records startHistoricalRecovery(s0, s0 + 3), returns Running once then Incomplete.
    let admin_stop = Arc::new(AtomicBool::new(false));
    let admin_stop_clone = admin_stop.clone();
    let start_calls = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let start_calls_clone = start_calls.clone();
    let admin_listener = UnixListener::bind(&admin_sock).unwrap();
    admin_listener.set_nonblocking(true).unwrap();
    let admin_handle = thread::spawn(move || {
        let mut status_polls = 0u32;
        while !admin_stop_clone.load(Ordering::Relaxed) {
            match admin_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut line = String::new();
                    BufReader::new(stream.try_clone().unwrap())
                        .read_line(&mut line)
                        .unwrap();
                    let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let reply = match req["method"].as_str().unwrap() {
                        "startHistoricalRecovery" => {
                            let start = req["params"][0].as_u64().unwrap();
                            let end = req["params"][1].as_u64().unwrap();
                            start_calls_clone.lock().unwrap().push((start, end));
                            serde_json::json!({"jsonrpc":"2.0","id":1,"result":null})
                        }
                        "historicalRecoveryStatus" => {
                            status_polls += 1;
                            let status = if status_polls == 1 {
                                HistoricalRecoveryStatus {
                                    phase: HistoricalRecoveryPhase::Running,
                                    recovery_ledger_path: "/tmp/recovery-ledger".into(),
                                    requested_start_slot: Some(s0),
                                    requested_end_slot: Some(s0 + 3),
                                    ..HistoricalRecoveryStatus::default()
                                }
                            } else {
                                HistoricalRecoveryStatus {
                                    phase: HistoricalRecoveryPhase::Incomplete,
                                    recovery_ledger_path: "/tmp/recovery-ledger".into(),
                                    preserved_snapshot_slot: Some(s0 - 1),
                                    requested_start_slot: Some(s0),
                                    requested_end_slot: Some(s0 + 3),
                                    chain_reached_start: false,
                                    lowest_recovered_slot: Some(s0 + 2),
                                    recovered_slots: 1,
                                    skipped_slots: 1,
                                    unrecoverable_slot_count: 1,
                                    unrecoverable_slots: vec![s0],
                                    ..HistoricalRecoveryStatus::default()
                                }
                            };
                            serde_json::json!({"jsonrpc":"2.0","id":1,"result":status})
                        }
                        other => panic!("unexpected admin.rpc method {other}"),
                    };
                    let mut bytes = serde_json::to_vec(&reply).unwrap();
                    bytes.push(b'\n');
                    stream.write_all(&bytes).unwrap();
                    stream.flush().unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Mock Telegram server capturing alert POSTs.
    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));
    let secret_token = "999111:SECRET_BOT_TOKEN";

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig {
            admin_ledger_dir: Some(ledger_dir.clone()),
            admin_rpc_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(20),
            recovery_timeout: Duration::from_secs(5),
            replay_command: None,
            fallback_policy: GapFallbackPolicy::WaitForCar,
            fallback_rpc_url: None,
            fallback_rpc_timeout: Duration::from_secs(5),
            max_local_recovery_slots: crate::recovery::DEFAULT_MAX_LOCAL_RECOVERY_SLOTS,
            max_rpc_fallback_slots: crate::recovery::DEFAULT_MAX_RPC_FALLBACK_SLOTS,
            shred_archive_dir: None,
            telegram: TelegramConfig {
                bot_token: secret_token.into(),
                chat_id: "-100999".into(),
                api_base_url: tg_server.url.clone(),
            },
        },
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("run_drain with restart gap");

    // Live chunk [s0 + 4 ..= s0 + 7] sealed immediately!
    assert_eq!(summary.chunks_sealed, 1);
    assert_eq!(summary.blocks_sealed, 2);
    assert_eq!(summary.highest_sealed_slot, Some(s0 + 7));
    assert!(summary.gap_recovery_triggered);
    assert_eq!(summary.gap_failure_receipts.len(), 1);
    assert_eq!(*start_calls.lock().unwrap(), vec![(s0, s0 + 3)]);

    // Durable failure receipt verified on disk.
    let receipt_path = &summary.gap_failure_receipts[0];
    let receipt: GapFailureReceipt =
        serde_json::from_slice(&std::fs::read(receipt_path).unwrap()).unwrap();
    assert_eq!(receipt.epoch, 1);
    assert_eq!(receipt.gap_start_slot, s0);
    assert_eq!(receipt.gap_end_slot, s0 + 3);
    assert_eq!(receipt.fallback_policy, GapFallbackPolicy::WaitForCar);
    assert_eq!(receipt.fallback_status, GapFallbackStatus::WaitingForCar);
    assert!(receipt.telegram_notified);
    assert_eq!(
        receipt.historical_recovery_status.unwrap().unrecoverable_slots,
        vec![s0]
    );

    // Telegram received the failure alert on the exact bot endpoint.
    let tg_reqs = tg_server.requests.lock().unwrap();
    assert_eq!(tg_reqs.len(), 1);
    assert_eq!(tg_reqs[0].0, format!("/bot{secret_token}/sendMessage"));
    let tg_body: serde_json::Value = serde_json::from_str(&tg_reqs[0].1).unwrap();
    assert_eq!(tg_body["chat_id"], "-100999");
    let alert_text = tg_body["text"].as_str().unwrap();
    assert!(alert_text.contains("FAILED"), "alert text: {alert_text}");
    assert!(alert_text.contains("wait_for_car"), "alert text: {alert_text}");
    assert_eq!(
        redact_token(&format!("url=/bot{secret_token}/sendMessage"), secret_token),
        "url=/bot[token]/sendMessage"
    );

    bridge_stop.store(true, Ordering::Relaxed);
    admin_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
    admin_handle.join().unwrap();
}

#[tokio::test]
async fn restart_gap_rpc_fallback_seals_degraded_chunk_blocks_compaction_and_alerts_telegram() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");
    let catalog_path = root.path().join("chunk_catalog.sqlite");
    let archive_out = root.path().join("epoch-1-archive");

    let s0 = SLOTS_PER_EPOCH; // 432_000
    let live_start = s0 + 4;
    let bh_parent = [0x40; 32];
    let bh0 = [0x41; 32];
    let bh2 = [0x42; 32];
    let bh4 = [0x44; 32];
    let bh7 = [0x47; 32];

    let live_envelopes = HashMap::from([
        (
            live_start,
            make_envelope(live_start, s0 + 2, bh4, bh2, [0xf4; 64], bh2),
        ),
        (
            live_start + 3,
            make_envelope(live_start + 3, live_start, bh7, bh4, [0xf7; 64], bh4),
        ),
    ]);
    let (bridge_stop, bridge_handle) =
        spawn_mock_live_bridge_at_tip(&bridge_sock, live_start, live_envelopes, live_start + 12);

    // Mock Solana JSON-RPC server serving gap [s0 ..= s0 + 3]:
    // s0: block with tx + InstructionError(0, Custom(42)) + full meta + reward
    // s0 + 1: -32007 skipped slot
    // s0 + 2: block chaining to s0
    // s0 + 3: -32009 skipped slot
    let tx0_wire = build_legacy_tx([0xa0; 64], &[[0x11; 32], [0x22; 32]], bh_parent);
    let tx0_b64 = STANDARD.encode(&tx0_wire);
    let tx2_wire = build_legacy_tx([0xa2; 64], &[[0x11; 32], [0x22; 32]], bh0);
    let tx2_b64 = STANDARD.encode(&tx2_wire);
    let bh_parent_b58 = encode_base58(&bh_parent, &mut []);
    let bh0_b58 = encode_base58(&bh0, &mut []);
    let bh2_b58 = encode_base58(&bh2, &mut []);
    let reward_key_b58 = encode_base58(&[0x33; 32], &mut []);
    let mint_b58 = encode_base58(&[0x44; 32], &mut []);
    let loaded_w_b58 = encode_base58(&[0x55; 32], &mut []);
    let return_prog_b58 = encode_base58(&[0x66; 32], &mut []);

    let rpc_server = MockHttpJsonServer::start(move |_path, body| {
        let req: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(req["method"], "getBlock");
        let slot = req["params"][0].as_u64().unwrap();
        let resp = if slot == s0 {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "previousBlockhash": bh_parent_b58,
                    "blockhash": bh0_b58,
                    "parentSlot": s0 - 1,
                    "blockTime": 1_700_000_000i64,
                    "blockHeight": 100u64,
                    "rewards": [{
                        "pubkey": reward_key_b58,
                        "lamports": 5000,
                        "postBalance": 100000,
                        "rewardType": "Fee",
                        "commission": null
                    }],
                    "transactions": [{
                        "transaction": [tx0_b64, "base64"],
                        "meta": {
                            "err": {"InstructionError": [0, {"Custom": 42}]},
                            "fee": 5000,
                            "preBalances": [10000, 0],
                            "postBalances": [5000, 0],
                            "innerInstructions": [{
                                "index": 0,
                                "instructions": [{
                                    "programIdIndex": 1,
                                    "accounts": [0],
                                    "data": "2CC",
                                    "stackHeight": 2
                                }]
                            }],
                            "logMessages": ["Program failed: custom 42"],
                            "preTokenBalances": [{
                                "accountIndex": 0,
                                "mint": mint_b58,
                                "uiTokenAmount": {
                                    "uiAmount": 1.0,
                                    "decimals": 6,
                                    "amount": "1000000",
                                    "uiAmountString": "1"
                                },
                                "owner": reward_key_b58,
                                "programId": return_prog_b58
                            }],
                            "postTokenBalances": [],
                            "rewards": [],
                            "loadedAddresses": {
                                "writable": [loaded_w_b58],
                                "readonly": []
                            },
                            "returnData": {
                                "programId": return_prog_b58,
                                "data": ["AQID", "base64"]
                            },
                            "computeUnitsConsumed": 1234,
                            "costUnits": 2345
                        }
                    }]
                }
            })
        } else if slot == s0 + 1 {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32007, "message": "Slot was skipped"}
            })
        } else if slot == s0 + 2 {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "previousBlockhash": bh0_b58,
                    "blockhash": bh2_b58,
                    "parentSlot": s0,
                    "blockTime": 1_700_000_002i64,
                    "blockHeight": 101u64,
                    "rewards": [],
                    "transactions": [{
                        "transaction": [tx2_b64, "base64"],
                        "meta": {
                            "err": null,
                            "fee": 5000,
                            "preBalances": [10000, 0],
                            "postBalances": [5000, 0],
                            "innerInstructions": [],
                            "logMessages": [],
                            "preTokenBalances": [],
                            "postTokenBalances": [],
                            "rewards": [],
                            "loadedAddresses": {"writable": [], "readonly": []},
                            "computeUnitsConsumed": 500
                        }
                    }]
                }
            })
        } else if slot == s0 + 3 {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32009, "message": "Slot was skipped or missing in long-term storage"}
            })
        } else {
            panic!("unexpected RPC getBlock({slot})");
        };
        (200, resp.to_string())
    });

    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: Some(CatalogOptions {
            path: catalog_path.clone(),
            generation: "gen-rpc-fallback".into(),
            prefix: "finalized-chunks/mainnet".into(),
        }),
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig {
            // No admin_ledger_dir -> local recovery fails -> logs + Telegram + RPC fallback!
            admin_ledger_dir: None,
            admin_rpc_timeout: Duration::from_secs(5),
            poll_interval: Duration::from_millis(20),
            recovery_timeout: Duration::from_secs(5),
            replay_command: None,
            fallback_policy: GapFallbackPolicy::RpcGetBlock,
            fallback_rpc_url: Some(rpc_server.url.clone()),
            fallback_rpc_timeout: Duration::from_secs(5),
            max_local_recovery_slots: crate::recovery::DEFAULT_MAX_LOCAL_RECOVERY_SLOTS,
            max_rpc_fallback_slots: crate::recovery::DEFAULT_MAX_RPC_FALLBACK_SLOTS,
            shred_archive_dir: None,
            telegram: TelegramConfig {
                bot_token: "123:TESTTOKEN".into(),
                chat_id: "-100123".into(),
                api_base_url: tg_server.url.clone(),
            },
        },
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("run_drain with RPC fallback");

    assert_eq!(summary.chunks_sealed, 1);
    assert!(summary.gap_recovery_triggered);
    assert_eq!(summary.gap_failure_receipts.len(), 1);

    // Failure receipt confirms degraded RPC backfill + Telegram notification.
    let receipt: GapFailureReceipt =
        serde_json::from_slice(&std::fs::read(&summary.gap_failure_receipts[0]).unwrap()).unwrap();
    assert_eq!(receipt.fallback_policy, GapFallbackPolicy::RpcGetBlock);
    assert_eq!(
        receipt.fallback_status,
        GapFallbackStatus::RpcBackfilledDegradedWaitingForCar
    );
    assert_eq!(
        receipt.rpc_chunks_sealed,
        vec![chunk_dir_name(s0, s0 + 3)]
    );
    assert!(receipt.telegram_notified);

    // Degraded RPC chunk manifest carries degraded_source = rpc_only_no_alpenglow.
    let degraded_manifest: ChunkManifestV1 = serde_json::from_slice(
        &std::fs::read(
            output_dir
                .join("epoch-1")
                .join(chunk_dir_name(s0, s0 + 3))
                .join(CHUNK_MANIFEST_FILE),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        degraded_manifest.degraded_source.as_deref(),
        Some(DEGRADED_SOURCE_RPC_ONLY)
    );
    assert_eq!(degraded_manifest.block_count, 2);
    assert_eq!(degraded_manifest.skip_count, 2);

    // SQLite catalog serves both the degraded RPC gap slots AND the live drained slots!
    let canonical_catalog = catalog_path.canonicalize().unwrap();
    assert!(matches!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            "gen-rpc-fallback",
            "finalized-chunks/mainnet",
            s0,
        )
        .unwrap(),
        Some(ChunkCatalogLookup::ProducedBlock { .. })
    ));
    assert_eq!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            "gen-rpc-fallback",
            "finalized-chunks/mainnet",
            s0 + 1,
        )
        .unwrap(),
        Some(ChunkCatalogLookup::Skipped {
            epoch: 1,
            kind: ChunkSlotKind::ProvenSkip,
        })
    );
    assert!(matches!(
        ChunkCatalogReader::lookup(
            &canonical_catalog,
            "gen-rpc-fallback",
            "finalized-chunks/mainnet",
            s0 + 4,
        )
        .unwrap(),
        Some(ChunkCatalogLookup::ProducedBlock { .. })
    ));

    // Epoch compaction MUST refuse to compact the degraded RPC chunk until CAR replaces it!
    let source = LocalChunkSource::new(&output_dir);
    let compact_err =
        compact::compact_range_from_chunks(&source, 1, s0, s0 + 7, &archive_out, 1, None)
            .unwrap_err();
    assert!(
        compact_err.to_string().contains(DEGRADED_SOURCE_RPC_ONLY),
        "expected compaction refusal for degraded RPC chunk, got: {compact_err:#}"
    );

    // Telegram received both the failure alert AND the degraded backfill alert!
    let tg_reqs = tg_server.requests.lock().unwrap();
    assert_eq!(tg_reqs.len(), 2);
    assert!(tg_reqs[0].1.contains("FAILED"));
    assert!(tg_reqs[1].1.contains(DEGRADED_SOURCE_RPC_ONLY));

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[tokio::test]
async fn catchup_stall_alerts_telegram_and_sends_recovery_when_max_root_advances() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");

    let s0 = SLOTS_PER_EPOCH;
    let bh_parent = [0x40; 32];
    let bh0 = [0x41; 32];
    let bh3 = [0x43; 32];
    let envelopes = HashMap::from([
        (s0, make_envelope(s0, s0 - 1, bh0, bh_parent, [0x10; 64], bh_parent)),
        (s0 + 3, make_envelope(s0 + 3, s0, bh3, bh0, [0x13; 64], bh0)),
    ]);

    let shared_max_root = Arc::new(std::sync::atomic::AtomicU64::new(s0 + 2)); // below required_root (s0 + 11)
    let max_root_server = shared_max_root.clone();
    let bridge_stop = Arc::new(AtomicBool::new(false));
    let bridge_stop_clone = bridge_stop.clone();
    let listener = UnixListener::bind(&bridge_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let bridge_handle = thread::spawn(move || {
        while !bridge_stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let req = read_request(&mut stream).unwrap();
                    let cur_max_root = max_root_server.load(Ordering::Relaxed);
                    let data = match &req.operation {
                        Operation::GetLedgerStatus => ResponseData::GetLedgerStatus {
                            status: LedgerStatus {
                                lowest_slot: s0,
                                lowest_cleanup_slot: s0,
                                max_root: cur_max_root,
                                highest_slot: Some(cur_max_root + 2),
                            },
                        },
                        Operation::GetSlotStates { start_slot, end_slot } => {
                            let states = (*start_slot..=*end_slot)
                                .map(|slot| {
                                    if envelopes.contains_key(&slot) {
                                        SlotStateCode::RootedFull
                                    } else {
                                        SlotStateCode::Absent
                                    }
                                })
                                .collect();
                            ResponseData::GetSlotStates {
                                states: SlotStates {
                                    start_slot: *start_slot,
                                    end_slot: *end_slot,
                                    states,
                                },
                            }
                        }
                        Operation::GetAncestorBlockhashes { .. } => {
                            ResponseData::GetAncestorBlockhashes {
                                ancestors: vec![SlotBlockhash {
                                    slot: s0 - 1,
                                    blockhash: encode_base58(&bh_parent, &mut []),
                                }],
                            }
                        }
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } => ResponseData::InspectSlot {
                            inspection: SlotInspection {
                                slot: *slot,
                                state: if *include_markers {
                                    SlotStateCode::RootedFull
                                } else {
                                    SlotStateCode::Absent
                                },
                                parent_slot: (*include_markers).then(|| *slot - 1),
                                blockhash: (*include_markers).then(|| hash_b58(0x55)),
                                chain_relation: (!*include_markers).then_some(
                                    SlotChainRelation::JumpsOver { next_root: s0 + 3 },
                                ),
                                markers_base64: None,
                            },
                        },
                        Operation::GetArchiveBlock { slot, .. } => ResponseData::GetArchiveBlock {
                            block: envelopes.get(slot).cloned().expect("envelope"),
                        },
                        other => panic!("unexpected op {other:?}"),
                    };
                    let resp = Response::ok(&req, source_identity(), data);
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_ctrl = shutdown.clone();
    let tg_reqs_watch = tg_server.requests.clone();
    let max_root_ctrl = shared_max_root.clone();

    // Watch Telegram alerts: once STALLED fires, advance max_root so drainer seals and sends RECOVERED!
    let controller = tokio::spawn(async move {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            let count = tg_reqs_watch.lock().unwrap().len();
            if count == 1 {
                max_root_ctrl.store(s0 + 12, Ordering::Relaxed);
            } else if count >= 2 {
                // Wait briefly for chunk seal to finish, then stop cleanly.
                tokio::time::sleep(Duration::from_millis(80)).await;
                shutdown_ctrl.store(true, Ordering::Relaxed);
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        shutdown_ctrl.store(true, Ordering::Relaxed);
    });

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: false,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig {
            telegram: TelegramConfig {
                bot_token: "123:STALL".into(),
                chat_id: "-1001".into(),
                api_base_url: tg_server.url.clone(),
            },
            ..GapRecoveryConfig::default()
        },
        stall_alert_after: Some(Duration::from_millis(80)),
        stall_repeat_interval: Duration::from_secs(30),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: Some(shutdown.clone()),
    })
    .await
    .expect("run_drain stall recovery");
    controller.await.unwrap();

    assert_eq!(summary.chunks_sealed, 1);
    assert_eq!(summary.stall_alerts_sent, 1);
    assert_eq!(summary.stall_recoveries_sent, 1);

    let tg_reqs = tg_server.requests.lock().unwrap();
    assert!(tg_reqs.len() >= 2);
    assert!(tg_reqs[0].1.contains("STALLED"), "req0: {}", tg_reqs[0].1);
    assert!(tg_reqs[1].1.contains("RECOVERED"), "req1: {}", tg_reqs[1].1);

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[tokio::test]
async fn mid_run_validator_restart_reloads_source_and_triggers_parallel_gap_recovery() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let source_json_path = root.path().join("accounts.source.json");
    let output_dir = root.path().join("finalized-chunks");

    let s0 = SLOTS_PER_EPOCH;
    let bh_parent = [0x40; 32];
    let bh0 = [0x41; 32];
    let bh3 = [0x43; 32];
    let bh7 = [0x47; 32];
    let bh8 = [0x48; 32];
    let bh11 = [0x4b; 32];

    let initial_source = source_identity();
    std::fs::write(
        &source_json_path,
        serde_json::to_vec(&initial_source).unwrap(),
    )
    .unwrap();

    let restarted_source = SourceIdentity {
        instance_id: "validator-instance-02-after-restart".into(),
        ..initial_source.clone()
    };

    let envelopes = HashMap::from([
        (s0, make_envelope(s0, s0 - 1, bh0, bh_parent, [0x20; 64], bh_parent)),
        (s0 + 3, make_envelope(s0 + 3, s0, bh3, bh0, [0x23; 64], bh0)),
        (s0 + 8, make_envelope(s0 + 8, s0 + 7, bh8, bh7, [0x28; 64], bh7)),
        (s0 + 11, make_envelope(s0 + 11, s0 + 8, bh11, bh8, [0x2b; 64], bh8)),
    ]);

    // Shared validator state: switches to restarted instance + lowest_slot = s0 + 8 mid-run!
    let restarted_flag = Arc::new(AtomicBool::new(false));
    let restarted_srv = restarted_flag.clone();
    let initial_src_srv = initial_source.clone();
    let restarted_src_srv = restarted_source.clone();
    let bridge_stop = Arc::new(AtomicBool::new(false));
    let bridge_stop_clone = bridge_stop.clone();
    let listener = UnixListener::bind(&bridge_sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    let bridge_handle = thread::spawn(move || {
        while !bridge_stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let req = read_request(&mut stream).unwrap();
                    let is_restarted = restarted_srv.load(Ordering::Relaxed);
                    let active_source = if is_restarted {
                        restarted_src_srv.clone()
                    } else {
                        initial_src_srv.clone()
                    };
                    let data = match &req.operation {
                        Operation::GetLedgerStatus => ResponseData::GetLedgerStatus {
                            status: if is_restarted {
                                LedgerStatus {
                                    lowest_slot: s0 + 8, // jumped over [s0 + 4 ..= s0 + 7]!
                                    lowest_cleanup_slot: s0 + 8,
                                    max_root: s0 + 20,
                                    highest_slot: Some(s0 + 22),
                                }
                            } else {
                                LedgerStatus {
                                    lowest_slot: s0,
                                    lowest_cleanup_slot: s0,
                                    max_root: s0 + 11, // allows sealing chunk [s0 ..= s0 + 3] only
                                    highest_slot: Some(s0 + 12),
                                }
                            },
                        },
                        Operation::GetSlotStates { start_slot, end_slot } => {
                            let states = (*start_slot..=*end_slot)
                                .map(|slot| {
                                    if envelopes.contains_key(&slot) {
                                        SlotStateCode::RootedFull
                                    } else {
                                        SlotStateCode::Absent
                                    }
                                })
                                .collect();
                            ResponseData::GetSlotStates {
                                states: SlotStates {
                                    start_slot: *start_slot,
                                    end_slot: *end_slot,
                                    states,
                                },
                            }
                        }
                        Operation::GetAncestorBlockhashes { .. } => {
                            ResponseData::GetAncestorBlockhashes {
                                ancestors: vec![SlotBlockhash {
                                    slot: s0 - 1,
                                    blockhash: encode_base58(&bh_parent, &mut []),
                                }],
                            }
                        }
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } => {
                            let next_root = if *slot < s0 + 3 { s0 + 3 } else { s0 + 11 };
                            ResponseData::InspectSlot {
                                inspection: SlotInspection {
                                    slot: *slot,
                                    state: if *include_markers {
                                        SlotStateCode::RootedFull
                                    } else {
                                        SlotStateCode::Absent
                                    },
                                    parent_slot: (*include_markers).then(|| *slot - 1),
                                    blockhash: (*include_markers).then(|| hash_b58(0x55)),
                                    chain_relation: (!*include_markers)
                                        .then_some(SlotChainRelation::JumpsOver { next_root }),
                                    markers_base64: None,
                                },
                            }
                        }
                        Operation::GetArchiveBlock { slot, .. } => ResponseData::GetArchiveBlock {
                            block: envelopes.get(slot).cloned().expect("envelope"),
                        },
                        other => panic!("unexpected op {other:?}"),
                    };
                    let resp = Response::ok(&req, active_source, data);
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_ctrl = shutdown.clone();
    let restarted_ctrl = restarted_flag.clone();
    let out_watch = output_dir.clone();
    let src_path_ctrl = source_json_path.clone();
    let restarted_src_ctrl = restarted_source.clone();

    let controller = tokio::spawn(async move {
        let c1 = out_watch
            .join("epoch-1")
            .join(chunk_dir_name(s0, s0 + 3))
            .join(CHUNK_MANIFEST_FILE);
        let c3 = out_watch
            .join("epoch-1")
            .join(chunk_dir_name(s0 + 8, s0 + 11))
            .join(CHUNK_MANIFEST_FILE);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut flipped = false;
        while std::time::Instant::now() < deadline {
            if !flipped && c1.is_file() {
                // Simulate live validator restart: update accounts.source.json + flip server!
                std::fs::write(
                    &src_path_ctrl,
                    serde_json::to_vec(&restarted_src_ctrl).unwrap(),
                )
                .unwrap();
                restarted_ctrl.store(true, Ordering::Relaxed);
                flipped = true;
            }
            if flipped && c3.is_file() {
                tokio::time::sleep(Duration::from_millis(80)).await;
                shutdown_ctrl.store(true, Ordering::Relaxed);
                return;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        shutdown_ctrl.store(true, Ordering::Relaxed);
    });

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: initial_source,
        source_json_path: Some(source_json_path),
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: false,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig {
            admin_ledger_dir: None,
            fallback_policy: GapFallbackPolicy::WaitForCar,
            telegram: TelegramConfig {
                bot_token: "123:RESTART".into(),
                chat_id: "-1002".into(),
                api_base_url: tg_server.url.clone(),
            },
            ..GapRecoveryConfig::default()
        },
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: Some(shutdown.clone()),
    })
    .await
    .expect("run_drain survived mid-run restart");
    controller.await.unwrap();

    // Sealed BOTH pre-restart [s0..=s0+3] AND post-restart [s0+8..=s0+11], and logged gap [s0+4..=s0+7]!
    assert_eq!(summary.chunks_sealed, 2);
    assert_eq!(summary.highest_sealed_slot, Some(s0 + 11));
    assert!(summary.gap_recovery_triggered);
    assert_eq!(summary.gap_failure_receipts.len(), 1);
    let receipt: GapFailureReceipt =
        serde_json::from_slice(&std::fs::read(&summary.gap_failure_receipts[0]).unwrap()).unwrap();
    assert_eq!(receipt.gap_start_slot, s0 + 4);
    assert_eq!(receipt.gap_end_slot, s0 + 7);
    assert!(receipt.telegram_notified);

    let tg_reqs = tg_server.requests.lock().unwrap();
    assert_eq!(tg_reqs.len(), 1);
    assert!(tg_reqs[0].1.contains("FAILED"));
    assert!(tg_reqs[0].1.contains(&format!("{}..={}", s0 + 4, s0 + 7)));

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[tokio::test]
async fn fatal_drain_error_sends_telegram_alert_before_exiting() {
    let root = tempfile::tempdir().unwrap();
    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));

    let err = run_drain(DrainConfig {
        native_socket: root.path().join("does-not-exist.sock"),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(2),
        output_dir: root.path().join("out"),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(SLOTS_PER_EPOCH),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig {
            telegram: TelegramConfig {
                bot_token: "123:FATAL".into(),
                chat_id: "-1003".into(),
                api_base_url: tg_server.url.clone(),
            },
            ..GapRecoveryConfig::default()
        },
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("query Agave ledger status"));

    let tg_reqs = tg_server.requests.lock().unwrap();
    assert_eq!(tg_reqs.len(), 1);
    assert!(tg_reqs[0].1.contains("FATAL"), "req: {}", tg_reqs[0].1);
}

#[tokio::test]
async fn multi_epoch_outage_writes_per_epoch_receipts_and_caps_rpc_fallback() {
    let root = tempfile::tempdir().unwrap();
    let output_dir = root.path().join("chunks");
    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));
    let rpc_called = Arc::new(AtomicBool::new(false));
    let rpc_called_srv = rpc_called.clone();
    let rpc_server = MockHttpJsonServer::start(move |_path, _body| {
        rpc_called_srv.store(true, Ordering::Relaxed);
        (500, "must not be called above cap".into())
    });

    // Multi-epoch outage spanning epoch 1 tail, all of epoch 2, and epoch 3 head (~432,020 slots).
    let gap_start = SLOTS_PER_EPOCH * 2 - 10;
    let gap_end = SLOTS_PER_EPOCH * 3 + 9;

    let outcome = crate::recovery::recover_restart_gap(
        gap_start,
        gap_end,
        output_dir.clone(),
        4_096,
        1,
        None,
        None,
        false,
        GapRecoveryConfig {
            admin_ledger_dir: None,
            fallback_policy: GapFallbackPolicy::RpcGetBlock,
            fallback_rpc_url: Some(rpc_server.url.clone()),
            max_local_recovery_slots: 100_000,
            max_rpc_fallback_slots: 16_384,
            telegram: TelegramConfig {
                bot_token: "123:MULTI".into(),
                chat_id: "-10099".into(),
                api_base_url: tg_server.url.clone(),
            },
            ..GapRecoveryConfig::default()
        },
    )
    .await;

    assert!(
        !rpc_called.load(Ordering::Relaxed),
        "RPC fallback must not be called when gap exceeds max_rpc_fallback_slots"
    );

    let receipt_paths = match outcome {
        crate::recovery::GapRecoveryOutcome::FailedWithFallback { receipt_paths, .. } => {
            receipt_paths
        }
        other => panic!("expected FailedWithFallback, got {other:?}"),
    };
    assert_eq!(
        receipt_paths.len(),
        3,
        "must emit one failure receipt in each affected epoch directory (epochs 1, 2, 3)"
    );

    let mut seen_epochs = Vec::new();
    for path in &receipt_paths {
        assert!(path.is_file(), "receipt missing at {}", path.display());
        let receipt: GapFailureReceipt =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        seen_epochs.push(receipt.epoch);
        assert_eq!(receipt.fallback_status, GapFallbackStatus::WaitingForCar);
        assert!(receipt.reason.contains("max_local_recovery_slots"));
        assert!(receipt.reason.contains("max_rpc_fallback_slots"));
        assert!(receipt.telegram_notified);
    }
    assert_eq!(seen_epochs, vec![1, 2, 3]);

    // Exactly ONE concise Telegram summary alert (not 3 spam alerts).
    let tg_reqs = tg_server.requests.lock().unwrap();
    assert_eq!(tg_reqs.len(), 1);
    assert!(tg_reqs[0].1.contains("epochs 1..=3"));
}

#[tokio::test]
async fn startup_crash_recovery_sweeps_stale_temps_and_publishes_unregistered_local_chunk() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");
    let catalog_path = root.path().join("chunk_catalog.sqlite");
    let s0 = SLOTS_PER_EPOCH;

    // 1. Simulate a locally sealed chunk [s0..=s0+3] where the process crashed
    // BEFORE uploading to R2 or registering in `chunk_catalog.sqlite`, PLUS a
    // stale `.chunk-tmp-crashed` directory left by SIGKILL.
    let stale_tmp = output_dir.join("epoch-1").join(".chunk-tmp-crashed");
    std::fs::create_dir_all(&stale_tmp).unwrap();
    std::fs::write(stale_tmp.join("partial.bin"), b"junk").unwrap();

    let payload = ArchiveBlockPayloadV1 {
        slot: s0,
        parent_slot: s0 - 1,
        blockhash: [0x71; 32],
        previous_blockhash: [0x70; 32],
        block_time: Some(1_700_000_000),
        block_height: Some(10),
        consensus_block_id: [0x72; 32],
        markers: vec![],
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 1,
            hash: [0x71; 32],
            tx_count: 0,
            signature_count: 0,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 1,
        }],
        transactions: vec![],
    };
    let encoded = blockzilla_finalized_chunks::encode_archive_payload(&payload, 1).unwrap();
    let mut builder =
        blockzilla_finalized_chunks::ChunkBuilder::create_default(&output_dir, s0, s0 + 3).unwrap();
    builder.add_block(&encoded).unwrap();
    builder.add_skip(s0 + 1).unwrap();
    builder.add_skip(s0 + 2).unwrap();
    builder.add_skip(s0 + 3).unwrap();
    let sealed = builder.finish().unwrap();

    // 2. Live bridge sits at max_root = s0 + 5 (so no new chunk seals after s0+3).
    let (bridge_stop, bridge_handle) =
        spawn_mock_live_bridge_at_tip(&bridge_sock, s0, HashMap::new(), s0 + 5);
    let r2_server = MockR2Server::start("blockzilla-crash-test");
    let r2_settings = r2_server.settings("finalized-chunks/mainnet");

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: Some(r2_settings),
        catalog: Some(CatalogOptions {
            path: catalog_path.clone(),
            generation: "gen-crash-1".into(),
            prefix: "finalized-chunks/mainnet".into(),
        }),
        evict_local_payloads: true,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("run_drain crash repair");

    assert_eq!(summary.stale_temps_swept, 1);
    assert!(!stale_tmp.exists(), "stale .chunk-tmp dir must be removed");
    assert_eq!(summary.unpublished_chunks_repaired, 1);
    assert_eq!(r2_server.objects.lock().unwrap().len(), 5);
    assert!(
        !sealed.dir.join(blockzilla_finalized_chunks::CHUNK_BUNDLES_FILE).exists(),
        "bulk payload must be evicted after crash-repair R2 upload + catalog commit"
    );

    let lookup = ChunkCatalogReader::lookup(
        &catalog_path.canonicalize().unwrap(),
        "gen-crash-1",
        "finalized-chunks/mainnet",
        s0,
    )
    .unwrap()
    .unwrap();
    assert!(matches!(
        lookup,
        ChunkCatalogLookup::ProducedBlock {
            storage_mode: ChunkStorageMode::R2,
            ..
        }
    ));

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[tokio::test]
async fn low_disk_space_guard_refuses_sealing_and_alerts_telegram() {
    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");
    let s0 = SLOTS_PER_EPOCH;

    let (bridge_stop, bridge_handle) =
        spawn_mock_live_bridge_at_tip(&bridge_sock, s0, HashMap::new(), s0 + 20);
    let tg_server = MockHttpJsonServer::start(|_path, _body| (200, "{\"ok\":true}".into()));

    // Require an impossibly large free-space floor (10 billion GiB) to trigger the guard!
    let err = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig {
            telegram: TelegramConfig {
                bot_token: "123:DISK".into(),
                chat_id: "-10077".into(),
                api_base_url: tg_server.url.clone(),
            },
            ..GapRecoveryConfig::default()
        },
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 10_000_000_000,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .unwrap_err();

    assert!(err.to_string().contains("LOW DISK SPACE"), "err: {err:#}");
    let tg_reqs = tg_server.requests.lock().unwrap();
    assert_eq!(tg_reqs.len(), 1);
    assert!(tg_reqs[0].1.contains("LOW DISK SPACE"));

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[test]
fn r2_put_bytes_delete_prefix_and_catalog_admission_verification() {
    let r2_server = MockR2Server::start("blockzilla-grad-test");
    let settings = r2_server.settings("finalized-chunks/mainnet");
    let client = crate::r2::R2Client::new(settings).unwrap();

    let key1 = "finalized-chunks/mainnet/epoch-5/chunk-a/chunk.manifest.json";
    let key2 = "finalized-chunks/mainnet/epoch-5/chunk-b/chunk.manifest.json";
    let other_epoch_key = "finalized-chunks/mainnet/epoch-6/chunk-a/chunk.manifest.json";
    client
        .put_bytes_verified(key1, bytes::Bytes::from_static(b"{\"a\":1}"), "application/json")
        .unwrap();
    client
        .put_bytes_verified(key2, bytes::Bytes::from_static(b"{\"b\":2}"), "application/json")
        .unwrap();
    client
        .put_bytes_verified(
            other_epoch_key,
            bytes::Bytes::from_static(b"{\"c\":3}"),
            "application/json",
        )
        .unwrap();

    let deleted = client
        .delete_prefix("finalized-chunks/mainnet/epoch-5/")
        .unwrap();
    assert_eq!(deleted, 2);
    assert!(client.head_object(key1).unwrap().is_none());
    assert!(client.head_object(key2).unwrap().is_none());
    assert!(client.head_object(other_epoch_key).unwrap().is_some());

    // Verify catalog.json admission check accepts admitted epoch and rejects missing epoch.
    let dir = tempfile::tempdir().unwrap();
    let catalog_json = dir.path().join("catalog.json");
    std::fs::write(
        &catalog_json,
        r#"{"version":1,"source_prefix":"compact-v2/test","generation":"g1","epochs":[{"epoch":1095},{"epoch":1096}]}"#,
    )
    .unwrap();
    crate::graduate::verify_epoch_in_catalog_json(&catalog_json, 1096).unwrap();
    assert!(crate::graduate::verify_epoch_in_catalog_json(&catalog_json, 1097).is_err());
}

#[test]
fn initial_canonical_start_slot_snaps_mid_chunk_snapshot_boundary_up() {
    use crate::drain::{DEFAULT_PURGE_SAFETY_TAIL, initial_canonical_start_slot};
    let margin = DEFAULT_PURGE_SAFETY_TAIL; // 512 slots (>= 300 ancestor blocks + skips)

    // Genesis stays at 0 even with a non-zero safety margin.
    assert_eq!(initial_canonical_start_slot(0, 4096, margin).unwrap(), 0);
    // Zero-margin exact canonical boundaries stay unchanged.
    assert_eq!(
        initial_canonical_start_slot(476_631_168, 4096, 0).unwrap(),
        476_631_168
    );
    assert_eq!(
        initial_canonical_start_slot(476_927_999, 4096, 0).unwrap(),
        476_928_000
    );
    // Live bz-2 snapshot boundary: lowest_slot=476_627_910 + 512 = 476_628_422
    // snaps up to canonical 476_631_168 (3,258 slots of parent headroom).
    assert_eq!(
        initial_canonical_start_slot(476_627_910, 4096, margin).unwrap(),
        476_631_168
    );
    // Exact chunk boundary snapshot (476_631_168) MUST advance to the next chunk
    // (476_635_264) so `get_archive_block(476_631_168)` cannot hit ParentUnavailable.
    assert_eq!(
        initial_canonical_start_slot(476_631_168, 4096, margin).unwrap(),
        476_635_264
    );
    // Snapshot < 512 slots before epoch 1104 start (476_928_000) MUST advance past
    // epoch_start so `get_ancestor_blockhashes(first_rooted, 300)` cannot fail.
    assert_eq!(
        initial_canonical_start_slot(476_927_900, 4096, margin).unwrap(),
        476_932_096
    );
    // Snapshot exactly 512 slots before epoch 1104 start lands cleanly on 476_928_000.
    assert_eq!(
        initial_canonical_start_slot(476_928_000 - margin, 4096, margin).unwrap(),
        476_928_000
    );
}

#[tokio::test]
async fn auto_graduate_retries_after_handoff_failure_and_persists_graduated_marker() {
    use crate::drain::{AutoGraduateOptions, GRADUATED_MARKER_FILE, SUCCESSOR_FILE};
    use blockzilla_finalized_chunks::{
        ChunkCatalogBinding, ChunkCatalogWriter, EpochHandoffSuccessor, TailBlockhash,
    };

    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");
    let catalog_path = root.path().join("chunk_catalog.sqlite");
    let archive_catalog_json = root.path().join("catalog.json");
    let attempts_file = root.path().join("handoff-attempts.txt");

    // Seed a complete epoch-1 chunk [SLOTS_PER_EPOCH..=2*SLOTS_PER_EPOCH-1]
    // with produced blocks at the start and end of epoch 1 plus an ALREADY-EXISTING
    // `epoch-1/successor.json` (simulating a drain-chunks restart or prior failed
    // graduation where `successor.json` already exists on disk).
    let epoch = 1u64;
    let first_slot = SLOTS_PER_EPOCH;
    let last_slot = 2 * SLOTS_PER_EPOCH - 1;
    let first_block = ArchiveBlockPayloadV1 {
        slot: first_slot,
        parent_slot: first_slot - 1,
        blockhash: [0x11; 32],
        previous_blockhash: [0x10; 32],
        block_time: Some(1_700_000_000),
        block_height: Some(10),
        consensus_block_id: [0x12; 32],
        markers: vec![],
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 1,
            hash: [0x11; 32],
            tx_count: 0,
            signature_count: 0,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 1,
        }],
        transactions: vec![],
    };
    let last_block = ArchiveBlockPayloadV1 {
        slot: last_slot,
        parent_slot: first_slot,
        blockhash: [0x22; 32],
        previous_blockhash: [0x11; 32],
        block_time: Some(1_700_000_100),
        block_height: Some(11),
        consensus_block_id: [0x23; 32],
        markers: vec![],
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 1,
            hash: [0x22; 32],
            tx_count: 0,
            signature_count: 0,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 1,
        }],
        transactions: vec![],
    };
    let enc_first = blockzilla_finalized_chunks::encode_archive_payload(&first_block, 1).unwrap();
    let enc_last = blockzilla_finalized_chunks::encode_archive_payload(&last_block, 1).unwrap();

    // Seed all canonical 4096-slot chunks of epoch 1 and register them in SQLite
    // catalog so we can verify cleanup happens ONLY after retry succeeds.
    {
        let mut writer = ChunkCatalogWriter::open_or_create(
            &catalog_path,
            ChunkCatalogBinding {
                version: 1,
                generation: "gen-grad-retry".into(),
                prefix: "finalized-chunks/test".into(),
            },
        )
        .unwrap();
        let mut cursor = first_slot;
        while cursor <= last_slot {
            let chunk_end = blockzilla_finalized_chunks::chunk_window_end(cursor, 4096).unwrap();
            let mut builder = blockzilla_finalized_chunks::ChunkBuilder::create_default(
                &output_dir,
                cursor,
                chunk_end,
            )
            .unwrap();
            if cursor == first_slot {
                builder.set_previous_tail(vec![TailBlockhash {
                    slot: first_slot - 1,
                    blockhash: bs58::encode([0x10; 32]).into_string(),
                }]);
            }
            for s in cursor..=chunk_end {
                if s == first_slot {
                    builder.add_block(&enc_first).unwrap();
                } else if s == last_slot {
                    builder.add_block(&enc_last).unwrap();
                } else {
                    builder.add_skip(s).unwrap();
                }
            }
            let sealed = builder.finish().unwrap();
            let bundles_path = sealed
                .dir
                .join(blockzilla_finalized_chunks::CHUNK_BUNDLES_FILE)
                .canonicalize()
                .unwrap();
            writer
                .register_chunk(
                    &sealed.manifest,
                    &sealed.index_bytes,
                    ChunkStorageMode::Local,
                    bundles_path.to_str().unwrap(),
                    None,
                )
                .unwrap();
            cursor = chunk_end + 1;
        }
    }

    // Write `epoch-1/successor.json` BEFORE starting `run_drain`.
    let epoch2_start = 2 * SLOTS_PER_EPOCH;
    let successor = EpochHandoffSuccessor {
        slot: epoch2_start,
        parent_slot: last_slot,
        blockhash: bs58::encode([0x33; 32]).into_string(),
        previous_blockhash: bs58::encode([0x22; 32]).into_string(),
    };
    let successor_path = output_dir
        .join(format!("epoch-{epoch}"))
        .join(SUCCESSOR_FILE);
    std::fs::write(&successor_path, serde_json::to_vec_pretty(&successor).unwrap()).unwrap();

    // Handoff command that FAILS on attempt #1 (simulating transient NATIVE_RECENT
    // or timer race) and SUCCEEDS on attempt #2, writing epoch 1 into catalog.json.
    std::fs::write(
        &archive_catalog_json,
        r#"{"version":1,"source_prefix":"compact-v2/test","generation":"g1","epochs":[]}"#,
    )
    .unwrap();
    let handoff_cmd = format!(
        "n=$(cat '{attempts}' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{attempts}'; \
         if [ \"$n\" -lt 2 ]; then echo 'transient handoff error' >&2; exit 1; fi; \
         printf '{{\"version\":1,\"source_prefix\":\"compact-v2/test\",\"generation\":\"g1\",\"epochs\":[{{\"epoch\":1}}]}}' > '{cat}'",
        attempts = attempts_file.display(),
        cat = archive_catalog_json.display(),
    );

    let r2_server = MockR2Server::start("blockzilla-grad-retry-test");
    let publish_r2 = r2_server.settings("compact-v2/test");

    // Live bridge sits at epoch-2 start with max_root < next chunk so no new
    // chunks seal; continuous loop stays alive just long enough for attempt #1
    // (fail) + retry backoff + attempt #2 (succeed).
    let (bridge_stop, bridge_handle) = spawn_mock_live_bridge_at_tip(
        &bridge_sock,
        epoch2_start,
        HashMap::new(),
        epoch2_start + 1,
    );
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_watcher = shutdown.clone();
    let graduated_marker = output_dir
        .join(format!("epoch-{epoch}"))
        .join(GRADUATED_MARKER_FILE);
    let marker_watch = graduated_marker.clone();
    let stopper = tokio::spawn(async move {
        for _ in 0..200 {
            if marker_watch.is_file() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        shutdown_watcher.store(true, Ordering::Relaxed);
    });

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: None,
        once: false,
        poll_interval: Duration::from_millis(25),
        r2: None,
        catalog: Some(CatalogOptions {
            path: catalog_path.clone(),
            generation: "gen-grad-retry".into(),
            prefix: "finalized-chunks/test".into(),
        }),
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: Some(AutoGraduateOptions {
            publish_r2: publish_r2.clone(),
            staging_dir: root.path().join("staging"),
            zstd_level: 1,
            handoff_command: Some(handoff_cmd.clone()),
            verify_catalog_json: Some(archive_catalog_json.clone()),
            cleanup_r2_chunks: false,
            cleanup_local_chunks: false,
            retry_interval: Duration::from_millis(25),
        }),
        shutdown: Some(shutdown),
    })
    .await
    .expect("run_drain auto-graduate retry");
    stopper.await.unwrap();

    assert_eq!(summary.epochs_graduated, vec![epoch]);
    assert!(
        graduated_marker.is_file(),
        "graduated.json marker must be written after successful retry"
    );
    let attempts_after_first: u32 = std::fs::read_to_string(&attempts_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(attempts_after_first, 2);

    // Chunk catalog row for epoch 1 must now be pruned.
    let lookup_after = ChunkCatalogReader::lookup(
        &catalog_path.canonicalize().unwrap(),
        "gen-grad-retry",
        "finalized-chunks/test",
        first_slot,
    )
    .unwrap();
    assert!(lookup_after.is_none());

    // Restarting `run_drain` again with `graduated.json` present MUST NOT
    // re-trigger graduation (idempotent).
    let second_summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: None,
        once: true,
        poll_interval: Duration::from_millis(25),
        r2: None,
        catalog: Some(CatalogOptions {
            path: catalog_path.clone(),
            generation: "gen-grad-retry".into(),
            prefix: "finalized-chunks/test".into(),
        }),
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: Some(AutoGraduateOptions {
            publish_r2,
            staging_dir: root.path().join("staging"),
            zstd_level: 1,
            handoff_command: Some(handoff_cmd),
            verify_catalog_json: Some(archive_catalog_json),
            cleanup_r2_chunks: false,
            cleanup_local_chunks: false,
            retry_interval: Duration::from_millis(25),
        }),
        shutdown: None,
    })
    .await
    .expect("second run_drain idempotency");
    assert!(second_summary.epochs_graduated.is_empty());
    let attempts_after_second: u32 = std::fs::read_to_string(&attempts_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(attempts_after_second, 2);

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[tokio::test]
async fn drain_retries_transient_budget_exceeded_per_slot() {
    use blockzilla_account_bridge_protocol::BridgeErrorCode;
    use std::sync::atomic::AtomicUsize;

    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");

    let s0 = SLOTS_PER_EPOCH + 4; // non-epoch-start canonical chunk boundary
    let parent_bh = [0x60; 32];
    let bh0 = [0x61; 32];
    let env0 = make_envelope(s0, s0 - 1, bh0, parent_bh, [0xa1; 64], parent_bh);

    let budget_failures = Arc::new(AtomicUsize::new(0));
    let budget_failures_srv = budget_failures.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();
    let listener = UnixListener::bind(&bridge_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let req = read_request(&mut stream).unwrap();
                    let resp = match &req.operation {
                        Operation::GetLedgerStatus => Response::ok(
                            &req,
                            source_identity(),
                            ResponseData::GetLedgerStatus {
                                status: LedgerStatus {
                                    lowest_slot: s0 - 1,
                                    lowest_cleanup_slot: s0 - 1,
                                    max_root: s0 + 11,
                                    highest_slot: Some(s0 + 11),
                                },
                            },
                        ),
                        Operation::GetSlotStates {
                            start_slot,
                            end_slot,
                        } => {
                            let states = (*start_slot..=*end_slot)
                                .map(|s| {
                                    if s == s0 {
                                        SlotStateCode::RootedFull
                                    } else {
                                        SlotStateCode::Absent
                                    }
                                })
                                .collect();
                            Response::ok(
                                &req,
                                source_identity(),
                                ResponseData::GetSlotStates {
                                    states: SlotStates {
                                        start_slot: *start_slot,
                                        end_slot: *end_slot,
                                        states,
                                    },
                                },
                            )
                        }
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } => Response::ok(
                            &req,
                            source_identity(),
                            ResponseData::InspectSlot {
                                inspection: SlotInspection {
                                    slot: *slot,
                                    state: if *include_markers {
                                        SlotStateCode::RootedFull
                                    } else {
                                        SlotStateCode::Absent
                                    },
                                    parent_slot: (*include_markers).then(|| *slot - 1),
                                    blockhash: (*include_markers).then(|| hash_b58(0x62)),
                                    chain_relation: (!*include_markers).then_some(
                                        SlotChainRelation::JumpsOver { next_root: s0 + 4 },
                                    ),
                                    markers_base64: None,
                                },
                            },
                        ),
                        Operation::GetArchiveBlock { slot, .. } if *slot == s0 => {
                            let prev = budget_failures_srv.fetch_add(1, Ordering::Relaxed);
                            if prev < 2 {
                                Response::error(
                                    &req,
                                    source_identity(),
                                    BridgeErrorCode::BudgetExceeded,
                                    "native block read budget exceeded",
                                )
                            } else {
                                Response::ok(
                                    &req,
                                    source_identity(),
                                    ResponseData::GetArchiveBlock {
                                        block: env0.clone(),
                                    },
                                )
                            }
                        }
                        other => panic!("unexpected op {other:?}"),
                    };
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("chunk must seal after transient BudgetExceeded retries");

    assert_eq!(summary.chunks_sealed, 1);
    assert_eq!(summary.blocks_sealed, 1);
    assert_eq!(summary.skips_sealed, 3);
    assert_eq!(budget_failures.load(Ordering::Relaxed), 3);

    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

#[tokio::test]
async fn canary_auto_graduation_preserves_live_chunk_catalog_when_no_cleanup_or_verify_set() {
    use crate::drain::{AutoGraduateOptions, GRADUATED_MARKER_FILE, SUCCESSOR_FILE};
    use blockzilla_finalized_chunks::{
        ChunkCatalogBinding, ChunkCatalogWriter, EpochHandoffSuccessor, TailBlockhash,
    };

    let root = tempfile::Builder::new()
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let bridge_sock = root.path().join("bridge.sock");
    let output_dir = root.path().join("finalized-chunks");
    let catalog_path = root.path().join("chunk_catalog.sqlite");

    let epoch = 1u64;
    let first_slot = SLOTS_PER_EPOCH;
    let last_slot = 2 * SLOTS_PER_EPOCH - 1;
    let first_block = ArchiveBlockPayloadV1 {
        slot: first_slot,
        parent_slot: first_slot - 1,
        blockhash: [0x41; 32],
        previous_blockhash: [0x40; 32],
        block_time: Some(1_700_000_000),
        block_height: Some(10),
        consensus_block_id: [0x42; 32],
        markers: vec![],
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 1,
            hash: [0x41; 32],
            tx_count: 0,
            signature_count: 0,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 1,
        }],
        transactions: vec![],
    };
    let last_block = ArchiveBlockPayloadV1 {
        slot: last_slot,
        parent_slot: first_slot,
        blockhash: [0x51; 32],
        previous_blockhash: [0x41; 32],
        block_time: Some(1_700_000_100),
        block_height: Some(11),
        consensus_block_id: [0x52; 32],
        markers: vec![],
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 1,
            hash: [0x51; 32],
            tx_count: 0,
            signature_count: 0,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 1,
        }],
        transactions: vec![],
    };
    let enc_first = blockzilla_finalized_chunks::encode_archive_payload(&first_block, 1).unwrap();
    let enc_last = blockzilla_finalized_chunks::encode_archive_payload(&last_block, 1).unwrap();

    {
        let mut writer = ChunkCatalogWriter::open_or_create(
            &catalog_path,
            ChunkCatalogBinding {
                version: 1,
                generation: "gen-canary-grad".into(),
                prefix: "finalized-chunks/canary".into(),
            },
        )
        .unwrap();
        let mut cursor = first_slot;
        while cursor <= last_slot {
            let chunk_end = blockzilla_finalized_chunks::chunk_window_end(cursor, 4096).unwrap();
            let mut builder = blockzilla_finalized_chunks::ChunkBuilder::create_default(
                &output_dir,
                cursor,
                chunk_end,
            )
            .unwrap();
            if cursor == first_slot {
                builder.set_previous_tail(vec![TailBlockhash {
                    slot: first_slot - 1,
                    blockhash: bs58::encode([0x40; 32]).into_string(),
                }]);
            }
            for s in cursor..=chunk_end {
                if s == first_slot {
                    builder.add_block(&enc_first).unwrap();
                } else if s == last_slot {
                    builder.add_block(&enc_last).unwrap();
                } else {
                    builder.add_skip(s).unwrap();
                }
            }
            let sealed = builder.finish().unwrap();
            let bundles_path = sealed
                .dir
                .join(blockzilla_finalized_chunks::CHUNK_BUNDLES_FILE)
                .canonicalize()
                .unwrap();
            writer
                .register_chunk(
                    &sealed.manifest,
                    &sealed.index_bytes,
                    ChunkStorageMode::Local,
                    bundles_path.to_str().unwrap(),
                    None,
                )
                .unwrap();
            cursor = chunk_end + 1;
        }
    }

    let epoch2_start = 2 * SLOTS_PER_EPOCH;
    let successor = EpochHandoffSuccessor {
        slot: epoch2_start,
        parent_slot: last_slot,
        blockhash: bs58::encode([0x61; 32]).into_string(),
        previous_blockhash: bs58::encode([0x51; 32]).into_string(),
    };
    let successor_path = output_dir
        .join(format!("epoch-{epoch}"))
        .join(SUCCESSOR_FILE);
    std::fs::write(&successor_path, serde_json::to_vec_pretty(&successor).unwrap()).unwrap();

    let r2_server = MockR2Server::start("blockzilla-canary-grad-test");
    let publish_r2 = r2_server.settings("compact-v2-canary/bz2");

    let (bridge_stop, bridge_handle) = spawn_mock_live_bridge_at_tip(
        &bridge_sock,
        epoch2_start,
        HashMap::new(),
        epoch2_start + 1,
    );

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock.clone(),
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: None,
        once: true,
        poll_interval: Duration::from_millis(25),
        r2: None,
        catalog: Some(CatalogOptions {
            path: catalog_path.clone(),
            generation: "gen-canary-grad".into(),
            prefix: "finalized-chunks/canary".into(),
        }),
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: Some(AutoGraduateOptions {
            publish_r2,
            staging_dir: root.path().join("staging"),
            zstd_level: 1,
            handoff_command: None,
            verify_catalog_json: None,
            cleanup_r2_chunks: false,
            cleanup_local_chunks: false,
            retry_interval: Duration::from_millis(25),
        }),
        shutdown: None,
    })
    .await
    .expect("canary auto-graduation");

    assert_eq!(summary.epochs_graduated, vec![epoch]);
    assert!(
        output_dir
            .join(format!("epoch-{epoch}"))
            .join(GRADUATED_MARKER_FILE)
            .is_file()
    );
    // Canary graduation published GETBLOCK-EPOCH-READY.json to the canary R2 prefix...
    assert!(
        r2_server
            .objects
            .lock()
            .unwrap()
            .contains_key("compact-v2-canary/bz2/epoch-1/GETBLOCK-EPOCH-READY.json")
    );
    // ...AND MUST leave live `chunk_catalog.sqlite` rows untouched!
    let lookup_after = ChunkCatalogReader::lookup(
        &catalog_path.canonicalize().unwrap(),
        "gen-canary-grad",
        "finalized-chunks/canary",
        first_slot,
    )
    .unwrap();
    assert!(
        matches!(lookup_after, Some(ChunkCatalogLookup::ProducedBlock { .. })),
        "canary auto-graduation must preserve live chunk catalog entries"
    );

    bridge_stop.store(true, Ordering::Relaxed);
    bridge_handle.join().unwrap();
}


#[test]
fn is_blockstore_gap_error_matches_unavailable_pruned_and_incomplete() {
    use blockzilla_account_bridge_protocol::{BridgeError, BridgeErrorCode};
    use blockzilla_account_client::Error as BridgeClientError;

    let unavail: anyhow::Error = anyhow::Error::new(BridgeClientError::Remote(BridgeError::new(
        BridgeErrorCode::BlockUnavailable,
        "requested parent blockhash is unavailable",
    )))
    .context("inspect non-root slot 477044994");
    assert!(crate::drain::is_blockstore_gap_error(&unavail));

    let pruned = anyhow::anyhow!("slot 100 was already pruned from validator Blockstore before sealing");
    assert!(crate::drain::is_blockstore_gap_error(&pruned));

    let incomplete = anyhow::anyhow!("slot 100 is rooted but incomplete in validator Blockstore");
    assert!(crate::drain::is_blockstore_gap_error(&incomplete));

    let budget: anyhow::Error = anyhow::Error::new(BridgeClientError::Remote(BridgeError::new(
        BridgeErrorCode::BudgetExceeded,
        "native block read budget exceeded",
    )));
    assert!(!crate::drain::is_blockstore_gap_error(&budget));

    let unrelated = anyhow::anyhow!("connection refused");
    assert!(!crate::drain::is_blockstore_gap_error(&unrelated));
}

#[tokio::test]
async fn drain_seals_abandoned_fork_and_hole_when_carrier_is_absent_or_non_root_with_empty_markers() {
    let dir = tempfile::tempdir().unwrap();
    let bridge_sock = dir.path().join("accounts.sock");
    let output_dir = dir.path().join("chunks");

    let s0 = SLOTS_PER_EPOCH + 100;
    let s1 = s0 + 1;
    let _s2 = s0 + 2;
    let s3 = s0 + 3;
    let parent_bh = [0x10; 32];
    let bh0 = [0x21; 32];
    let bh3 = [0x22; 32];
    let envelopes: HashMap<u64, ArchiveBlockEnvelope> = HashMap::from([
        (s0, make_envelope(s0, s0 - 1, bh0, parent_bh, [0x31; 64], parent_bh)),
        (s3, make_envelope(s3, s0, bh3, bh0, [0x32; 64], bh0)),
    ]);

    let listener = UnixListener::bind(&bridge_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let req = read_request(&mut stream).unwrap();
                    let data = match &req.operation {
                        Operation::GetLedgerStatus => ResponseData::GetLedgerStatus {
                            status: LedgerStatus {
                                lowest_slot: s0,
                                lowest_cleanup_slot: s0 - 10,
                                max_root: s3 + 8,
                                highest_slot: Some(s3 + 8),
                            },
                        },
                        Operation::GetSlotStates {
                            start_slot,
                            end_slot,
                        } => {
                            let states = (*start_slot..=*end_slot)
                                .map(|slot| {
                                    if slot == s0 || slot == s3 {
                                        SlotStateCode::RootedFull
                                    } else if slot == s1 {
                                        // Non-root fork slot whose carrier (s1 + 8) is absent (skipped),
                                        // matching mainnet slot 477547275 -> carrier 477547283!
                                        SlotStateCode::NonRoot
                                    } else {
                                        SlotStateCode::Absent
                                    }
                                })
                                .collect();
                            ResponseData::GetSlotStates {
                                states: SlotStates {
                                    start_slot: *start_slot,
                                    end_slot: *end_slot,
                                    states,
                                },
                            }
                        }
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } => {
                            if *include_markers {
                                // Simulate buggy Agave InspectSlot returning Some(vec![]) on Absent/NonRoot carrier!
                                ResponseData::InspectSlot {
                                    inspection: SlotInspection {
                                        slot: *slot,
                                        state: if *slot == s1 + 8 {
                                            SlotStateCode::Absent
                                        } else {
                                            SlotStateCode::NonRoot
                                        },
                                        parent_slot: None,
                                        blockhash: None,
                                        chain_relation: None,
                                        markers_base64: Some(vec![]),
                                    },
                                }
                            } else {
                                ResponseData::InspectSlot {
                                    inspection: SlotInspection {
                                        slot: *slot,
                                        state: if *slot == s1 {
                                            SlotStateCode::NonRoot
                                        } else {
                                            SlotStateCode::Absent
                                        },
                                        parent_slot: None,
                                        blockhash: None,
                                        chain_relation: Some(SlotChainRelation::JumpsOver {
                                            next_root: s3,
                                        }),
                                        markers_base64: None,
                                    },
                                }
                            }
                        }
                        Operation::GetArchiveBlock { slot, .. } => ResponseData::GetArchiveBlock {
                            block: envelopes.get(slot).cloned().expect("block envelope"),
                        },
                        other => panic!("unexpected op {other:?}"),
                    };
                    let resp = Response::ok(&req, source_identity(), data);
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock,
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("drain should fall back to parent jump when carrier is absent/non-root");

    assert_eq!(summary.chunks_sealed, 1);
    assert_eq!(summary.blocks_sealed, 2);
    assert_eq!(summary.skips_sealed, 1);
    assert_eq!(summary.forks_sealed, 1);

    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

#[test]
fn pending_graduation_skips_epochs_with_gap_failure_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let epoch_dir = dir.path().join("epoch-1104");
    std::fs::create_dir_all(&epoch_dir).unwrap();
    std::fs::write(epoch_dir.join("successor.json"), b"{}").unwrap();
    let receipt_path = epoch_dir.join("gap-000477042688-000477359999.failed.json");
    std::fs::write(&receipt_path, b"{}").unwrap();

    assert!(crate::drain::epoch_has_gap_failure_receipt(&epoch_dir));
    assert!(crate::drain::pending_graduation_epochs(dir.path()).unwrap().is_empty());

    std::fs::remove_file(&receipt_path).unwrap();
    assert!(!crate::drain::epoch_has_gap_failure_receipt(&epoch_dir));
    let pending = crate::drain::pending_graduation_epochs(dir.path()).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, 1104);
}

#[test]
fn recovery_ignores_stale_terminal_status_until_requested_range_matches() {
    let stale = HistoricalRecoveryStatus {
        phase: HistoricalRecoveryPhase::Incomplete,
        recovery_ledger_path: "/tmp/rec".into(),
        preserved_snapshot_slot: Some(100),
        requested_start_slot: Some(100),
        requested_end_slot: Some(200),
        ..HistoricalRecoveryStatus::default()
    };
    assert!(!crate::recovery::status_matches_requested_range(&stale, 300, 400));

    let matched = HistoricalRecoveryStatus {
        phase: HistoricalRecoveryPhase::Running,
        requested_start_slot: Some(300),
        requested_end_slot: Some(400),
        ..stale
    };
    assert!(crate::recovery::status_matches_requested_range(&matched, 300, 400));
}

#[tokio::test]
async fn direct_shred_archive_replay_runs_without_admin_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let shred_dir = dir.path().join("shred-ring");
    let output_dir = dir.path().join("chunks");
    std::fs::create_dir_all(&shred_dir).unwrap();

    let s0 = SLOTS_PER_EPOCH + 100;
    let s3 = s0 + 3;
    let script_path = dir.path().join("fake-replay.sh");
    // Build a valid canonical chunk inside fake-replay.sh? No — simpler: have fake-replay
    // verify env vars were exported properly; if no chunks are written, recovery reports
    // direct shred-archive replay error without needing admin_ledger.
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\ntest \"$BLOCKZILLA_SHRED_ARCHIVE_DIR\" = \"{}\"\ntest \"$BLOCKZILLA_GAP_START_SLOT\" = \"{}\"\ntest \"$BLOCKZILLA_GAP_END_SLOT\" = \"{}\"\n",
            shred_dir.display(),
            s0,
            s3
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let outcome = crate::recovery::recover_restart_gap(
        s0,
        s3,
        output_dir.clone(),
        4,
        1,
        None,
        None,
        false,
        GapRecoveryConfig {
            admin_ledger_dir: None,
            replay_command: Some(script_path.display().to_string()),
            shred_archive_dir: Some(shred_dir),
            ..GapRecoveryConfig::default()
        },
    )
    .await;

    match outcome {
        crate::recovery::GapRecoveryOutcome::FailedWithFallback { receipt, .. } => {
            assert!(
                receipt.reason.contains("direct shred-archive replay"),
                "unexpected failure reason: {}",
                receipt.reason
            );
        }
        other => panic!("expected direct shred-archive replay attempt, got {other:?}"),
    }
}

fn make_skip_footer_marker(skipped_slot: u64) -> Vec<u8> {
    let mut certificates = vec![0u8]; // finalization = None
    certificates.push(1u8); // skip_reward = Some
    certificates.extend_from_slice(&skipped_slot.to_le_bytes());
    certificates.extend(std::iter::repeat_n(0x42u8, 96)); // compressed BLS sig
    certificates.push(2u8); // ShortU16 bitmap len = 2
    certificates.extend_from_slice(&[0xaa, 0xbb]);
    certificates.push(0u8); // notar_reward = None

    let user_agent = b"agave/4.4.2";
    let mut payload = vec![1u8]; // PAYLOAD_VERSION = 1
    payload.extend_from_slice(&[0xab; 32]); // bank_hash
    payload.extend_from_slice(&1_797_229_920_000_000_000u64.to_le_bytes());
    payload.push(user_agent.len() as u8);
    payload.extend_from_slice(user_agent);
    payload.extend_from_slice(&certificates);

    let mut out = Vec::new();
    out.extend_from_slice(&1u16.to_le_bytes()); // MARKER_VERSION = 1
    out.push(0u8); // VARIANT_FOOTER = 0
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

fn make_envelope_with_markers(
    slot: u64,
    parent_slot: u64,
    blockhash: [u8; 32],
    previous_blockhash: [u8; 32],
    tx_sig: [u8; 64],
    recent_bh: [u8; 32],
    markers: Vec<Vec<u8>>,
) -> ArchiveBlockEnvelope {
    let payload = ArchiveBlockPayloadV1 {
        slot,
        parent_slot,
        blockhash,
        previous_blockhash,
        block_time: Some(1_700_000_000 + slot as i64),
        block_height: Some(slot - SLOTS_PER_EPOCH + 100),
        consensus_block_id: [0x99; 32],
        markers,
        rewards_proto: vec![],
        entries: vec![ArchiveEntry {
            num_hashes: 5,
            hash: blockhash,
            tx_count: 1,
            signature_count: 1,
        }],
        shredding: vec![ArchiveShredGroup {
            entry_end_idx: 1,
            shred_end_idx: 2,
        }],
        transactions: vec![ArchiveTransaction {
            wire_bytes: build_legacy_tx(tx_sig, &[[0x11; 32], [0x22; 32]], recent_bh),
            status_proto: vec![],
        }],
    };
    let raw = payload.encode().unwrap();
    let sha = hex::encode(Sha256::digest(&raw));
    let compressed = zstd::bulk::compress(&raw, 1).unwrap();
    ArchiveBlockEnvelope {
        slot,
        parent_slot,
        blockhash: encode_base58(&blockhash, &mut []),
        previous_blockhash: encode_base58(&previous_blockhash, &mut []),
        consensus_block_id: encode_base58(&[0x99; 32], &mut []),
        payload_uncompressed_len: raw.len() as u32,
        payload_sha256: sha,
        payload_zstd_base64: STANDARD.encode(compressed),
    }
}

#[tokio::test]
async fn drain_falls_back_to_get_archive_block_when_carrier_inspect_slot_exceeds_budget() {
    use blockzilla_account_bridge_protocol::BridgeErrorCode;
    use std::sync::atomic::AtomicUsize;

    let dir = tempfile::tempdir().unwrap();
    let bridge_sock = dir.path().join("accounts.sock");
    let output_dir = dir.path().join("chunks");

    let s0 = SLOTS_PER_EPOCH + 100;
    let s1 = s0 + 1; // Absent hole -> carrier s1 + 8
    let s2 = s0 + 2; // NonRoot fork -> carrier s2 + 8
    let s3 = s0 + 3; // RootedFull
    let c1 = s1 + 8;
    let c2 = s2 + 8;

    let parent_bh = [0x10; 32];
    let bh0 = [0x21; 32];
    let bh3 = [0x22; 32];
    let bh_c1 = [0x23; 32];
    let bh_c2 = [0x24; 32];

    let envelopes: HashMap<u64, ArchiveBlockEnvelope> = HashMap::from([
        (s0, make_envelope(s0, s0 - 1, bh0, parent_bh, [0x31; 64], parent_bh)),
        (s3, make_envelope(s3, s0, bh3, bh0, [0x32; 64], bh0)),
        (
            c1,
            make_envelope_with_markers(
                c1,
                c1 - 1,
                bh_c1,
                bh3,
                [0x33; 64],
                bh3,
                vec![make_skip_footer_marker(s1)],
            ),
        ),
        (
            c2,
            make_envelope_with_markers(
                c2,
                c2 - 1,
                bh_c2,
                bh_c1,
                [0x34; 64],
                bh_c1,
                vec![make_skip_footer_marker(s2)],
            ),
        ),
    ]);

    let carrier_archive_reads = Arc::new(AtomicUsize::new(0));
    let carrier_archive_reads_srv = Arc::clone(&carrier_archive_reads);

    let listener = UnixListener::bind(&bridge_sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let handle = thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let req = read_request(&mut stream).unwrap();
                    let resp = match &req.operation {
                        Operation::GetLedgerStatus => Response::ok(
                            &req,
                            source_identity(),
                            ResponseData::GetLedgerStatus {
                                status: LedgerStatus {
                                    lowest_slot: s0 - 1,
                                    lowest_cleanup_slot: 0,
                                    max_root: c2 + 4,
                                    highest_slot: Some(c2 + 4),
                                },
                            },
                        ),
                        Operation::GetSlotStates {
                            start_slot,
                            end_slot,
                        } => Response::ok(
                            &req,
                            source_identity(),
                            ResponseData::GetSlotStates {
                                states: SlotStates {
                                    start_slot: *start_slot,
                                    end_slot: *end_slot,
                                    states: vec![
                                        SlotStateCode::RootedFull,
                                        SlotStateCode::Absent,
                                        SlotStateCode::NonRoot,
                                        SlotStateCode::RootedFull,
                                    ],
                                },
                            },
                        ),
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } if *include_markers && (*slot == c1 || *slot == c2) => Response::error(
                            &req,
                            source_identity(),
                            BridgeErrorCode::BudgetExceeded,
                            "native block read budget exceeded",
                        ),
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } if !*include_markers && (*slot == c1 || *slot == c2) => Response::ok(
                            &req,
                            source_identity(),
                            ResponseData::InspectSlot {
                                inspection: SlotInspection {
                                    slot: *slot,
                                    state: SlotStateCode::RootedFull,
                                    parent_slot: Some(*slot - 1),
                                    blockhash: Some(hash_b58(0x61)),
                                    chain_relation: None,
                                    markers_base64: None,
                                },
                            },
                        ),
                        Operation::InspectSlot {
                            slot,
                            include_markers,
                        } if !*include_markers && *slot == s2 => Response::ok(
                            &req,
                            source_identity(),
                            ResponseData::InspectSlot {
                                inspection: SlotInspection {
                                    slot: *slot,
                                    state: SlotStateCode::NonRoot,
                                    parent_slot: Some(s0),
                                    blockhash: None,
                                    chain_relation: Some(SlotChainRelation::JumpsOver {
                                        next_root: s3,
                                    }),
                                    markers_base64: None,
                                },
                            },
                        ),
                        Operation::GetArchiveBlock { slot, .. } => {
                            if *slot == c1 || *slot == c2 {
                                carrier_archive_reads_srv.fetch_add(1, Ordering::Relaxed);
                            }
                            Response::ok(
                                &req,
                                source_identity(),
                                ResponseData::GetArchiveBlock {
                                    block: envelopes.get(slot).cloned().expect("block envelope"),
                                },
                            )
                        }
                        other => panic!("unexpected op {other:?}"),
                    };
                    write_response(&mut stream, &resp).unwrap();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let summary = run_drain(DrainConfig {
        native_socket: bridge_sock,
        source: source_identity(),
        source_json_path: None,
        client_timeout: Duration::from_secs(5),
        output_dir: output_dir.clone(),
        chunk_slots: 4,
        zstd_level: 1,
        start_slot: Some(s0),
        once: true,
        poll_interval: Duration::from_millis(20),
        r2: None,
        catalog: None,
        evict_local_payloads: false,
        purge: None,
        gap_recovery: GapRecoveryConfig::default(),
        stall_alert_after: None,
        stall_repeat_interval: Duration::from_secs(60),
        min_free_disk_gib: 0,
        slot_pace: Duration::ZERO,
        snapshot_safety_margin: 0,
        auto_graduate: None,
        shutdown: None,
    })
    .await
    .expect("drain should fall back to get_archive_block for large carrier markers");

    assert_eq!(summary.chunks_sealed, 1);
    assert_eq!(summary.blocks_sealed, 2);
    assert_eq!(summary.skips_sealed, 1);
    assert_eq!(summary.forks_sealed, 1);
    assert_eq!(carrier_archive_reads.load(Ordering::Relaxed), 2);

    stop.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}
