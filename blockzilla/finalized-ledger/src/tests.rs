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
            telegram: TelegramConfig {
                bot_token: secret_token.into(),
                chat_id: "-100999".into(),
                api_base_url: tg_server.url.clone(),
            },
        },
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
            telegram: TelegramConfig {
                bot_token: "123:TESTTOKEN".into(),
                chat_id: "-100123".into(),
                api_base_url: tg_server.url.clone(),
            },
        },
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
