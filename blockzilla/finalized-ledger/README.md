# `blockzilla-finalized-ledger`

`blockzilla-finalized-ledger` drains finalized blocks from a running Agave
validator into immutable finalized chunks, publishes those chunks for current-epoch
`getBlock`, purges old Blockstore slots safely behind a tail, and compacts complete
epochs into Compact V2 without a full-epoch raw RocksDB ledger on NVMe.

It has no `solana-ledger` or `rocksdb` dependency.

## Commands

### 1. `drain-chunks`

Polls Agave's live native bridge Unix socket (`GetLedgerStatus`), waits until
`max_root >= chunk_end + 8` (Alpenglow skip/notarization footer distance), seals
each `epoch-N/chunk-<start>-<end>/` directory atomically, and optionally:

1. Uploads all 5 chunk files (`chunk.bundles.bin`, `chunk.index.bin`,
   `chunk.extras.zst`, `chunk.counts.zst`, and `chunk.manifest.json` last) to
   Cloudflare R2 with size, SHA-256 metadata, and ETag verification.
2. Registers the verified chunk in the shared SQLite catalog (`chunk_catalog.sqlite`)
   queried read-only by `get-block/resolver`.
3. Evicts local bulk payloads (`chunk.bundles.bin`, `chunk.extras.zst`,
   `chunk.counts.zst`) after R2 upload and catalog commit, keeping `chunk.index.bin`
   and `chunk.manifest.json`.
4. Sends `blockstorePurge` over `<ledger>/admin.rpc` behind `--purge-safety-tail`
   (minimum 300 slots, default 512 slots). Pair the validator with
   `--rocksdb-periodic-compaction-seconds 1800` so `TransactionStatus` SST files
   reclaim space promptly after each purge.

```sh
blockzilla-finalized-ledger drain-chunks \
  --native-socket /run/agave/native-bridge.sock \
  --source-json /etc/blockzilla/source.json \
  --output-dir /var/lib/blockzilla/finalized-chunks \
  --chunk-slots 4096 \
  --upload-r2 \
  --catalog-db /var/lib/blockzilla/chunk_catalog.sqlite \
  --catalog-generation mainnet-chunks-v1 \
  --evict-local-payloads \
  --purge-ledger /var/lib/agave/ledger \
  --purge-safety-tail 512 \
  --gap-fallback-policy wait-for-car
```

### Restart Gap Recovery, Fallbacks, and Telegram Alerts

When the validator restarts from a newer snapshot (`status.lowest_slot` jumps ahead
of the last sealed slot), `drain-chunks` starts live draining immediately at
`status.lowest_slot` and runs restart-gap recovery in a parallel background task:

1. Calls Agave's `admin.rpc` `startHistoricalRecovery(gap_start, gap_end)` and
   polls `historicalRecoveryStatus` (requires `--historical-recovery-ledger` on
   `agave-validator` and `--admin-ledger` or `--purge-ledger` on `drain-chunks`).
2. If Agave recovers the full gap chain and `--replay-command` is set, runs the
   replay command with `BLOCKZILLA_GAP_START_SLOT`, `BLOCKZILLA_GAP_END_SLOT`,
   `BLOCKZILLA_RECOVERY_LEDGER_DIR`, `BLOCKZILLA_PRESERVED_SNAPSHOT_SLOT`,
   `BLOCKZILLA_OUTPUT_DIR`, and `BLOCKZILLA_CHUNK_SLOTS`, then verifies and
   publishes the canonical chunks.
3. If local rebuild does not complete for any reason, `drain-chunks` treats the
   gap as a failure:
   - Logs an `ERROR` line.
   - Writes an atomic failure receipt to
     `<output-dir>/epoch-<N>/gap-<start>-<end>.failed.json`.
   - Sends a Telegram alert when `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are
     set (bot token redacted on error logs; Telegram errors never stop draining).
   - Runs the configured `--gap-fallback-policy`:
     - `wait-for-car` (default): leaves the gap unsealed so `compact-epoch` fails
       closed until canonical CAR fills it.
     - `rpc-get-block` (with `--fallback-rpc-url <URL>`): backfills temporary
       `getBlock` chunks from RPC `getBlock` tagged
       `degraded_source = "rpc_only_no_alpenglow"`. Because RPC `getBlock` lacks
       PoH, shredding, Alpenglow `consensus_block_id`, and `block_markers`,
       `compact-epoch` refuses degraded RPC-only chunks until CAR replaces them.

### Disk-Space, Performance, Crash-Consistency, and Outage Hardening

- **Deterministic epoch chunk grid**: chunk windows snap to canonical epoch-relative
  boundaries (`epoch_start + k * chunk_slots`). After a mid-chunk restart, only
  the first partial chunk is shorter, and every subsequent chunk aligns across
  all producers and CAR backfill shards.
- **Low-disk-space guard (`--min-free-disk-gib`, default `100`, `0` disables)**:
  uses POSIX `statvfs` before sealing each chunk and before `compact-epoch` /
  `publish-epoch`. In continuous `drain-chunks`, falling below the floor pauses
  sealing, sends a rate-limited `🚨 Blockzilla LOW DISK SPACE` Telegram alert,
  and resumes with `✅` when space recovers — preventing `ENOSPC` crashes on
  hosts shared with `agave-validator`.
- **Startup crash recovery**: sweeps leftover `.chunk-tmp-*` and
  `.graduate-epoch-*` temp directories from SIGKILL/OOM crashes, and finishes
  publishing (idempotent R2 upload + SQLite catalog commit + optional payload
  eviction) any locally sealed chunk not yet registered in `chunk_catalog.sqlite`
  before advancing `next_slot`.
- **Bounded R2 memory & multipart hygiene**: uploads use 32 MiB zero-copy `Bytes`
  parts and issue best-effort `AbortMultipartUpload` on failure. In continuous
  mode, transient R2 upload failures retry with exponential backoff up to 30s
  while the stall watchdog alerts Telegram if the outage persists.
- **SQLite persistent WAL**: `chunk_catalog.sqlite` sets `PRAGMA journal_mode=WAL`,
  `PRAGMA busy_timeout=5000`, `PRAGMA wal_autocheckpoint=1000`, and
  `SQLITE_FCNTL_PERSIST_WAL` so `-wal` and `-shm` stay on disk across clean
  writer restarts for read-only resolvers.
- **Co-located I/O pacing**: optional `--slot-pace-ms <MS>` adds a per-block
  delay during bridge reads to keep NVMe/CPU gentle during backlog catchup.
- **Multi-day / multi-week outage bounds**: `--max-local-recovery-slots`
  (default `432000`, 1 epoch) and `--max-rpc-fallback-slots` (default `16384`)
  fast-fail huge outages directly to `wait_for_car`, writing one durable
  `gap-<start>-<end>.failed.json` receipt into every missed `epoch-N/`
  directory while sending one concise Telegram summary alert.

### Catchup Stall Watchdog, Mid-Run Restarts, and Fatal Alerts

In continuous mode (`drain-chunks` without `--once`):

- **Mid-run validator restarts**: if `agave-validator` restarts while
  `drain-chunks` is running, `drain-chunks` reloads `--source-json` when the
  `instance_id` changes (strictly requiring identical `genesis_hash` and
  `node_identity`), detects `next_slot < status.lowest_slot` in-loop, immediately
  resumes live sealing at `status.lowest_slot`, and launches parallel gap
  recovery + failure receipts + Telegram alerts for the skipped range.
- **Catchup / drain stall watchdog**: if `--native-socket` stays unreachable,
  R2 uploads stay failing, or `max_root` stops advancing for `--stall-alert-secs`
  (default `600` seconds; `0` disables), `drain-chunks` sends a
  `🚨 Blockzilla catchup/drain STALLED` Telegram alert (repeating every
  `--stall-repeat-secs`, default `1800`s) and sends
  `✅ Blockzilla catchup/drain RECOVERED` once progress resumes.
- **Fatal error alerts**: fatal `drain-chunks`, `compact-epoch`, and
  `publish-epoch` errors send a `🚨` Telegram alert before exiting non-zero.

### 2. `compact-epoch`

Compacts a complete epoch from local finalized chunks (`--source-dir`) or by
streaming directly over HTTPS from Cloudflare R2 (`--from-r2`, constant memory,
zero raw-ledger disk staging) into the 13 Compact V2 epoch files and optional
`GETBLOCK-EPOCH-COVERAGE.json`.

```sh
blockzilla-finalized-ledger compact-epoch \
  --epoch 900 \
  --from-r2 \
  --output-dir /var/lib/blockzilla/epochs/epoch-900 \
  --zstd-level 3 \
  --successor-json /var/lib/blockzilla/epoch-900-successor.json
```

### 3. `publish-epoch` (and opt-in `--auto-graduate-epochs`)

End-to-end epoch graduation pipeline:
1. Checks `--min-free-disk-gib` on `--staging-dir`.
2. Extracts the successor anchor automatically from chunk 0 of `epoch + 1` (or reads `--successor-json`).
3. Compacts the epoch into a temporary `.graduate-epoch-N-*` staging directory (auto-removed on both success and failure).
4. Uploads all 13 Compact V2 files + `GETBLOCK-EPOCH-READY.json` to `--publish-r2-prefix` with HEAD length, SHA-256, and ETag verification, then immediately frees the staging directory.
5. Runs optional `--handoff-command` and verifies optional `--verify-catalog-json` contains `epoch`.
6. Only after upload + handoff + admission verification succeed: removes `epoch` from `--catalog-db` (with WAL truncate), deletes R2 chunk objects under `<chunk_prefix>/epoch-N/` if `--cleanup-r2-chunks` is set, and removes local `epoch-N/` if `--cleanup-local-chunks-dir` is set.

Passing `--auto-graduate-epochs --graduate-r2-prefix <PREFIX>` to `drain-chunks`
triggers this pipeline automatically in the background whenever the first
produced block of `epoch + 1` seals (disabled by default).

Environment variables for R2 mode match `hivezilla-ledger-archive`:
`R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_ENDPOINT` (or `R2_S3_ENDPOINT`),
`R2_BUCKET`, `R2_PREFIX`, and `R2_REGION` (`auto`).
