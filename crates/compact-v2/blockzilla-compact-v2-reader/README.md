# Compact V2 / Canonical V3 reader

Read local or HTTP Compact V2 and 4-frame Canonical Compact V3 archives through
bounded byte sources and the shared Blockzilla model. The reader validates
selected source bindings, wire profiles, dictionary references, lockstep V3
manifest/index/meta flags, and requested coverage.

Use `archive::CompactV2Archive` for ordered model scans. Lower-level readers,
cursors, Frame-0 index readers (`ArchiveReader::read_v3_frame0`), and
projections are available for exact wire access. Absent metadata must not be
reported as known-empty data. Filters must preserve incomplete coverage instead
of silently treating it as a non-match.

Shared Solana wire codecs are in `blockzilla-solana-wire`; retained PoH wire
profiles are local to this crate. Small examples live at the repository's
`examples/`.

## Throughput for indexers

The reader must never be the slowest stage of an indexer. To get this:

1. Request only the facts that you use. `ScanRequest::all()` reads one
   signature per transaction and resolves every required signer. Use
   `ScanRequest::token_balances_only()` for token exports,
   `with_required_signer(key)` for one wallet, and
   `with_instruction_programs_for(programs)` with
   `with_selected_primary_signatures()` for program calls. A request without
   instruction data can use the parallel scan.
2. Use `CompactV2Archive::scan_ordered_parallel` or
   `scan_ordered_parallel_map`. The pipeline reads, decompresses and projects
   blocks on worker threads and delivers them in exact block order.
3. Keep the ordered thread small. The sink of `scan_ordered_parallel` runs on
   one thread. Put per-block work, such as filtering and encoding output, in
   the `map` function of `scan_ordered_parallel_map`: it runs on the workers,
   and `consume` only receives the results in order. Buffer output and write
   it once per block (`BufWriter`), not once per row.
4. Give the input enough parallel reads. A NAS array needs several concurrent
   reads (`PinnedLocalRangeSource::with_read_concurrency`). A high-latency
   object store needs more bytes in flight (`NetworkInputConfig`).
5. Read the receipt. `CompactV2ParallelScanReceipt::limiting_stage()` reports
   the stage that limited the scan: input, decode and projection, or the
   ordered consumer (your sink or `consume`). The receipt also has the time
   of each stage. The examples print it with `--stats`.

For example, the token dump example reads 1,000 epoch-200 blocks (676,169
transactions, 222,326 rows) from a local copy in 0.15 s with 8 workers. The
first version, with a sequential scan and one write per row, took 1.6-2.1 s.

## Zero-cache HTTPS firehose

With the `http` feature enabled, `firehose::stream_epoch_firehose` streams a
Compact V2 epoch directly over HTTPS with zero local disk cache. It downloads
and validates `archive-v2-blocks.index` in memory using the reader's index
validator, opens long-lived ETag-pinned `HttpRangeStream` segments over
`archive-v2-blocks.zstd` with straggler work-stealing and tail hedging, runs
your per-block projector across worker threads (`FirehoseBorrowedBlock` ->
`FirehoseProjectedBlock<T>`), and delivers results in strict global ascending
slot order.

`firehose::run_epoch_firehose` wraps `stream_epoch_firehose` with
`project_block_summary` for verified per-block counts. `FirehoseConfig`
supports custom epoch URLs, `first_block` and `max_blocks` bounds, and optional
`HttpRequestSigner` credentials (such as `S3SigV4Signer`) for private buckets.
See `examples/epoch_firehose.rs` for a minimal custom projector:

```sh
RUSTFLAGS="-C target-cpu=native" cargo run --release -p blockzilla-compact-v2-reader \
  --features http --example epoch_firehose -- 800 50
```

## Canonical Compact V3 & selective frame decoding

Canonical Compact V3 (`COMPACT_HOT_PAYLOAD`, `V3-LocalIdx v2`, see
[`docs/canonical-archive-v3-spec.md`](../../../docs/canonical-archive-v3-spec.md))
packs every hot block into 4 concatenated Zstd frames:

| Frame | Contents | Typical Share |
| --- | --- | ---: |
| **Frame 0** | `BZV3` v2 header, exact 3-axis filter (`block_pubkey_ids`, `block_program_ids`, `block_mints`), `slot_stored_lens` | ~2% |
| **Frame 1** | Ledger (`tx_flags`, 32-tx `row_restarts`, messages, `block_rewards`) | ~38% |
| **Frame 2** | State deltas (ALT, SOL balance delta, token balance delta) | ~18% |
| **Frame 3** | Execution trace (`inner_instructions` + `logs`) | ~42% |

Reader capabilities for streaming and indexing optimization:

- **Zero-tx-decode block filtering:** `ArchiveReader::read_v3_frame0(row_number)`
  decompresses only Frame 0 (~2% of block bytes) to inspect `block_pubkey_ids`,
  `block_program_ids`, `block_mints`, and `slot_stored_lens`.
- **Selective firehose decode (`FirehoseDecodeLevel`):**
  - `FirehoseDecodeLevel::Full` — Frames 0–3 (full block + CPI + logs).
  - `FirehoseDecodeLevel::State` — Frames 0–2 (skips Frame 3 trace, ~41% less Zstd decode).
  - `FirehoseDecodeLevel::Ledger` — Frames 0–1 (skips Frames 2–3, ~60% less Zstd decode).
  - `FirehoseDecodeLevel::Block` — Frame 0 + Frame 1 row headers only.
- **CLI streaming:** `blockzilla stream --decode full|state|ledger|block` exercises
  the selective firehose path directly.
- **Reusable scratch:** `V3DecodeScratch` is retained across blocks inside
  `BlockIterator`, `BorrowedBlockStream`, `OrderedParallelWorker`, and firehose
  workers, and `BorrowedDecodedBlockPayload::CompactV3` keeps
  `uses_owned_fallback() == false`.
