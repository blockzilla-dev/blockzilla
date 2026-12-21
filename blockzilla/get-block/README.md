# Blockzilla getBlock

Serve Compact V2 and 4-frame Canonical Compact V3 (`COMPACT_HOT_PAYLOAD`) blocks
from retained native frames or immutable archives. The Worker adapter and native
resolver share the format code. The resolver service is under `resolver/`.

On 4-frame Canonical V3 blocks:
- `GET /block/:slot.bin` uses a **Ledger-only fast path** (decompressing only
  Frame 0 + Frame 1, skipping ~60% Frames 2–3) and constructs `FullAccessData`
  directly in O(1) from Frame 0's deduplicated reference tables without scanning
  transaction messages, metadata, or logs.
- `HotBlockData` auto-detects `BZV3` Frame 0 and decodes all 4 concatenated
  Zstd frames via a reusable `ruzstd` scratch buffer when full JSON RPC output
  is requested.

| Component | Source | Purpose |
| --- | --- | --- |
| getBlock Worker | [`src/worker.rs`](src/worker.rs) | Serve recent and archived blocks through the public API. |
| Native resolver | [`resolver/`](resolver/) | Resolve block-local data and read retained native blocks. |
| Provider range reader | [`provider-reader/`](provider-reader/) | Stream checked archive byte ranges from the storage provider. |
| Client WASM decoder | [`client/`](client/) | Zero-dependency JS/TS + SIMD128 WASM decoder for `GET /block/:slot.bin`. |

These product services belong to Blockzilla. Account-specific deployment
settings, monitoring and infrastructure experiments belong outside this
repository.

```sh
cargo run --manifest-path blockzilla/get-block/resolver/Cargo.toml -- --help
cargo run -p blockzilla-get-block --bin build-slot-index -- --help
cargo run -p blockzilla-get-block --bin build-slot-resolution -- --help
```

Keep exact source, blockhash, commitment and frame identity checks. An expired
processed frame must not be replaced by reconstructed archive data. Missing,
incomplete and corrupt data are distinct outcomes. The native account/ledger
bridge is an independent API in the Agave fork.

Use `wrangler.example.toml` as the starting point for a Worker deployment. Set
your own account, storage and endpoint values in a separate deployment config.
See [`BUILD_PERFORMANCE.md`](BUILD_PERFORMANCE.md) for the exact release build
flags (`+simd128`, LTO, feature gating), R2 Smart Placement settings, and
staged parity-checked rollout workflow.
