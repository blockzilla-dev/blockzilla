# Building & Deploying `blockzilla-get-block` for Maximum Speed

This guide documents the exact compiler flags, Cargo profiles, feature flags, Wrangler settings, and verification steps used to build and deploy `blockzilla-get-block` for minimum Cloudflare Workers V8 `cpuTimeMs` and lowest end-to-end latency.

> **Why optimize for speed (`opt-level = 3`) over size (`"s"` / `"z"`)?**  
> Paid Cloudflare Workers allow up to **10 MiB** compressed WASM, while `blockzilla-get-block` compiles to **`~865 KiB` gzipped** (`~2.6 MiB` raw) with **9–12 ms** startup time. Per-request CPU (`cpuTimeMs`) is the real hot-path cost and latency lever — never trade away speed for size here.

---

## 1. Exact Fast Worker Build Command

Run from `blockzilla/get-block/`:

```bash
cd blockzilla/get-block

RUSTFLAGS="-C target-feature=+simd128" \
  worker-build --release . --no-default-features --features worker
```

*(If your workstation uses a disk-guard `RUSTC_WRAPPER` and has < 20 GiB free, prepend `RUSTC_WRAPPER=""`.)*

### What each flag does

| Flag / Setting | Why it matters |
| :--- | :--- |
| `RUSTFLAGS="-C target-feature=+simd128"` | Enables **WASM SIMD128** (supported universally in Cloudflare Workers V8). Activates the 12B→16B `v128` Base64 encoder in `src/worker/fast_base64.rs` and unlocks LLVM auto-vectorization in JSON escaping, `five8` Base58, and `ruzstd`. **Do not omit this** — Rust does not enable `simd128` by default on `wasm32-unknown-unknown`. |
| `worker-build --release` (`>= 0.8.3`) | Compiles with the workspace `[profile.release]` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`), runs `wasm-bindgen`, optimizes the `.wasm` with Binaryen `wasm-opt`, and bundles `build/index.js` + `build/index_bg.wasm` with `esbuild`. |
| `--no-default-features --features worker` | Excludes CLI-only dependencies (`clap`, `anyhow`, native C `zstd`) while enabling the exact Worker runtime (`worker`, `ruzstd`, `base64`, `five8`, `itoa`). (`ed25519-dalek` is no longer linked into the Worker after patching the two historical TowerSync votes in V2 epochs `935` and `947`.) |

### Expected output

```text
build/index.js       ~33 KiB
build/index_bg.wasm  ~2.5–2.6 MiB raw (~860–865 KiB gzipped)
Worker Startup Time:  9–12 ms
```

---

## 2. Cargo Profile & Feature Hygiene (Do Not Regress)

Keep these settings intact in workspace `Cargo.toml` and `blockzilla/get-block/Cargo.toml`:

```toml
# Workspace Cargo.toml
[profile.release]
opt-level = 3          # Maximize throughput (never "s" or "z")
lto = "fat"            # Cross-crate inlining across primitives/compact/archive-v2/worker
codegen-units = 1      # Full LLVM optimization visibility across the whole crate graph
panic = "abort"        # Removes unwinding tables and shrinks WASM
strip = true

[profile.release.package.blockzilla-get-block]
strip = "debuginfo"    # Strips DWARF while keeping symbols needed by wasm-bindgen
```

### Dependency feature rules for the Worker crate

In `blockzilla/get-block/Cargo.toml`:

- Keep `default-features = false, features = ["known-program-logs"]` on:
  - `blockzilla-archive-v2`
  - `blockzilla-compact`
  - `blockzilla-program-logs`
  - *(This keeps the full stored `LogEvent` wire grammar while completely excluding `prost`, `memmap2`, `blockzilla-registry`, and `blockzilla-log-parser` from the WASM binary.)*
- Keep `ruzstd` on `default-features = false, features = ["std"]` (skips unused `twox-hash` XXHash64 hashing on every decompressed byte, +4.6% faster decompression).
- Do NOT reintroduce `ed25519-dalek` or `curve25519-dalek` into `blockzilla-get-block`: all mainnet V2 (`0..=1121`) and Definitive V3 epochs store `VoteTowerSync*` strictly in canonical wire form (the two historical non-canonical mainnet votes in epochs `935` and `947` were patched verbatim to `UnknownVote`), so the Worker renders exact wire bytes with zero signature verification.
- Avoid `worker::Router` (`matchit`) and `worker::Url` (`url`/`idna`/`icu_*`) so fat LTO strips them from the WASM binary.
- Keep `five8` (SIMD-friendly Base58) and `itoa` (fast integer formatting) — never reintroduce `bs58` or `data-encoding` in hot paths.

### Code-level invariants already built in

When editing `src/worker.rs`, `src/worker/block_base64.rs`, or `blockzilla-archive-v2::wire_decode`:

1. **Zero-alloc wire decoding (`wire_decode::{MessageScratch, MetaScratch}`):** Reuse scratch buffers across all transactions in a block instead of allocating per-tx `Vec`s.
2. **Reusable `ruzstd::decoding::FrameDecoder` (`REUSABLE_ZSTD_DECODER`):** Kept in a `thread_local!` for blocks `<= 2 MiB` so warm isolates avoid re-allocating zstd decode tables/ringbuffers (while preventing multi-MB epoch-boundary reward blocks from pinning isolate RAM).
3. **Direct streaming JSON & Base64 (`JsonByteWriter` + `fast_base64`):** Write directly into the streaming chunk buffer with `JSON_STREAM_CHUNK_HEADROOM` and `LOG_MESSAGES_BYTES_LIMIT = 10_000` upper-bound guard (zero extra pass on the >99.95% of txs under 10 KB logs, exact unescaped fallback when near 10 KB).
4. **O(K) range coalescing (`range_resolver`):** Monotonic-deque DP coalescing for `registry.bin` / table range reads.

---

## 3. Wrangler Deployment Settings for Speed

### Avoid accidental non-SIMD rebuilds during `wrangler deploy`

If your Wrangler config includes `[build] command = "worker-build --release ..."`, make sure it **explicitly sets `RUSTFLAGS="-C target-feature=+simd128"`**, or pre-build with the command in Section 1 and omit `[build]` so Wrangler uploads your exact pre-built `build/index.js` + `build/index_bg.wasm`:

```jsonc
{
  "name": "blockzilla-get-block",
  "main": "build/index.js",
  "compatibility_date": "2026-11-21",
  "placement": { "mode": "smart" }, // Critical when using native R2 bindings!
  "limits": {
    "cpu_ms": 30000,
    "subrequests": 10000
  }
}
```

### Architecture & Storage Knobs (Biggest Latency Impact)

Once Worker CPU is down to `21–47 ms` (v18), **storage I/O RTT dominates total wall time**:

| Mode | Configuration | Expected Cold `getBlock` Latency | Notes |
| :--- | :--- | :--- | :--- |
| **Native R2 (fastest, zero external HTTP)** | `BZ_ARCHIVE_SOURCE = "r2"` + `[[r2_buckets]] binding = "BZ_ARCHIVE_BUCKET"` + `placement.mode = "smart"` + region-matched bucket (e.g. `WEUR`) | **`~50–150 ms`** cold (`< 25 ms` edge cache HIT) | Eliminates external S3 TLS/SigV4 RTT (`350–600 ms`). Only 7–8 serving files needed per epoch (skip `poh.wincode`, `shredding.wincode`, `registry.mphf`, `registry_counts.bin`). |
| **Dense O(1) Slot Index** | Build `slot-index.v1.bin` via `build-slot-index` and set `BZ_SLOT_INDEX = "dense"` | Shaves 2–3 sequential index binary-search R2 reads (~100–200 ms on cold epoch index) | Start with `"sparse"` for zero preprocessing; switch to `"dense"` for lowest cold-epoch latency. |
| **S3 + `bz-2` Resolver** | `BZ_ARCHIVE_SOURCE = "s3"` + `BZ_FOUNDATION_LOOKUP_URL` + `BZ_RESOLUTION` R2 mirror | **`~550–850 ms`** cold (`~350–600 ms` is remote S3 RTT) | Uses `blockzilla-resolution-service` for sub-ms (`0.2–1.1 ms`) pubkey/table resolution. |

---

## 4. Safe Zero-Downtime Production Rollout Checklist

Never run bare `wrangler deploy` on production without checking remote vars and SHA-256 parity:

```bash
# 1. Dry-run verify bundle size and bindings
wrangler versions upload --config wrangler.prod.jsonc --keep-vars --dry-run

# 2. Upload as a staged version (0% traffic; --keep-vars preserves all dashboard vars & secrets)
wrangler versions upload \
  --config wrangler.prod.jsonc \
  --keep-vars \
  --message "perf: ..."
```

Before promoting the uploaded Version ID to 100%:
1. **Verify all bindings** against the active version (0 missing, 0 changed `plain_text` / `secret_text` / R2 / KV / Analytics Engine bindings, matching `limits` and `compatibility_date`).
2. **Promote** (`wrangler versions deploy` or Cloudflare API `POST /deployments`), keeping the previous Version ID ready for 1-second rollback.
3. **Run SHA-256 parity smoke tests** across every era (Epoch 0 `may24`, legacy epoch, modern heavy 5 MB block with >10 KB logs, finalized ChunkBundle, and epoch-boundary reward block). Any single-byte mismatch → roll back immediately.
4. **Verify live V8 `cpuTimeMs`** in Cloudflare Workers Observability (`dataset: "cloudflare-workers"`, filter by `$workers.scriptVersion.id`).

---

## 5. Unified Worker Routes & Companion Native Services (`bz-2` Resolver & `tx-server`)

`blockzilla-get-block` is the single unified Rust/WASM Cloudflare Worker serving `archive.blockzilla.dev` (primary) plus `getblock.blockzilla.dev` and `gettransaction.blockzilla.dev` (backwards-compatible aliases):
- `GET /block/:slot[.json|.bin|.resolution]` and `GET /v1/block/:slot[.json|.bin]` — full block (`getBlock`, native WASM SIMD128).
- `GET /v1/block/:slot/:txIndex[.json]`, `GET /v1/tx/:slot/:txIndex`, `POST /v1/txs` — single & batched transaction fetch in both `encoding=json` and `encoding=base64` (100% native WASM, zero origin round-trips).
- `GET /v1/tx-status/:txid`, `POST /v1/tx-statuses`, `GET /v1/address/:pubkey/txs`, `GET /v1/blockhash/:bh`, `GET /v1/signature/:sig`, `POST /` JSON-RPC 2.0 — backed by `BZ_TX_INDEX_ORIGIN_URL` (`BZ_TX_INDEX_ORIGIN_TOKEN`) with Cloudflare Cache API immutable edge caching on finalized status hits.

Always compile native Linux binaries directly on the target host with `-C target-cpu=native` (enables AVX2 / AVX-512 / SHA-NI / BMI2 on the host CPU):

```bash
# blockzilla-resolution-service (on bz-2)
RUSTFLAGS="-C target-cpu=native" \
  cargo build --release --manifest-path blockzilla/get-block/resolver/Cargo.toml \
  --bin blockzilla-resolution-service

# blockzilla-get-transaction (on NAS / index host, now in this workspace at blockzilla/tx-server)
RUSTFLAGS="-C target-cpu=native" \
  cargo build --release -p tx-server --bin blockzilla-get-transaction
```

---

## 6. Local CPU Benchmarking & Flamegraphs

Before shipping any new Worker optimization, measure local CPU time and allocation regressions with `bench-get-block`:

```bash
# Run built-in Worker pipeline benchmarks
cargo run --release -p blockzilla-get-block --features "worker,cli" --bin bench-get-block -- --all

# Run full unit & parity test suite
cargo test -p blockzilla-primitives -p blockzilla-program-logs -p blockzilla-compact -p blockzilla-archive-v2 -p blockzilla-get-block
```
