# Blockzilla Archival RPC Worker & Resolvers

Unified Rust/WASM Cloudflare Worker serving `getBlock`, canonical `(slot, txIndex)` `getTransaction`, `getTransactionStatus`, and `getTransactionsForAddress` over Compact V2 archives, paired with two optional native backend resolvers.

## Architecture

```text
                      ┌─────────────────────────────────────────┐
Client (REST / RPC) ─▶│  Cloudflare Worker (blockzilla/get-block)│
                      └──────┬───────────────┬──────────────┬───┘
                             │               │              │
                  R2 / S3    │     Private   │    Private   │
                range reads  │     HTTP      │    HTTP      │
                             ▼               ▼              ▼
                 ┌──────────────────┐ ┌────────────┐ ┌──────────────────┐
                 │ Compact V2       │ │ Block      │ │ Tx & Address     │
                 │ Archive (R2/S3)  │ │ Resolver   │ │ Resolver         │
                 │ blocks, indexes, │ │ (resolver/)│ │ (../tx-server/)  │
                 │ registries       │ │ hot frames │ │ txid, blockhash, │
                 └──────────────────┘ │ & lookups  │ │ address & PDAs   │
                                      └────────────┘ └──────────────────┘
```

- **Hot path stays at the edge:** `getBlock`, single `getTransaction(slot, txIndex)`, and batch `getTransactions` decode Compact V2 directly inside the Worker (WASM SIMD128) with immutable Cloudflare edge caching.
- **Block resolver ([`resolver/`](resolver/)):** Optional private service (`blockzilla-resolution-service`) for low-latency block-local dictionary resolution and retained recent/finalized frames.
- **Transaction & address resolver ([`../tx-server/`](../tx-server/)):** Optional private service (`blockzilla-get-transaction`, configured via `BZ_TX_INDEX_ORIGIN_URL`) backing sRFC #19 `txid → (slot, txIndex)` lookups, `recentBlockhash` expiry checks, and wallet/PDA address history (`BZAX02` + `BZPD01`).

## Components

| Component | Path | Role |
| --- | --- | --- |
| Unified Worker | [`src/worker.rs`](src/worker.rs), [`src/worker/unified_rpc.rs`](src/worker/unified_rpc.rs) | Edge HTTP + JSON-RPC 2.0 router, WASM Compact V2 block & single-tx decoder |
| Block resolver | [`resolver/`](resolver/) | Private dictionary resolver and retained native frame reader |
| Provider range reader | [`provider-reader/`](provider-reader/) | Checked archive byte-range streaming from storage providers |
| Tx & address resolver | [`../tx-server/`](../tx-server/) | Full-history `txid`, signature, blockhash, and address/PDA index server |

## Endpoints

### Blocks & transactions (native in Worker)

| Method & Route | Description |
| --- | --- |
| `GET /v1/block/:slot[.json\|.bin]` | Full block in JSON or Compact V2 binary (`.bin` for client-side WASM decode; `/block/:slot` alias supported) |
| `GET /v1/block/:slot/:txIndex[.json]` | Single transaction by canonical `(slot, txIndex)` locator (`encoding=json\|base64`) |
| `GET /v1/tx/:slot/:txIndex` · `GET /v1/tx/:slot.:txIndex` | Canonical single-transaction aliases |
| `POST /v1/txs` | Batch transaction fetch by canonical `(slot, txIndex)` locators |

### Index & address routes (edge-cached, backed by `tx-server`)

| Method & Route | Description |
| --- | --- |
| `GET /v1/tx-status/:txid[.json\|.bin]` | Resolve sRFC #19 32-byte `txid` to `(slot, txIndex)` occurrences (`?recentBlockhash=&includeSignature=true`) |
| `POST /v1/tx-statuses` | Batch `txid` status lookup |
| `GET /v1/address/:pubkey/txs[.bin\|.json]` | Paginated wallet transaction history (supports PDA merge and cursor pagination) |
| `GET /v1/address/:pubkey/related` | Related PDAs / token accounts for a wallet |
| `GET /v1/blockhash/:blockhash` | Blockhash status and expiry check |
| `GET /v1/recent-blockhashes[.bin\|.json]` | Active recent blockhash ring |
| `GET /v1/signature/:txid` · `GET /v1/txid/:signature` | Zero-decompression `txid` ↔ primary signature lookup |

### JSON-RPC 2.0 (`POST /`)

Supports `getBlock`, `getTransaction` (strict `(slot, txIndex)` locator), `getTransactions`, `getTransactionStatus`, `getTransactionStatuses`, `getTransactionsForAddress`, `getBlockTransactions`, `getBlockhashStatus`, `getSignature`, `getSignatures`, and `getTxId` / `getMessageHash`.

## Build & Run

### 1. Build the Cloudflare Worker

```sh
cd blockzilla/get-block
RUSTFLAGS="-C target-feature=+simd128" \
  worker-build --release . --no-default-features --features worker
```

Copy [`wrangler.example.toml`](wrangler.example.toml) to a local deployment config and set your own Cloudflare account, R2 bucket, KV namespace, and optional `BZ_TX_INDEX_ORIGIN_URL` / `BZ_TX_INDEX_ORIGIN_TOKEN`.

See [`BUILD_PERFORMANCE.md`](BUILD_PERFORMANCE.md) for LTO/SIMD build flags, R2 Smart Placement settings, and zero-downtime rollout checks.

### 2. Build the native block resolver & index helpers

```sh
# Block resolver (run behind a private transport)
RUSTFLAGS="-C target-cpu=native" cargo build --release \
  --manifest-path blockzilla/get-block/resolver/Cargo.toml

# Optional dense slot index / precomputed resolution builders
cargo run -p blockzilla-get-block --bin build-slot-index -- --help
cargo run -p blockzilla-get-block --bin build-slot-resolution -- --help
```

### 3. Run the transaction & address resolver

See [`../tx-server/README.md`](../tx-server/README.md) for indexing (`BZTX02`, `BZAX02`, `BZPD01`, `BZBH01`) and serving `blockzilla-get-transaction`.

## Invariants

- Preserve exact source, blockhash, commitment, and frame identity checks; never substitute reconstructed archive data for an expired processed frame.
- Missing, incomplete, and corrupt data are distinct outcomes.
- Keep account-specific Wrangler configs, secrets, and monitoring outside this repository.
