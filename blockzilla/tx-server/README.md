# Blockzilla Transaction & Address Resolver (`tx-server`)

High-throughput indexer and HTTP / JSON-RPC server (`blockzilla-get-transaction`) resolving sRFC #19 32-byte transaction IDs (`txid`), wallet & PDA address history, blockhash expiry, and signatures across full Solana history.

Designed to run either standalone or behind the unified Cloudflare Worker ([`../get-block/`](../get-block/) via `BZ_TX_INDEX_ORIGIN_URL`).

## Crate Layout

| Crate | Purpose |
| --- | --- |
| [`crates/tx-locator-wire`](../../crates/tx-locator-wire) | Canonical `(slot, txIndex)` bit-packed locators, wincode responses, `BZAX02` wire encoding |
| [`crates/tx-index`](../../crates/tx-index) | On-disk indexes: `BZTX02` (`txid`), `BZAX02` (per-epoch address), `BZPD01` (wallet→PDA), `BZBH01` (blockhash), `BZLV01` (live tail WAL) |
| [`crates/tx-id-map`](../../crates/tx-id-map) | Parallel Compact V2 / NAS indexers recomputing `BLAKE3("solana-tx-message-v1" \|\| message)` and address postings |
| [`crates/tx-resolver`](../../crates/tx-resolver) | Local Compact V2 and remote `getBlock` single-transaction resolver & JSON/base64 renderer |
| [`blockzilla/tx-server`](.) | Axum HTTP / JSON-RPC server and CLI (`blockzilla-get-transaction`) |

## Index Formats

| Format | Key → Value | Used By |
| --- | --- | --- |
| `BZTX02` | 32B `txid` (BLAKE3 or SHA-256) → `(slot, txIndex, sigOrdinal)` (preserves legacy duplicates) | `getTransactionStatus`, `getSignature`, `locate` |
| `BZAX02` | Per-epoch account pubkey → delta/LEB128 `(slot, txIndex)` postings | `getTransactionsForAddress` |
| `BZPD01` | Global wallet pubkey → associated token accounts / PDAs | `getTransactionsForAddress` (PDA merge), `/related` |
| `BZBH01` | Blockhash → landed slot & exact skipped-slot expiry window | `getBlockhashStatus`, `recentBlockhash` checks |
| `BZLV01` | Durable live-tail WAL for unarchived tip-of-chain slots | Real-time tip ingestion (`POST /v1/ingest`) |

## Build

```sh
RUSTFLAGS="-C target-cpu=native" \
  cargo build --release -p tx-server --bin blockzilla-get-transaction
```

## Indexing

```sh
# 1. Build per-epoch txid spills from a Compact V2 archive, then finalize into BZTX02
blockzilla-get-transaction index-nas \
  --archive-root /data/compact-v2 \
  --epochs 0..=900 \
  --mode full-msg-index \
  --output-dir /data/bztx02 \
  --spill-dir /data/tmp/bztx02-spill

blockzilla-get-transaction finalize-full-msg-index \
  --dir /data/bztx02 \
  --spill-dir /data/tmp/bztx02-spill

# 2. Build per-epoch BZAX02 address indexes
blockzilla-get-transaction index-address-epochs \
  --archive-root /data/compact-v2 \
  --epochs 0..=900 \
  --output-root /data/bzax02 \
  --spill-dir /data/tmp/bzax02-spill

# 3. Merge per-epoch wallet->PDA maps into one global BZPD01 catalog (optional)
blockzilla-get-transaction merge-pdas \
  --pda-epochs-root /data/wallet-pda-epochs \
  --output-dir /data/bzpd01 \
  --spill-dir /data/tmp/bzpd01-spill

# 4. Build global BZBH01 blockhash index
blockzilla-get-transaction index-blockhashes \
  --archive-root /data/compact-v2 \
  --out /data/bzbh01/blockhashes.bzbh01
```

Run `blockzilla-get-transaction <subcommand> --help` for tuning flags (threads, FD limits, live tailing, duplicate auditing).

## Serving

```sh
blockzilla-get-transaction serve \
  --listen 127.0.0.1:8795 \
  --archive-root /data/compact-v2 \
  --full-msg-index /data/bztx02 \
  --address-epochs-dir /data/bzax02 \
  --pda-index /data/bzpd01 \
  --blockhash-index /data/bzbh01/blockhashes.bzbh01 \
  --read-only \
  --auth-token-file /etc/blockzilla/tx-server.token
```

- `--full-msg-index` and `--address-epochs-dir` are repeatable (e.g. a frozen historical base plus a rolling recent delta).
- `--read-only` disables write/admin routes (`/v1/ingest`, `/v1/flush`, `/v1/compact`).
- `--auth-token-file` enforces Bearer auth on all routes except `/healthz`.

## HTTP & JSON-RPC Routes

| Route | Description |
| --- | --- |
| `GET /healthz` · `GET /v1/stats` | Health check and mounted index statistics |
| `GET /v1/tx-status/:txid` · `POST /v1/tx-statuses` | Resolve `txid` to canonical `(slot, txIndex)` occurrences |
| `GET /v1/tx/:slot/:txIndex` · `POST /v1/txs` | Fetch single or batched transactions (`json` / `base64`) |
| `GET /v1/address/:pubkey/txs[.bin\|.json]` | Paginated address + optional PDA history (wincode binary or JSON) |
| `GET /v1/address/:pubkey/related` | Related PDAs / token accounts from `BZPD01` |
| `GET /v1/block/:slot/txs` | Account-filtered transactions within a single slot |
| `GET /v1/blockhash/:blockhash` · `GET /v1/recent-blockhashes[.bin\|.json]` | Blockhash status and active recent-blockhash ring |
| `GET /v1/signature/:txid` · `POST /v1/signatures` · `GET /v1/txid/:signature` | Zero-decompression `txid` ↔ signature resolution |
| `POST /` | JSON-RPC 2.0 endpoint (`getTransaction`, `getTransactions`, `getTransactionStatus`, `getTransactionsForAddress`, `getBlockhashStatus`, `getSignature`, `getTxId`) |

## Tests

```sh
cargo test -p tx-locator-wire -p tx-index -p tx-id-map -p tx-resolver -p tx-server
```
