# `@blockzilla/get-block-client`

Zero-dependency JavaScript/TypeScript + standalone `wasm32` (`+simd128`) client decoder for Blockzilla `GET /block/:slot.bin` (`BlockzillaGetBlockBundleV1`) Compact V2 and 4-frame Canonical Compact V3 (`V3-LocalIdx v2`) blocks.

Instead of asking a Cloudflare Worker to decompress Zstd, reconstruct every transaction, and stream megabytes of JSON over the network (only for your app to `JSON.parse()` it again), this client downloads the compact binary bundle (~5–11x smaller on the wire) and decodes locally:

- **Node.js 22.15+:** Automatically uses native C `node:zlib` `zstdDecompressSync` (~3.5–4x faster than WASM Zstd) + SIMD128 WASM decoding.
- **Browsers / Edge runtimes:** Falls back transparently to the bundled reusable `ruzstd` decoder inside the ~185 KB gzipped WASM binary (with multi-frame V3 support).
- **4-Frame Canonical V3 selective decode:** On `BZV3` v2 blocks, open with `mode: 'ledger'` (skips ~60% Frames 2–3) or `mode: 'state'` (skips ~41% Frame 3 CPI/logs), or check `handle.frame0Contains(...)` against Frame 0's exact 3-axis filter (`pubkeys`, `programs`, `mints`) before decoding any transactions.
- **Skip `JSON.parse()`:** Inspect `.header()`, decode a single `.tx(i)`, or run `.filterTxs({ programs, accounts, successfulOnly })` directly inside WASM so JS objects are allocated **only** for matching transactions.

## Quick Start

### 1. Drop-in `getBlock` replacement

```js
import { createClient } from '@blockzilla/get-block-client';

const client = createClient({
  baseUrl: 'https://your-get-block-worker.example.com',
  apiKey: process.env.BLOCKZILLA_API_KEY, // optional for public endpoints
});

const { block, timings } = await client.getBlock(475416098);
console.log(block.blockhash, block.transactions.length, timings);
```

### 2. In-WASM filtering (no full-block `JSON.parse()`)

```js
const { header, transactions, timings } = await client.filterTransactions(475416098, {
  programs: ['JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'],
  successfulOnly: true,
  includeMeta: true,
  encoding: 'json',
});
```

### 3. Reusable handle for lazy random access

```js
const { handle } = await client.openBlock(475416098);
try {
  const header = handle.header();              // instant, decodes 0 transactions
  const firstTx = handle.tx(0);                // decodes only tx 0
  const rawRpcJson = handle.toRpcJson({        // exact Solana getBlock JSON
    rewards: true,
    rpcEnvelope: true,
  });
} finally {
  handle.close();
}
```

### 4. Offline decoding (from local `.bin` bytes)

```js
import { loadDecoder } from '@blockzilla/get-block-client';

const decoder = await loadDecoder();
const rpcJson = decoder.decodeBlockRpcJson(bundleBytes, {
  rewards: true,
  rpcEnvelope: true,
});
```

## Canonical V3 / No-Ed25519 Invariant

> **Important:** Neither the Cloudflare Worker nor the client WASM crate includes `ed25519-dalek`.
>
> `VoteTowerSync` and `VoteTowerSyncSwitch` instructions are reconstructed strictly in their canonical wire encoding (keeping the WASM bundle ~177 KB gzipped and decode fast). The only two historical non-canonical `TowerSync` votes in Solana mainnet (`epoch-935` slot `404249293` tx `778`, `epoch-947` slot `409125152` tx `14`) were patched verbatim into `UnknownVote` in both live NAS V2 and Foundation R2, so canonical reconstruction achieves 100% byte-exact signed wire parity across all V2 and Definitive V3 epochs (`0..=1121+`) without shipping Ed25519.

## Worker `.bin` Fast-Path Note

When serving cold `GET /block/:slot.bin` requests through a Cloudflare Worker backed by an R2 resolver, prefer `BZ_FOUNDATION_BINARY_RESOLVE_MODE = "ids"` over `"block"` so the Worker resolves only block-local IDs rather than uploading the entire compressed block payload to the resolver on cache misses.

## Building & Testing

```sh
# Rebuild dist/get_block_client.wasm (requires rustup target add wasm32-unknown-unknown)
npm run build:wasm

# Run Rust unit tests
cargo test --manifest-path wasm/Cargo.toml

# Run Node SDK + WASM ABI tests
npm test
```
