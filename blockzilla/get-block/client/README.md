# `@blockzilla/get-block-client`

Zero-dependency JavaScript/TypeScript + standalone `wasm32` (`+simd128`) client decoder for Blockzilla `GET /block/:slot.bin` (`BlockzillaGetBlockBundleV1`) and `GET /v1/block/:slot/:txIndex.bin` (`BZV3TX01`) across:

- **Compact V2** (`ArchiveV2HotBlockBlob` + `ArchiveV2BlockAccessBlob`)
- **Definitive V3 v4/v5** (`BZV3FRM1` + `BZV3RSV1` 4-frame stored frames)
- **Definitive V3 v6** (`BZV3FRM2` + `BZV3RSV2` 6-frame `[F0][F1a][F2][F1b][F3][C]` with Dedicated Consensus Frame `C`, `?votes=false`, `?rewards=false`, `?mode=no-votes|state|consensus`, and two-stage `F0 → F1a` account finder)

Instead of asking a Cloudflare Worker to decompress Zstd, reconstruct every transaction, and stream megabytes of JSON over the network (only for your app to `JSON.parse()` it again), this client downloads the compact binary bundle (~5–15× smaller on the wire) and decodes locally:

- **Node.js 22.15+:** Automatically uses native C `node:zlib` `zstdDecompressSync` (~3.5–4× faster than WASM Zstd) across **V2**, **V3 v4/v5 (`BZV3FRM1`)**, and **V3 v6 (`BZV3FRM2`)**, selectively decompressing only the frames needed by your mode (`full`, `state`, `ledger`, `excludeVotes`, `consensus`).
- **Browsers / Edge runtimes:** Falls back transparently to the bundled reusable `ruzstd` decoder inside the standalone WASM SIMD128 binary.
- **Definitive V3 v6 Partial Modes:** Pass `{ votes: false }` / `{ binMode: 'no-votes' }`, `{ rewards: false }`, `{ binMode: 'state' }`, or `{ binMode: 'consensus' }` to pull only the bytes you need from the Worker — or run `client.findV6MatchingTxs(slot, { account, includeVotes: false })` to scan `[F0][F1a]` without ever transferring or decompressing `F1b`, `F2`, `F3`, or `C`.
- **Skip `JSON.parse()`:** Inspect `.header()`, `.inspectFrame0()`, decode a single `.tx(i)` / `.getTransaction(slot, i)`, or run `.filterTxs({ programs, accounts, successfulOnly })` directly inside WASM so JS objects are allocated **only** for matching transactions.

## Quick Start

### 1. Drop-in `getBlock` replacement (with optional V3 v6 `?votes=false` / `?rewards=false`)

```js
import { createClient } from '@blockzilla/get-block-client';

const client = createClient({
  baseUrl: 'https://v3.blockzilla.dev',
  apiKey: process.env.BLOCKZILLA_API_KEY, // optional for public endpoints
});

const { block, timings } = await client.getBlock(475416098);
console.log(block.blockhash, block.transactions.length, timings);

// V3 v6 non-vote + no-rewards fast path (skips Frame C + vote/reward pubkeys on the wire)
const noVotes = await client.getBlock(475416098, { votes: false, rewards: false });
```

### 2. Two-stage `BZV3 v6` account finder (`F0 → F1a`, skips `F1b`/`F2`/`F3`/`C`)

```js
const match = await client.findV6MatchingTxs(475416098, {
  account: 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
  includeVotes: false,
  excludeFailed: true,
});
console.log(match.matched, match.txIndices, match.timings);
```

### 3. Single transaction (`BZV3TX01` flat Resolve Info)

```js
const { transaction, timings } = await client.getTransaction(475416098, 0, {
  encoding: 'json',
});
```

### 4. Reusable handle for lazy random access & in-WASM filtering

```js
const { handle } = await client.openBlock(475416098, { mode: 'state', votes: false });
try {
  const header = handle.header();       // instant
  const firstTx = handle.tx(0);         // decodes only tx 0
  const jupTxs = handle.filterTxs({
    programs: ['JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'],
    successfulOnly: true,
  });
} finally {
  handle.close();
}
```

### 5. Head-to-head V2 / V3 v5 / V3 v6 benchmark & SHA-256 parity CLI

```sh
# Compare any two or more Worker endpoints on identical slots (verifies SHA-256 parity vs .json)
node bench.mjs \
  --targets v2=https://archive.blockzilla.dev,v3=https://v3.blockzilla.dev \
  --slots 475416098,475416058 \
  --runs 5 \
  --parity
```

## Canonical V3 / No-Ed25519 Invariant

> **Important:** Neither the Cloudflare Worker nor the client WASM crate includes `ed25519-dalek`.
>
> `VoteTowerSync` and `VoteTowerSyncSwitch` instructions are reconstructed strictly in their canonical wire encoding (keeping the WASM bundle compact and decode fast). The only two historical non-canonical `TowerSync` votes in Solana mainnet (`epoch-935` slot `404249293` tx `778`, `epoch-947` slot `409125152` tx `14`) were patched verbatim into `UnknownVote` in both live NAS V2 and Foundation R2, so canonical reconstruction achieves 100% byte-exact signed wire parity across all V2 and Definitive V3 epochs (`0..=1121+`) without shipping Ed25519.

## Building & Testing

```sh
# Rebuild dist/get_block_client.wasm (requires rustup target add wasm32-unknown-unknown)
npm run build:wasm

# Run Rust unit tests
cargo test --manifest-path wasm/Cargo.toml

# Run Node SDK + WASM ABI tests
npm test
```
