# Blockzilla RPC Race (`/race/`)

Live demo: [https://stream.blockzilla.dev/race/](https://stream.blockzilla.dev/race/)

Browser benchmark racing any Solana JSON-RPC endpoint against Blockzilla Compact V2 `.bin` + WebAssembly SIMD128 (`All` 5-test Full Report, `getBlock`, `getTransaction`, and `Batch`), with R2 run logging and shareable `1200×630` X/Twitter cards.

## Setup & Deploy

1. Copy `wrangler.example.jsonc` to `wrangler.jsonc` and fill in your Cloudflare routes/domains and R2 bucket name.
2. Place `get_block_client.wasm` (from the Blockzilla WASM client decoder, or download from `https://stream.blockzilla.dev/race/client/dist/get_block_client.wasm`) into `public/client/dist/get_block_client.wasm`.
3. Create the R2 bucket and deploy:
   ```bash
   npx wrangler r2 bucket create blockzilla-rpc-race
   npx wrangler deploy
   ```
