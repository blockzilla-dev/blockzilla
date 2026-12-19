# Blockzilla Epoch Explorer (0-Worker Direct R2 Demo)

Live demo: [https://stream.blockzilla.dev/explorer/](https://stream.blockzilla.dev/explorer/)

Pure client-side Solana epoch heatmap and block/transaction explorer that reads Compact V2 archive files directly from public R2 (`r2.blockzilla.dev`) and decodes blocks in the browser via WebAssembly — zero backend RPC servers or Workers in the read path.

## Building the WASM decoders

1. Build the hot-block decoder from `wasm-hot/`:
   ```sh
   mkdir -p static/client/dist
   cargo build --manifest-path wasm-hot/Cargo.toml --release --target wasm32-unknown-unknown
   cp wasm-hot/target/wasm32-unknown-unknown/release/blockzilla_hot_block_wasm.wasm static/client/dist/hot_block_decoder.wasm
   ```
2. Place `get_block_client.wasm` (from the Blockzilla WASM client decoder, or download from `https://stream.blockzilla.dev/explorer/client/dist/get_block_client.wasm`) into `static/client/dist/get_block_client.wasm`.

## Development & deployment

```sh
npm install
npm run dev
```

To build and deploy to Cloudflare Workers:

```sh
cp wrangler.example.jsonc wrangler.jsonc
# Edit routes/domains in wrangler.jsonc
npm run build
npx wrangler deploy
```
