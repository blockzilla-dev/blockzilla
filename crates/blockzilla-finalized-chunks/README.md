# Finalized ledger chunks

Immutable, slot-ordered chunks for an in-progress Solana epoch. Each chunk
packs rooted blocks as seekable `BlockzillaGetBlockBundleV1` frames so
`getBlock` can serve any sealed slot in the current epoch with one R2 byte-range
GET, while epoch-end compaction streams the chunks in one pass without keeping a
full epoch inside RocksDB.

## Chunk layout (`chunk-<start>-<end>/`)

| File | Purpose |
| --- | --- |
| `chunk.bundles.bin` | Concatenated `BlockzillaGetBlockBundleV1` frames for produced rooted blocks. |
| `chunk.index.bin` | Dense fixed-width slot table (`BZCHK01!`) mapping every slot in `[start..=end]` to a byte range + SHA-256 or a proven skip / abandoned fork. |
| `chunk.extras.zst` | zstd-compressed PoH and shredding sidecar records for epoch compaction. |
| `chunk.counts.zst` | zstd-compressed per-chunk registry-eligible pubkey counts so epoch compaction skips Pass 1 over block bodies. |
| `chunk.manifest.json` | Sealed manifest with boundary hashes, optional epoch-start ancestor tail, and file sizes/SHA-256s/ETags. |
