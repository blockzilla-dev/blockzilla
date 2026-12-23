# Blockzilla Definitive V3 (`BZV3 v5`) Binary Format & Wire Specification

> **Document Role:** Single authoritative, byte-for-byte specification for the **Definitive V3 on-disk archive format** (Part I, Sections 1–5) and **ephemeral serving wire formats** (Part II, Section 6).
> **Format Version:** Definitive V3 (`BZSLOF3!` + `BZV3 v5` split-Frame-1 `[F0][F1a][F1b][F2][F3]` + `BZF003` + `BZBHR001` + `BZVHR002` + `BZKIDX1!` v3 + `generation.json` `schema_version = 3`).
> **Version-5 Uniqueness Rule (`B1`/`F1`/`D3`/`W6`):** Format version `5` denotes **strictly** the 5-Zstd-frame split-Frame-1 layout with Frame 1a fee/CU metadata (`[F0 v5][F1a][F1b][F2 v5][F3 v5]`, `generation.json.encoder_rules = "v5-f1a-fee-g1-g3-g4"`). Commit `d21386d43` (PR #124) had an older version-5 layout with a single unsplit Frame 1, and an intermediate `2026-12-22 16:46` working tree had 3-byte headers in Frame 1a; neither was published. Delete or reconvert any trial epoch produced by an earlier build, and deploy readers built from the final split layout. Every reader reading Frame 1 (native readers, firehose, Worker, and WASM client) refuses a version-5 block whose first Zstd frame inside `f1_len` consumes the entire `f1_len`, and full decoders also refuse pre-`F3` split blocks via strict `F1a`↔`F1b` fee/CU validation. (Frame-0-only scanners cannot inspect Frame 1; `generation.json.encoder_rules` identifies the definitive encoder ruleset.)
> **Reference Implementation:** [`blockzilla-archive-v2`](../crates/compact-v2/blockzilla-archive-v2/src/), [`blockzilla-compact`](../crates/compact-v2/blockzilla-compact/src/), [`blockzilla-registry`](../crates/compact-v2/blockzilla-registry/src/registry.rs).

---

## Table of Contents

- [Part I — On-Disk Archive Format](#part-i--on-disk-archive-format)
  - [1. Conventions & Wire Primitives](#1-conventions--wire-primitives)
  - [2. Epoch Directory Layout (R2 vs `bz-2` vs NAS)](#2-epoch-directory-layout-r2-vs-bz-2-vs-nas)
  - [3. Zero-Storage Derived Fields (Recomputation Formulas)](#3-zero-storage-derived-fields-recomputation-formulas)
  - [4. Index, Registry & Archival Sidecar Files](#4-index-registry--archival-sidecar-files)
  - [5. Block Store (`blocks-NNN.zstd` / `blocks.zstd`) & `BZV3 v5` Frames](#5-block-store-blocks-nnnzstd--blockszstd--bzv3-v5-frames)
- [Part II — Ephemeral Serving Wire Formats (Never Stored on Disk)](#part-ii--ephemeral-serving-wire-formats-never-stored-on-disk)
  - [6. Serving Wire Formats (`BZV3FRM1`, `BZV3RSV1`, `BZV3TX01`, `BZV3RES1`)](#6-serving-wire-formats-bzv3frm1-bzv3rsv1-bzv3tx01-bzv3res1)
- [Part III — Integrity, Historical Repairs & Empirical Estimates](#part-iii--integrity-historical-repairs--empirical-estimates)
  - [7. Integrity Model, Validation Invariants & Historical Repairs](#7-integrity-model-validation-invariants--historical-repairs)
  - [8. Projected Storage & Sample Benchmark Summary](#8-projected-storage--sample-benchmark-summary)
- [Appendix A — `SystemProgramLog` & `ProgramLog` Wire/Render Tables (`W3`)](#appendix-a--systemprogramlog--programlog-wirerender-tables-w3)

---

# Part I — On-Disk Archive Format

## 1. Conventions & Wire Primitives

All fixed-width binary headers and tables (`BZSLOF3!`, `BZBHR001`, `BZVHR002`, `BZF003`, `BZKIDX1!`, `BZPOH001`, `BZSHR001`, `BZCARR01`, and Section 6 serving headers) use **little-endian** fixed-width integers. All bit-range notations in this document are **inclusive** (`bits lo..=hi`). Every reserved byte and unrecognized non-advisory flag bit MUST be `0x00` on write and rejected on read (fail-closed).

### 1.1 Variable-Length Integers (Strict Minimal LEB128)
Inside compressed block frames (`F0`–`F3`), Wincode-framed sidecars (`poh.wincode`, `shredding.wincode`, `BZRMO001`), `registry_counts.bin`, and Wincode serving envelopes (`BlockzillaGetBlockBundleV1`), multi-byte integers (`u16`, `u32`, `u64`, `i32`, `i64`) use **Wincode LEB128** — NOT fixed-width little-endian — unless a table explicitly states `LE` fixed bytes (for example `Frame 0.tx_count: u32 LE`).

- **Unsigned `varint u16` / `u32` / `u64`:** Base-128 unsigned LEB128 (7 payload bits per byte, MSB `0x80` = continuation). **Strict minimal rule:** multi-byte encodings MUST NOT terminate with a `0x00` final byte, and bit shifts MUST NOT overflow the target width (max 3 bytes for `u16` with byte 2 $\le \text{0x03}$, 5 bytes for `u32` with byte 4 $\le \text{0x0f}$, 10 bytes for `u64` with byte 9 $\le \text{0x01}$). Readers MUST reject non-minimal encodings on Canonical V3 v5 streams. *(Legacy V2 source compatibility decoders intentionally tolerate historical padded LEB128 only when ingesting V2 sources.)*
- **Signed `zigzag i32` / `i64`:** ZigZag-mapped to unsigned and encoded as strict minimal LEB128:
  - Encode (`i64`): `z = ((v << 1) ^ (v >> 63)) as u64`
  - Decode (`i64`): `v = ((z >> 1) as i64) ^ -((z & 1) as i64)`
  - Encode (`i32`): `z = ((v << 1) ^ (v >> 31)) as u32`
  - Decode (`i32`): `v = ((z >> 1) as i32) ^ -((z & 1) as i32)`
- **Wincode Composite Rules:**
  - `u8` / `bool`: 1 byte (`bool`: `0x00` = `false`, `0x01` = `true`; any other byte rejected).
  - `[u8; N]`: `N` literal bytes (no length prefix).
  - `Option<T>`: `0x00` = `None`; `0x01` followed by `T` = `Some(T)` (so `Option<u64>` is `0x00` or `0x01 + varint u64`).
  - `Vec<T>` / `[u8]` / `String`: `len: varint u32` (element count for `Vec<T>`, UTF-8 byte length for `String`, validated UTF-8) followed by `len` elements/bytes.
  - Structs: fields concatenated in declaration order with zero padding.
  - Enums: `discriminant: varint u32` (unless explicitly annotated `u8` tag, as on `CompactTransactionError`, `CompactInstructionError`, and `BlockzillaGetBlockBlobEncoding`) followed by the variant's fields in order.

### 1.2 Core Composite Primitives
- **`CompactPubkey`:** Encoded WITHOUT a separate tag byte using `0` as the raw sentinel:
  - `id: varint u32` where `id >= 1` $\Rightarrow$ `CompactPubkey::Id(id)` (1-based index into Frame 0's local pubkey table inside Frames 1–3, or into `registry.bin` at the epoch level).
  - `id == 0` followed immediately by `[u8; 32]` $\Rightarrow$ `CompactPubkey::Raw(bytes)`. **Forbidden in all frames (`F0`, `F1a`, `F1b`, `F2`, `F3`) of `BZV3 v5`**; every v5 pubkey lives in `registry.bin` and is referenced by local ID.
- **`OwnedCompactRecentBlockhash`:**
  - `0x00` followed by `id: zigzag i32` $\Rightarrow$ `Id(id)` (signed index into `blockhash_registry.bin`).
  - `0x01` followed by `[u8; 32]` $\Rightarrow$ `Nonce(bytes)` (raw durable-nonce or out-of-window blockhash).
- **Zstd Frames:** Standard RFC 8878 dictionary-free Zstd frames. Canonical V3 permits **only** Zstd levels `-1` (fast-decode mirror), `3` (fast archival), and **`6`** (canonical archival default); all main readers, the Worker, and the verifier reject any other level. Every Zstd frame (`F0`, `F1a`, `F1b`, `F2`, `F3`) MUST set `Frame_Content_Size` in its Zstd header. Per-frame Zstd content checksums are **not** written by default (integrity is sealed via PoH verification + full-epoch SHA-256 in `generation.json` + `I4` cross-file digests + Frame 0 `slot`), though native libzstd and `ruzstd` in Worker/WASM verify any frame checksum that happens to be present.

---

## 2. Epoch Directory Layout (R2 vs `bz-2` vs NAS)

Definitive V3 separates cold block serving (**R2**: 6–7 logical objects + R2-scoped `generation.json`, counting all `blocks-NNN.zstd` shards as one logical store and excluding optional `frame0.zstd`), low-latency resolution (**`bz-2`**: 5–6 small files), and complete archival proofs (**NAS**: 9–10 logical data objects + NAS `generation.json`, plus `genesis.bin` on epoch `0` and optional `frame0.zstd` / `car-slot-meta.v1.bin`):

| File | Magic / Encoding | Typical Size (`ep100`–`ep1100`) | R2 | `bz-2` | NAS | Purpose |
| :--- | :--- | ---: | :-: | :-: | :-: | :--- |
| **`blocks-000.zstd ..`** *(or `blocks.zstd`)* | `[F0 v5][F1a][F1b][F2 v5][F3 v5][raw_sigs]` | `7.5–107 GiB` (`≤ 4 GiB` shards) | ✅ | ❌ | ✅ | Produced blocks only (0 skipped slots) + trailing uncompressed 64 B Ed25519 signatures. Shards stay strictly `≤ 4,294,967,295 B` (`< 5 GiB` R2 single-PUT limit). |
| **`slot_offsets.bin`** | `BZSLOF3!` (`128 B` + `slots × 32 B`) | `13.18 MiB` | ✅ | ✅ | ✅ | O(1) dense slot index + epoch header + cross-file `build_id` & registry SHA-256 prefixes. |
| **`registry.bin`** | Raw `N × 32 B` pubkeys | `150 MiB – 1.14 GiB` | ✅ | ✅ | ✅ | Epoch pubkey dictionary (`id` → byte offset `(id - 1) << 5`). |
| **`blockhash_registry.bin`** | `BZBHR001` (`32 B` + `(tail + blocks) × 32 B`) | `≤ 13,833,632 B` (`13.19 MiB`)¹ | ✅ | ✅ | ✅ | Contiguous predecessor tail + epoch blockhashes (1-GET `[-151..=0]` lookback). |
| **`vote_hash_registry.bin`** | `BZVHR002` (`64 B` + `blocks × {32, 64} B`) | `0 B` / `12.9 MiB` / `26.3 MiB` | Cond.² | Cond.² | Cond.² | Cacheline-aligned vote hashes. **Omitted completely** when `vote_hash_row_len == 0`. |
| **`generation.json`** | JSON (`schema_version = 3`) | `~2 KiB` | ✅³ | ❌ | ✅³ | Full-epoch SHA-256 seal + `generation_digest` + provenance. |
| **`frame0.zstd`** | `BZF003` (`64 B` + `(blocks+1)×8 B` + F0 Zstd) | `150 MiB – 1.0 GiB` | Opt. | ✅ | Opt. | Verbatim Frame-0 projection of `blocks*.zstd` (0 recompression). |
| **`registry.mphf`** | `BZKIDX1!` **v3** (`1 B` tag, `~5.3 B/key`) | `25 – 193 MiB` | ✅ | ✅ | ✅ | O(1) reverse `pubkey → id` lookup (always verified against `registry.bin`; kept on R2, `bz-2`, and NAS to avoid recomputation). |
| **`poh.wincode`** | `BZPOH001` (`40 B` + framed records) | `5 – 10 GiB` | ❌ | ❌ | ✅ | Full archival Proof-of-History entry chain (retains complete entry hashes on NAS to avoid expensive SHA-256 recomputation). |
| **`shredding.wincode`** | `BZSHR001` (`32 B` + framed records) | `100 – 500 MiB` | ❌ | ❌ | ✅ | Archival shred boundaries. |
| **`registry_counts.bin`** | `N` minimal LEB128 `u32` counts | `5 – 50 MiB` | ❌ | ❌ | ✅ | Seeds next epoch's deterministic `Top-65,536` hot prefix. |
| **`genesis.bin`** | Raw Solana genesis | `~1 MiB` | ❌ | ❌ | `ep0` | Epoch `0` bootstrap only (forbidden on `epoch >= 1`). |
| **`car-slot-meta.v1.bin`** | `BZCSM001` v1 | `~10–30 MiB` | ❌ | ❌ | Opt. | Optional exact Old Faithful CAR `SlotMeta` sidecar (preserved if present). |

¹ For a standard 432,000-slot epoch with `tail_count <= 300`: `32 + (300 + 432,000) * 32 = 13,833,632 B` (Alpenglow epochs with larger `slot_count` scale linearly).
² *Conditional:* On epochs with zero vote-hash references (e.g. mainnet epochs `100` and `1100`), `slot_offsets.bin` sets `vote_hash_row_len = 0` and `vote_hash_registry.bin` is omitted completely.
³ *Manifest Scoping (`D1`/`W12`):* Strict readers (`blockzilla-read-sdk`, `blockzilla-compact-v2-reader`) verify that every file listed in `generation.json` exists in the backing store. Consequently, **NAS** stores a manifest listing all archival files (including `poh.wincode`, `shredding.wincode`, `registry_counts.bin`, `registry.mphf`), whereas **R2** MUST be published with its own R2-scoped `generation.json` listing only the serving files actually uploaded to R2 (`blocks*.zstd`, `slot_offsets.bin`, `registry.bin`, `registry.mphf`, `blockhash_registry.bin`, conditional `vote_hash_registry.bin`, and optional `frame0.zstd`). No CLI subcommand generates the R2-scoped manifest yet (planned for the R2 publish tool); because its `files` array differs from NAS, its `generation_digest` differs from the NAS manifest while preserving the same `generation_id` and per-file SHA-256 digests.

### Eliminated Legacy V2 Files
`signatures.bin` (inlined into `blocks*.zstd`), `archive-v2-blocks.index` (superseded by `BZSLOF3!`), `archive-v2-meta.wincode` (moved to `BZSLOF3!` header), `prev_blockhash_tail.bin` and `blockhash_index_v3.bin` (superseded by merged `BZBHR001` `blockhash_registry.bin`), `skipped_slots.bin` and `block-time-gaps.bin` (recomputable O(1) from `BZSLOF3!`), and `frame0.index` (embedded in `BZF003`).

---

## 3. Zero-Storage Derived Fields (Recomputation Formulas)

Definitive V3 **does not store** `parent_slot`, `block_height`, `blockhash`, `previous_blockhash`, `blockhash_id`, `previous_blockhash_id`, `compressed_len`, `frames_len`, `uncompressed_len`, or `skipped_slots` inside block frames. Every reader recomputes them deterministically from `slot_offsets.bin`, `blockhash_registry.bin`, and the Zstd headers:

| Derived Field | Recomputation Formula | Complexity / Invariant |
| :--- | :--- | :--- |
| **`slot`** | `header.first_slot + row_idx` | O(1). Cross-checked against Frame 0 v5's embedded `slot` (`f0.slot == row_slot`). |
| **`is_skipped`** | `row.f0_len == 0` (all 32 row bytes MUST be `0x00`) | O(1). |
| **`parent_slot`** | Scan backward `row_idx - 1, row_idx - 2, ...` in `slot_offsets.bin` to the first non-zero row (`f0_len != 0`). If `row.block_id == 0`: `0` when `epoch == 0`, else `header.first_slot - header.prev_last_slot_delta`. | O(skip run); odd `row_idx` shares a 64 B cacheline with `row_idx - 1`. |
| **`block_height`** | `None` if `first_block_height_block_id == u32::MAX` or `block_id < first_block_height_block_id`; else `Some(first_block_height + (block_id - first_block_height_block_id))`. | O(1). |
| **`block_time`** | `None` if `row.block_time_delta == i32::MIN`; else `Some(header.base_block_time + i64::from(row.block_time_delta))`. | O(1). Signed `i32` covers `±68 years` (handles clock skew & halts). |
| **`blockhash_id`** | `row.block_id + u32::from((header.flags & FLAG_BOUNDARY_ID_ZERO) != 0)` (`block_id + 1` in Canonical V3). | O(1). |
| **`previous_blockhash_id`** | `blockhash_id.saturating_sub(1)` (`block_id` in Canonical V3; `0` on slot `0`). | O(1). |
| **`[prev_bh, cur_bh]`** | Read the two 32-byte hashes from `blockhash_registry.bin` at byte offset `(1 + tail_count + block_id - 1) * 32` (for `BOUNDARY_ID_ZERO`, `tail_count >= 1`). Note: for `slot == 0`, Solana RPC `previousBlockhash` is `32` zero bytes (`11111111111111111111111111111111`) in Worker/resolver responses, whereas `BZBHR001` ID `0` stores `genesis_hash` for transaction `recent_blockhash` resolution. | O(1), 1 single 64 B read. |
| **`shard_id` & `byte_offset`** | When `FLAG_SHARDED_BLOCKS` is set: `byte_offset = compressed_offset & 0xFFFF_FFFF`, `shard_id = (compressed_offset >> 32) as u16` → file `blocks-{shard_id:03}.zstd`. Otherwise `blocks.zstd` at `compressed_offset`. | O(1). |
| **`frames_len`** | `f0_len + f1_len + f2_len + f3_len` | O(1). Exact contiguous 5-Zstd-frame stream `[byte_offset .. byte_offset + frames_len)` (`[F0][F1a][F1b][F2][F3]`). |
| **`compressed_len`** | `frames_len + 64 * signature_count` | O(1). Exact block span `[byte_offset .. byte_offset + compressed_len)`. |
| **`raw_sigs` span** | `[byte_offset + frames_len .. byte_offset + compressed_len)` inside `blocks*.zstd`. | O(1). |
| **Single-tx sig slice** | `byte_offset + frames_len + 64 * sum(f0.signature_counts[0..tx_index])`, length `64 * f0.signature_counts[tx_index]`. | O(RLE runs) immediately after `magic`, `version`, varint `slot`, `tx_count`, and varint `f1a_zlen` in Frame 0 v5. |
| **`uncompressed_len`** | Sum of RFC 8878 `Frame_Content_Size` across all 5 Zstd frames (`F0`, `F1a`, `F1b`, `F2`, `F3`). | O(1); bounded by `96 MiB` in Worker/`slot_index` and `256 MiB` in native archive reader/firehose. |
| **`rewards_kind`** | 2 bits in row (`bits 24..=25`): `0` = `None`, `1` = `Some([])` (0 rewards), `2` = `Some(non-empty)` (exact count inside Frame 2). | O(1). |
| **`block_program_ids`** | Frame 0 v5 stores 1-based local IDs `lid`: `epoch_id = block_pubkey_ids[lid - 1]`. | O(1). |
| **`registry_bytes`** | `header.registry_pubkey_count * 32` | O(1). |
| **`blockhash_registry_bytes`** | `32 + (header.blockhash_tail_count + header.block_count) * 32` | O(1). |
| **`vote_hash_registry_bytes`** | `0` if `vote_hash_row_len == 0`; else `64 + header.block_count * header.vote_hash_row_len` (`row_len ∈ {32, 64}` in Definitive V3; legacy V2 `65 B` format is headerless and forbidden in Definitive V3). | O(1). |
| **Vote hash presence** | `Some(h)` iff `h != [0u8; 32]`, else `None` (`block_id_hash` is always `None` when `row_len == 32`). | O(1). |

---

## 4. Index, Registry & Archival Sidecar Files

### 4.1 `slot_offsets.bin` — `BZSLOF3!`

Total file size = `128 + slot_count * 32` bytes (`13,824,128 B` = `13.18 MiB` for `432,000` slots).

#### Fixed Header (`128 B` = 2 CPU cachelines)

| Offset | Size | Alignment | Type | Field | Semantics / Validation |
| ---: | ---: | :---: | :--- | :--- | :--- |
| `0` | `8` | 8 | `[u8; 8]` | `magic` | `b"BZSLOF3!"` |
| `8` | `2` | 2 | `u16` | `version` | `3` |
| `10` | `2` | 2 | `u16` | `header_len` | `128` |
| `12` | `2` | 2 | `u16` | `row_len` | `32` |
| `14` | `2` | 2 | `u16` | `flags` | See bitfield below |
| `16` | `4` | 4 | `u32` | `epoch` | Epoch number |
| `20` | `4` | 4 | `u32` | `slot_count` | `1..=4,194,303` (`2^22 - 1`, Alpenglow-safe) |
| `24` | `8` | 8 | `u64` | `first_slot` | Explicit first slot of epoch (`first_slot + slot_count` must not overflow `u64`) |
| `32` | `4` | 4 | `u32` | `block_count` | Produced blocks (`1..=slot_count`) |
| `36` | `4` | 4 | `u32` | `registry_pubkey_count` | Exact count of 32 B keys in `registry.bin` |
| `40` | `8` | 8 | `u64` | `blocks_bytes` | Exact sum of byte lengths of `blocks*.zstd` (`1..=2^42 - 1`, up to `4 TiB`) |
| `48` | `4` | 4 | `u32` | `prev_last_slot_delta` | `0` for `epoch == 0`; **strictly `> 0`** (and `<= first_slot`) for `epoch > 0` |
| `52` | `4` | 4 | `u32` | `first_block_height_block_id` | `u32::MAX` if all `None`; else `< block_count` |
| `56` | `8` | 8 | `u64` | `first_block_height` | `0` if `first_block_height_block_id == u32::MAX` |
| *—* | *—* | *—* | *—* | *Cacheline 1 (`byte 64`)* | *Time anchor, mirrored aux geometry, and `I4` cross-file binding* |
| `64` | `8` | 8 | `i64` | `base_block_time` | Anchor Unix seconds for `row.block_time_delta` (`0` if all `None`) |
| `72` | `2` | 2 | `u16` | `blockhash_tail_count` | `0..=300` (`>= 1` when `BOUNDARY_ID_ZERO` is set; mirrors `BZBHR001`) |
| `74` | `1` | 1 | `u8` | `vote_hash_row_len` | `0` (omitted), `32` (`bank_hash`), or `64` (`[bank_hash, block_id_hash]`) in Definitive V3 (`65` rejected by all readers, `D4`) |
| `75` | `1` | 1 | `i8` | `zstd_level` | Strictly one of `-1`, `3`, or `6` (canonical archival default `6`) |
| `76` | `2` | 2 | `u16` | `shard_count` | `0` (monolithic `blocks.zstd`, `SHARDED_BLOCKS == 0`) or `1..=1024` (`SHARDED_BLOCKS == 1`) |
| `78` | `16` | 2 | `[u8; 16]` | `build_id` | `I4` conversion ID mirrored in `BZF003` & `BZVHR002` (content-addressed hash over epoch outputs; all-zero `[0; 16]` means "unset" for pre-`I4` fixtures only) |
| `94` | `8` | 2 | `[u8; 8]` | `registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(registry.bin)` (`[0; 8]` means "unset" only on pre-`I4` fixtures) |
| `102` | `8` | 2 | `[u8; 8]` | `blockhash_registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(blockhash_registry.bin)` (`[0; 8]` means "unset" only on pre-`I4` fixtures) |
| `110` | `8` | 2 | `[u8; 8]` | `vote_hash_registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(vote_hash_registry.bin)` (MUST be `[0; 8]` when `vote_hash_row_len == 0`) |
| `118` | `10` | 2 | `[u8; 10]` | `reserved` | Strictly zero (`[0u8; 10]`; all readers fail closed on non-zero bytes) |

**Header `flags: u16`:**
- `bit 0` (`0x0001`): `CANONICAL_V3` *(required by all readers including Worker `slot_index.rs`)*
- `bit 1` (`0x0002`): `COMPACT_HOT_PAYLOAD` *(required by all readers including Worker `slot_index.rs`)*
- `bit 2` (`0x0004`): `INLINE_SIGNATURES` *(required by all readers including Worker `slot_index.rs`)*
- `bit 3` (`0x0008`): `FRAME0_V4` *(mutually exclusive with bit 8; all readers require `bit 3 ^ bit 8`)*
- `bit 4` (`0x0010`): `BOUNDARY_ID_ZERO` *(always set by the Canonical V3 converter; readers also accept `0` for legacy compatibility)*
- `bit 5` (`0x0020`): `FIRST_SEEN_REGISTRY` *(set iff `registry_order == "first-seen"`)*
- `bit 6` (`0x0040`): `HAS_REPLAY_BACKFILLED_METADATA` *(required whenever any tx carries replay bits `11..=14` or `generation.json` carries `replay_metadata_provenance`)*
- `bit 7` (`0x0080`): `SHARDED_BLOCKS` *(required iff `shard_count > 0`)*
- `bit 8` (`0x0100`): `FRAME0_V5` *(mutually exclusive with bit 3; selects `BZV3 v5` across Frames 0–3)*
- `bits 9..=11` (`0x0E00`): reserved zero (fail-closed)
- `bits 12..=15` (`0xF000`): **advisory flags** (readers MUST ignore unrecognized bits here; bytes `118..=127` remain zero)

#### Fixed Dense Row (`32 B`, at `128 + (slot - first_slot) * 32`)

2 rows per 64 B CPU cacheline, 128 rows per 4 KiB OS page, 2,048 rows per 64 KiB edge cache page.

| Offset | Size | Alignment | Type | Field | Bit Layout / Rules |
| ---: | ---: | :---: | :--- | :--- | :--- |
| `0` | `8` | 8 | `u64` | `offset_and_id` | `bits 0..=41` = `compressed_offset` (if `SHARDED_BLOCKS`: `bits 0..=31` = intra-shard `u32` offset, `bits 32..=41` = `shard_id` `0..=1023`; else byte offset in `blocks.zstd`); `bits 42..=63` = `block_id` (`0..=4,194,302`, strictly contiguous `0, 1, ..., block_count - 1` across produced rows) |
| `8` | `4` | 4 | `i32` | `block_time_delta` | `i32::MIN` = `None`; else `Some(base_block_time + delta)` |
| `12` | `4` | 4 | `u32` | `f0_len` | Zstd Frame 0 byte length (`0` = skipped-slot canary; all 32 bytes MUST be `0x00`) |
| `16` | `4` | 4 | `u32` | `f1_len` | Combined byte length of `F1a` + `F1b` back-to-back Zstd frames in `BZV3 v5` (MUST be `> 0` in v5) |
| `20` | `4` | 4 | `u32` | `f2_len` | Zstd Frame 2 byte length |
| `24` | `4` | 4 | `u32` | `f3_len` | Zstd Frame 3 byte length |
| `28` | `4` | 4 | `u32` | `sig_count_and_flags` | `bits 0..=23` = `signature_count` (wire max `16,777,215`, reader cap `524,288` = `32 MiB`); `bits 24..=25` = `rewards_kind` (`0=None`, `1=Some([])`, `2=Some(rows)`, `3` rejected); `bit 26` = `ALPENGLOW_MARKERS`; `bit 27` = `INCOMPLETE_METADATA` (`I6`/`D2`/`G3`/`G4`); `bits 28..=31` = zero (rejected if non-zero) |

**Row Validation Invariants:** Every produced row MUST satisfy: `block_id < header.block_count`, `signature_count * 64 <= 32 MiB`, `f0_len > 0`, `f1_len > 0` (v5), `f0_len + f1_len + f2_len + f3_len + 64 * signature_count` is between `1` and **`100,663,296` bytes (`96 MiB`, `W15`)**, and `[byte_offset .. byte_offset + compressed_len)` lies inside `4,294,967,295 B` (when `SHARDED_BLOCKS`, with `shard_id < header.shard_count`) or `header.blocks_bytes` (when monolithic). Across the whole file, produced rows MUST have contiguous `block_id = 0, 1, ..., header.block_count - 1`, and shard/monolithic byte spans MUST tile `header.blocks_bytes` exactly without gaps or overlaps.

---

### 4.2 `registry.bin` & `registry_counts.bin`
- **`registry.bin`:** Headerless array of `registry_pubkey_count` raw 32-byte Ed25519 pubkeys (`len = count * 32`). IDs are **1-based** (`id = 1` at byte `0`, `id = k` at byte `(k - 1) * 32`; `id = 0` is reserved).
- **Canonical Ordering (`first-seen` + `Top-65,536` seed, or optional `usage-sorted`):**
  - On **`epoch == 0`**, no seed is used (`seed = None`); genesis account pubkeys from `genesis.bin` are inserted first before block keys.
  - On **`epoch > 0`**, IDs `1..=K_seed` (`K_seed = min(65_536, prev_key_count)`) are seeded from `epoch - 1`'s `registry.bin` + `registry_counts.bin` by selecting the top keys strictly ordered by **`(count DESC, pubkey_bytes ASC)`** — guaranteeing bit-identical IDs regardless of whether `epoch - 1` was V2 usage-sorted or V3 first-seen. Seed keys that do not occur in the current epoch remain in `registry.bin` at their seeded IDs with count `0` in `registry_counts.bin`.
  - All remaining keys appearing in the epoch are assigned IDs in deterministic chronological first-seen order across blocks (`block_rewards` first, then per-tx `message` then `metadata`, preserving exact interleaved `Id`/`Raw` encounter order). When `--registry-order usage-sorted` is requested, all keys are instead sorted globally by `(count DESC, pubkey_bytes ASC)`.
- **`registry_counts.bin` (NAS only):** `registry_pubkey_count` concatenated strict-minimal LEB128 `u32` occurrence counts (saturating at `u32::MAX`) aligned 1:1 with `registry.bin`. **Counted (eligible) references** include all pubkey occurrences in messages (static keys, V0 LUT table keys) and metadata (loaded addresses, token balances, tx rewards, return data), and **exclude** `block_rewards` and `logs` (`ArchiveV2WireReferenceClass::Excluded`).

---

### 4.3 `registry.mphf` — `BZKIDX1!` v3 (`O8`, `W2`)

Compact O(1) reverse lookup (`[u8; 32] -> Option<u32>`), cutting MPHF size by ~57% (`12.3 → ~5.3 B/key`, `~299 → ~129 GiB` across all epochs).

| Offset | Size | Type | Field | Semantics |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZKIDX1!"` |
| `8` | `2` | `u16` | `version` | `3` (1-byte tags; `2` = legacy 8-byte `u64` tags) |
| `10` | `2` | `u16` | `header_len` | `20` |
| `12` | `8` | `u64` | `key_count` | `N` (`== registry_pubkey_count`) |
| `20` | `4 × N` | `[u32; N]` | `values` | 1-based `registry.bin` ID for each MPHF slot `0..N` |
| `20 + 4N` | `1 × N` | `[u8; N]` | `tags` | 1-byte fingerprint: `fnv1a_64(key) & 0xFF` (`offset = 0xcbf29ce484222325`, `prime = 0x00000100000001b3`) |
| `20 + 5N` | var | `GOFunction` | `mphf` | Serialized `ph` `0.11.0` `fmph::GOFunction` minimal perfect hash (`~0.3 B/key`) with `seedable_hash` `0.2.3` default SipHash-1-3 hasher |

#### Exact `GOFunction` Binary Layout (`20 + 5N .. file_len`)
1. **`group_bits: u8`** = `16` (must be `16`).
2. **`L: vbyte`** (level count; `0` iff `N == 0`; `vbyte` is unsigned LEB128 except a 9th byte carries all 8 high bits for values $\ge 2^{56}$).
3. **`level_groups[0..L]`:** `L` `vbyte` integers; each `groups` MUST be `> 0` and a multiple of `4`. Let `G = sum(level_groups)`.
4. **`bits`:** `8 * (G / 4)` bytes (`G / 4` little-endian `u64` words). Bit `b` is `(bits[b / 64] >> (b % 64)) & 1`. Total population count across all words MUST equal `N`.
5. **`seed_bits: u8`** = `4` (must be `4`).
6. **`seeds`:** `8 * ceil(G / 16)` bytes (little-endian `u64` words). Group `g`'s 4-bit seed is `(seeds[g / 16] >> (4 * (g % 16))) & 0x0F`. **No byte follows** (readers reject any trailing byte).

**Exact MPHF Evaluation (`get(key: &[u8; 32]) -> Option<usize>` — part of the format):**
```text
before = 0
for level in 0 .. L - 1:
  n = level_groups[level]
  h = SipHash-1-3(k0 = 0, k1 = 0) over 48 bytes: u64_le(level) || u64_le(32) || key
  g = before + ((u128(h) * n) >> 64)           # group index
  x = (h & 0xFFFF_FFFF) ^ seed(g)              # u32
  x = ((x ^ (x >> 16)) * 0x21F0_AAAD) mod 2^32
  x = ((x ^ (x >> 15)) * 0xD35A_2D97) mod 2^32
  x = x ^ (x >> 15)
  b = 16 * g + (x & 15)
  if bit b in `bits` is 1:
    return count of 1-bits strictly before bit b   # slot in 0..N
  before = before + n
return None ("absent")
```
*Verified SipHash-1-3 test vectors for `key = 00 01 02 .. 1f`:* `h = 0x47c64c82dc28807c` (`level 0`), `0xf02a2f56d7f38798` (`level 1`), `0xfe9160d228d8104c` (`level 2`).

**Lookup contract:** Evaluate `slot = mphf.get(key)`. If `None` or `tags[slot] != (fnv1a_64(key) & 0xFF)`, the key is definitely absent (rejects 255/256 absent keys with 0 I/O). Otherwise read `id = values[slot]` and **MUST verify** `registry.bin[(id - 1)*32 .. id*32] == key` (0% false positives/negatives).

---

### 4.4 `blockhash_registry.bin` — `BZBHR001`

Total file size = `32 + (tail_count + block_count) * 32` bytes (32-byte aligned).

| Offset | Size | Type | Field | Semantics |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZBHR001"` |
| `8` | `2` | `u16` | `version` | `1` |
| `10` | `2` | `u16` | `tail_count` | `0..=300`: `1` on `epoch == 0` (`genesis_hash`); `min(300, prev_epoch_block_count)` (`>= 1`) on `epoch > 0` (shorter than 300 only if `epoch - 1` produced `< 300` blocks or source had a shorter tail) |
| `12` | `4` | `u32` | `flags` | `bit 0 = BOUNDARY_ID_ZERO` (`1` in Canonical V3; all other bits zero) |
| `16` | `8` | `u64` | `epoch` | Epoch number |
| `24` | `8` | `u64` | `prev_last_slot` | `0` for `ep0`; last produced slot of `epoch - 1` |
| `32` | `32 × (tail + blocks)` | `[[u8; 32]]` | `hashes` | Contiguous `[tail_0 .. tail_{tail_count-1}, block_0 .. block_{block_count-1}]` |

For `epoch > 0`, `tail` stores the blockhashes of the last `tail_count` produced blocks of `epoch - 1` in **oldest-first** order (`tail[tail_count - 1]` is the blockhash at `prev_last_slot`). For `epoch == 0`, `tail` stores one hash: `SHA-256(genesis.bin)` (readers verifying epoch 0 refuse any mismatch).

**Signed blockhash `id: i32` → file byte offset:**
- If `id < 0`: `body_idx = tail_count + id` (requires `epoch > 0` and `0 <= body_idx < tail_count`).
- If `id >= 0` with `BOUNDARY_ID_ZERO` set: requires `tail_count >= 1` and `id <= block_count`; `body_idx = (tail_count - 1) + id` (`id == 0` aliases `tail[tail_count - 1]`; `id == block_id + 1` indexes `block_{block_id}`).
- If `id >= 0` with `BOUNDARY_ID_ZERO` clear (legacy compatibility only): requires `id < block_count`; `body_idx = tail_count + id`.
- File byte offset = `(1 + body_idx) * 32`.

---

### 4.5 `vote_hash_registry.bin` — `BZVHR002` (Conditional)

Omitted completely when `BZSLOF3!.vote_hash_row_len == 0`. Total file size = `64 + block_count * row_len`.

| Offset | Size | Type | Field | Semantics |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZVHR002"` |
| `8` | `2` | `u16` | `version` | `2` |
| `10` | `2` | `u16` | `header_len` | `64` |
| `12` | `2` | `u16` | `row_len` | `32` (`bank_hash` only) or `64` (`[bank_hash, block_id_hash]`) |
| `14` | `2` | `u16` | `flags` | `0` |
| `16` | `4` | `u32` | `epoch` | Epoch number |
| `20` | `4` | `u32` | `block_count` | Produced block count |
| `24` | `16` | `[u8; 16]` | `build_id` | `I4` conversion ID (MUST match `BZSLOF3!.build_id`) |
| `40` | `24` | `[u8; 24]` | `reserved` | Zero |
| `64` | `block_count × row_len` | rows | `rows` | Row `block_id` at `64 + block_id * row_len`; `[0u8; 32]` = `None` |

---

### 4.6 `frame0.zstd` — `BZF003` (`bz-2` Mirror / Optional R2)

Total file size = `64 + (row_count + 1) * 8 + data_bytes`.

| Offset | Size | Type | Field | Semantics |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZF003\0\0"` |
| `8` | `2` | `u16` | `version` | `3` |
| `10` | `2` | `u16` | `header_len` | `64` |
| `12` | `2` | `u16` | `flags` | `0` |
| `14` | `2` | `u16` | `reserved` | `0` |
| `16` | `4` | `u32` | `epoch` | Epoch number (MUST match `BZSLOF3!.epoch`) |
| `20` | `4` | `u32` | `row_count` | Produced block count (MUST match `BZSLOF3!.block_count`) |
| `24` | `8` | `u64` | `data_bytes` | Total concatenated Frame 0 Zstd bytes |
| `32` | `16` | `[u8; 16]` | `build_id` | `I4` conversion ID (MUST match `BZSLOF3!.build_id`) |
| `48` | `16` | `[u8; 16]` | `reserved` | Zero |
| `64` | `(row_count + 1) × 8` | `[u64]` | `f0_offsets` | Monotonic absolute file offsets starting at `64 + (row_count + 1) * 8`; final sentinel `== file_len`. For every block `i`, `f0_offsets[i + 1] - f0_offsets[i]` MUST equal `BZSLOF3!.row[i].f0_len` (enforced by both `compact-v2-reader` and `read-sdk`). |
| `64 + ...` | `data_bytes` | `[u8]` | `frames` | Verbatim Frame 0 v5 Zstd frames copied directly from `blocks*.zstd` (readers also verify embedded `f0.slot == row_slot`). |

---

### 4.7 Archival NAS Files (`poh.wincode`, `shredding.wincode`, `generation.json`)

- **`poh.wincode` (`BZPOH001`, 40 B fixed LE header):**
  `[0..8] b"BZPOH001"`, `[8..10] version=1u16`, `[10..12] header_len=40u16`, `[12..16] flags=1u32` (`EXACT_SIGNATURE_COUNTS`), `[16..24] epoch: u64`, `[24..32] block_count: u64`, `[32..40] entry_count: u64` (`u64::MAX` sentinel marks an unfinished/aborted write and MUST be rejected on read), followed by `block_count` framed records (`frame_len: varint u32` $\le$ `32 MiB` + Wincode LEB128 `WincodeArchiveV2PohRecord`) in strictly ascending `block_id` / `slot` order:
  - `WincodeArchiveV2PohRecord { block_id: varint u32, slot: varint u64, entries: Vec<CompactPohEntry> }`
  - `CompactPohEntry { num_hashes: varint u64, hash: [u8; 32], tx_count: varint u32, signature_count: varint u32 }`
- **`shredding.wincode` (`BZSHR001`, 32 B fixed LE header):**
  `[0..8] b"BZSHR001"`, `[8..10] version=1u16`, `[10..12] header_len=32u16`, `[12..16] flags=0u32`, `[16..24] epoch: u64`, `[24..32] block_count: u64`, followed by `block_count` framed records (`frame_len: varint u32` + Wincode LEB128 `WincodeArchiveV2ShreddingRecord`):
  - `WincodeArchiveV2ShreddingRecord { block_id: varint u32, slot: varint u64, shredding: Vec<CompactShredding> }`
  - `CompactShredding { entry_end_idx: zigzag i64, shred_end_idx: zigzag i64 }`
- **`generation.json` (`schema_version = 3`, `format_version = 3`, `#[serde(deny_unknown_fields)]`):**
  ```json
  {
    "schema_version": 3,
    "format_version": 3,
    "cluster_id": "mainnet-beta",
    "epoch": 800,
    "generation_id": "canonical-v3-epoch-800",
    "generation_digest": "<64-hex-lowercase-sha256>",
    "slots_per_epoch": 432000,
    "complete": true,
    "zstd_level": 6,
    "registry_order": "first-seen",
    "tower_sync_canonical": true,
    "replay_metadata_provenance": null,
    "source_v2_digest": "<64-hex-lowercase-sha256>",
    "seed": {
      "prev_epoch": 799,
      "top_n": 65536,
      "key_count": 65536,
      "sha256": "<64-hex-lowercase-sha256>"
    },
    "converter_version": "0.3.0+<git_rev>",
    "encoder_rules": "v5-f1a-fee-g1-g3-g4",
    "verify_stride": 1,
    "files": [
      { "name": "blocks-000.zstd", "size": 4294901234, "sha256": "<64-hex-lowercase>" }
    ]
  }
  ```
  *(Note: each entry in `files` uses `"size"`, NOT `"bytes"`; default `generation_id` is `"canonical-v3-epoch-<epoch>"`; `converter_version` appends `"-dirty"` when built from a modified git tree; `source_v2_digest`, `seed`, `converter_version`, `encoder_rules`, and `verify_stride` are optional and omitted when `null` — `upgrade` writes all applicable fields including `encoder_rules = "v5-f1a-fee-g1-g3-g4"`, while `seal` writes `converter_version` + `encoder_rules` and omits `source_v2_digest`/`seed`/`verify_stride`. `replay_metadata_provenance` also rejects unknown fields.)*

#### Exact `generation_digest` Algorithm (`compute_archive_v3_generation_digest`)
All fixed integers below are little-endian; `hash_str(s)` writes `(s.len() as u32).to_le_bytes()` followed by `s.as_bytes()`; `decode_sha256(hex)` decodes 64 lowercase hex chars to 32 raw bytes. Compute `SHA-256` over:
1. Domain separator `b"blockzilla/archive-v3-generation\0"` (33 bytes)
2. `schema_version: u32 LE` (`3` for Definitive V3), `format_version: u32 LE` (`3`)
3. `hash_str(cluster_id)`, `epoch: u64 LE`, `hash_str(generation_id)`, `slots_per_epoch: u64 LE`, `complete: u8` (`1`)
4. `zstd_level: i32 LE` (`-1`, `3`, or `6`), `hash_str(registry_order)` (`"first-seen"` or `"usage-sorted"`), `tower_sync_canonical: u8` (`1`)
5. `replay_metadata_provenance`: `0x00` if `null`; else `0x01`, `hash_str(replay_git_rev)`, `hash_str(opening_snapshot_blake3)`, `hash_str(closing_snapshot_blake3)`, `prov.epoch: u64 LE`
6. `files.len(): u32 LE`, then `files` sorted ascending by `name.as_bytes()`, each as: `hash_str(name)`, `size: u64 LE`, `decode_sha256(sha256)` (32 bytes)
7. **Provenance extension** *(appended iff ANY of `source_v2_digest`, `seed`, `converter_version`, or `verify_stride` is `Some`)*:
   - Domain separator `b"blockzilla/archive-v3-provenance-v1\0"` (36 bytes)
   - `source_v2_digest`: `0x00` if `None`; else `0x01` + `decode_sha256(d)` (32 bytes)
   - `seed`: `0x00` if `None`; else `0x01`, (`0x00` or `0x01 + prev_epoch: u64 LE`), `top_n: u32 LE`, `key_count: u32 LE`, `decode_sha256(seed.sha256)` (32 bytes)
   - `converter_version`: `0x00` if `None`; else `0x01` + `hash_str(ver)`
   - `verify_stride`: `0x00` if `None`; else `0x01` + `stride: u64 LE`
8. **Encoder-rules extension (`N4`)** *(appended iff `encoder_rules` is `Some(rules)`)*:
   - Domain separator `b"blockzilla-archive-v3-encoder-rules-v1"` (38 bytes, no NUL)
   - `hash_str(rules)` (e.g. `"v5-f1a-fee-g1-g3-g4"`)

*Digest test vectors (`encoder_rules: None`, `cluster_id = "mainnet-beta"`, `epoch = 800`, `generation_id = "mainnet-beta-e800-definitive-v3"`, `slots_per_epoch = 432000`, `zstd_level = 6`, `registry_order = "first-seen"`, `tower_sync_canonical = true`, 4 files with sha256 `33..`, `44..`, `55..`, `66..`):*
- Without provenance fields: `31f94fb7cce4a5fb46d7d49203d162e20d7482ec695214daa378f4872c5ce3d5`
- With `source_v2_digest = "11"×32`, `seed = {799, 65536, 65536, "22"×32}`, `converter_version = "0.3.0+0123456789ab"`, `verify_stride = 1`: `9f0b931a26135b62aef4bb3f945123c01e0298c5cc3990a6eb12c6e22123a924`

---

## 5. Block Store (`blocks-NNN.zstd` / `blocks.zstd`) & `BZV3 v5` Frames

### 5.1 Physical Block Span & Sharding

Produced blocks are concatenated with **zero padding and zero per-block wrappers**. When `FLAG_SHARDED_BLOCKS` is set, shards (`blocks-000.zstd`, `blocks-001.zstd`, …) roll over strictly on block boundaries whenever `cur_offset > 0 && cur_offset + block_span > shard_max_bytes` (converter option `--shard-max-bytes`, default `4,294,967,295` = `2^32 - 1`).

Each block span `[byte_offset .. byte_offset + compressed_len)` consists of **5 back-to-back RFC 8878 Zstd frames** (every frame MUST set `Frame_Content_Size`) followed by raw Ed25519 signatures:

```text
├── Frame 0 v5  (f0_len B, Zstd w/ content_size)                 ← Directory, slot check, f1a_zlen, RLE sigs, local IDs, filters
├── Frame 1a v5 (f1a_zlen B, Zstd w/ content_size)               ← Per-tx flags, fee/CU metadata (F3), static keys, V0 LUTs + ALT cache, outer program indices
├── Frame 1b v5 (f1_len - f1a_zlen B, Zstd w/ content_size)      ← Per-tx V1 remaining config, recent_blockhash, ix accounts/data, Alpenglow markers
├── Frame 2 v5  (f2_len B, Zstd w/ content_size)                 ← State (block_rewards, SOL/token deltas, fee/CU/cost; no LUTs)
├── Frame 3 v5  (f3_len B, Zstd w/ content_size)                 ← Execution Trace (key-patched CPI + predicted logs)
└── raw_sigs    (signature_count × 64 B, raw)                    ← Uncompressed Ed25519 signatures in exact tx/signer order
```

**Selective decompression levels (`f1_len = f1a_zlen + f1b_zlen`; shares measured on full mainnet `epoch-1100`, §8.2):**
- **Block filter / signature-count / tx-count:** Frame 0 only (`2.84%` of frames / `2.14%` of `blocks-*.zstd`)
- **Per-tx accounts + V0 LUTs + outer programs + fee/CU inputs (`wallet` / `account` / `program` indexers):** Frame 0 + **Frame 1a only** (`13.84%` of frames / `10.46%` of `blocks-*.zstd`; skips `F1b` instructions, `F2`, `F3`, and `raw_sigs`)
- **Complete State & Balances (`F3` / `P4`):** Frame 0 + Frame 1a + Frame 2 (`30.20%` of frames / `22.82%` of `blocks-*.zstd`, down from `64.39%` of frames before `F3`) — yields **complete `block_rewards`, `fee`, SOL balances (`sol_zero_sum`), `token_balances`, `compute_units_consumed`, `cost_units`, `err`, and `return_data`** directly via `V3DirectCursor::open_v5_f1a_f2_state_only` **without decompressing Frame 1b or Frame 3**!
- **Events / Logs / CPI scan:** Frame 0 + Frame 1a + Frame 3 (`49.45%` of frames / `37.36%` of `blocks-*.zstd`)
- **Ledger-only (full signed txs, no metadata):** Frame 0 + Frame 1a + Frame 1b (+ `raw_sigs`)
- **Full `getBlock`:** All 5 Zstd frames + `raw_sigs` in **1 single range read**

---

### 5.2 Frame 0 v5 — Directory, Local Pubkey Table & Exact Filters

**Block-local pubkey ID space (1-based):**
- `1 ..= K_tx` (where `K_tx = block_pubkey_ids.len()`) maps to epoch `registry.bin` ID `block_pubkey_ids[lid - 1]`. Every transaction field across `F1a`, `F1b`, `F2`, `F3`, and `F0.block_mints` MUST reference only `1..=K_tx` (reward-only IDs and `Raw` keys are rejected).
- `K_tx + 1 ..= K_tx + K_rew` (where `K_rew = reward_only_pubkey_ids.len()`) maps to epoch `registry.bin` ID `reward_only_pubkey_ids[lid - 1 - K_tx]`. Only `Frame 2.block_rewards` may reference `1..=K_tx + K_rew`.
- `BZV3 v5` does **not** serialize `block_pubkey_raws`, `block_program_raws`, or `reward_only_pubkey_raws` on the wire (0 bytes — not even a `0` length prefix).

**Compression-level note (`T6`):** Because `frame1a_compressed_len` is stored inside Frame 0 v5, Frame 0's uncompressed payload depends on the Zstd compression level used for `Frame 1a`.

| # | Field | Wire Encoding | Validation / Purpose |
| :-: | :--- | :--- | :--- |
| 1 | `magic` | `[u8; 4] = b"BZV3"` | Fixed |
| 2 | `version` | `u8 = 5` | Fixed (`4` retained for legacy read compat only) |
| 3 | `slot` | `varint u64` | **MUST equal** `slot` derived from `BZSLOF3!` (prevents cross-block swaps at 0% decode cost) |
| 4 | `tx_count` | `u32` LE (4 B) | Fixed 4-byte LE (`<= 262,144`, `MAX_FRAME0_TX_COUNT`) |
| 5 | `frame1a_compressed_len` | `varint u32` (`~2 B`) | Exact compressed byte length of `Frame 1a` inside `row.f1_len`. MUST satisfy `0 < frame1a_compressed_len < row.f1_len` AND equal the actual RFC 8878 compressed size of the first Zstd frame inside `f1_len` (`B2`/`B5`/`B6`). |
| 6 | `signature_counts` | `run_count: varint u32`, then `run_count × (run_len: varint u32 (>=1), sig_count: u8)` | RLE per-tx signature counts placed first so single-tx signature slicing stops early. `sum(run_len) == tx_count`; `sum(run_len * sig_count) == row.signature_count`. |
| 7a | `block_pubkey_ids` | `count: varint u32`, then `count` strictly positive `gap: varint u32` (`id[0]=gap[0]`, `id[i]=id[i-1]+gap[i]`) | Sorted ascending 1-based `registry.bin` IDs (`<= registry_pubkey_count`) for all **transaction accounts, programs, mints, loaded ALTs, token owners, tx rewards, logs, and return data** (excludes reward-only keys). Note: includes log & return-data keys as well as tx accounts. |
| 7b | `reward_only_pubkey_ids` | `count: varint u32`, then `count` strictly positive `gap: varint u32` | Sorted ascending 1-based `registry.bin` IDs referenced **only by `block_rewards`**; strictly disjoint from `7a`. Lets `rewards=false` skip resolving 1M+ reward keys on epoch-boundary blocks. `K_tx + K_rew <= 2,097,152`. |
| 8 | `block_program_lids` | `count: varint u32`, then `count` strictly positive `lid_gap: varint u32` | Sorted 1-based **local IDs into `7a`** (`1..=K_tx`) for every invoked outer & CPI program. Exact program filter (unless row bit `27` `INCOMPLETE_METADATA` is set, in which case scanners MUST decode the block). |
| 9 | `block_blockhash_ids` | `count: varint u32`, then `count` `delta: zigzag i64` (`id[0]=delta[0]`, `id[i]=id[i-1]+delta[i]`) | Strictly ascending signed epoch blockhash IDs (`i32` range) referenced by txs in this block. |
| 10 | `block_vote_refs` | `count: varint u32`, then `count` `packed: varint u32 = (gap << 2) \| presence_mask` | `block_id[0]=gap[0]`, `block_id[i]=block_id[i-1]+gap[i]` (strictly ascending for `i > 0`: `gap[i] >= 1`); `presence_mask ∈ {1: bank, 2: block_id, 3: both}` (`0` rejected). |
| 11 | `block_mints` | `count: varint u32`, then `count × (mint_lid: varint u32, token_program_lid: varint u32, decimals: u8)` | 100%-complete mint table (including `Override` & `RawFallback` token balances), indexed by **0-based `mint_idx`** in Frame 2. `mint_lid ∈ 1..=K_tx`; `token_program_lid == 0` means `None`, else `1..=K_tx`. |

No trailing bytes are permitted after field `11`.

---

### 5.3 Frame 1 v5 — Split Ledger (`1b-2F`: `[F1a][F1b]`, `F3` Fee/CU Hoisting, `O3` Restarts Removed)

Frame 1 v5 removes the 32-tx `row_restarts` array from legacy v2–v4, moves V0 LUT `loaded_addresses` out of Frame 2, hoists per-tx ComputeBudget / V1 fee & CU metadata into Frame 1a (`F3`/`P4` + `S3`), and splits Frame 1 into **two back-to-back RFC 8878 Zstd frames** inside `row.f1_len` (`f1_len = f1a_zlen + f1b_zlen`, both with `Frame_Content_Size`). The exact split boundary sits immediately after `accounts_section` (`F1a` has no trailing bytes after `accounts_section`; `F1b` starts at `instr_section` and has no trailing bytes after `block_markers`).

#### Sub-frame `F1a` — Per-Tx Flags, Fee/CU Meta, Accounts, V0 LUTs & Outer Programs (`frame1a_compressed_len` B)

| # | Field | Wire Encoding | Notes / Validation |
| :-: | :--- | :--- | :--- |
| 1 | `tx_flags` | `tx_count: varint u32`, then `tx_count × (flags: varint u32)` | `tx_count` MUST equal Frame 0 `tx_count`. Exact bitfield (`T4`): `0 = HAS_METADATA`, `1 = MESSAGE_V0`, `2 = TX_RAW_FALLBACK` *(forbidden in v5)*, `3 = METADATA_RAW_FALLBACK` *(forbidden in v5)*, `4 = HAS_RETURN_DATA`, `5 = HAS_LOGS`, `6 = HAS_INNER_IX`, `7 = HAS_TOKEN_BALANCES`, `8 = HAS_LOADED_ADDRESSES`, `9 = HAS_ERROR`, `10 = HAS_COMPACT_VOTE_IX`, `11 = METADATA_REPLAY_BACKFILLED`, `12 = INNER_IX_REPLAY_BACKFILLED`, `13 = LOGS_REPLAY_BACKFILLED`, `14 = TOKEN_BALANCES_REPLAY_BACKFILLED`, `15..=31 = 0` *(fail-closed)*. Any bit in `11..=14` requires `bit 0` (`HAS_METADATA`) AND `BZSLOF3!` header bit `6` (`HAS_REPLAY_BACKFILLED_METADATA`). |
| 2 | `accounts_section` | `byte_len: varint u32`, followed by `byte_len` bytes containing `tx_count` packed per-tx account entries | Every `CompactPubkey` MUST be `Id(lid)` with `1 <= lid <= K_tx` (`Raw` and reward-only IDs rejected). Must consume `byte_len` exactly with no trailing bytes in `F1a`. |

**Exact byte layout of each per-transaction entry inside `F1a.accounts_section` (`T1`, `T3`, `T7`, `T11`, `A1`/`F3`, `W13`):**
1. **`tag: u8`** = `msg_kind | (loaded_mode << 2) | (has_limit << 4) | (has_price << 5) | (cu_class << 6)`:
   - `msg_kind = tag & 0x03` ∈ `{0: Legacy, 1: V0, 2: V1}`. **`msg_kind == 3` (`Raw`) is invalid in version 5** (because `tx_flags` bits `2` and `3` are forbidden in v5) and MUST be rejected by all version-5 readers (`W13`).
   - `loaded_mode = (tag >> 2) & 0x03` ∈ `{0: None, 1: AltCachePredicted, 2: RawFallback}` (`3` rejected).
   - **Rule:** If `(tx_flags & HAS_METADATA) == 0`, `loaded_mode` MUST be `0`.
   - **Rule:** `loaded_mode == 1` is permitted ONLY when `msg_kind == 1` (`V0`).
   - `has_limit = (tag & (1 << 4)) != 0`:
     - `Legacy`/`V0`: `true` iff the transaction contains at least one `ComputeBudget::SetComputeUnitLimit(u32)` (`tag 3, cb_tag 2`) instruction; `F1a` holds the **first** such instruction's `u32` value.
     - `V1`: `true` iff `CompactTransactionConfig.compute_unit_limit` is `Some(u32)`.
   - `has_price = (tag & (1 << 5)) != 0`:
     - `Legacy`/`V0`: `true` iff the transaction contains at least one `ComputeBudget::SetComputeUnitPrice(u64)` (`tag 3, cb_tag 3`) instruction; `F1a` holds the **first** such instruction's `u64` value (micro-lamports/CU).
     - `V1`: `true` iff `CompactTransactionConfig.priority_fee` is `Some(u64)` (lamports).
   - `cu_class = (tag >> 6) & 0x03`:
     - `0`: no CU prediction; `cb_ix_count` is implicit (`u32::from(has_limit) + u32::from(has_price)` for `Legacy`/`V0`; `0` for `V1`).
     - `1`: pure Vote (`cb_ix_count == 0`, `ix_count == 1`, `vote_ix_count == 1`; `predicted_cu = 2_100`). For `Legacy`/`V0`, `has_limit` and `has_price` MUST both be `false`.
     - `2`: single System instruction (`non_cb_ix_count == 1`, `system_ix_count == 1`, `ix_count == cb_ix_count + 1`; explicit `cb_ix_count` follows).
     - `3`: no CU prediction, explicit `cb_ix_count` follows. **Canonical rule:** MUST be rejected if `cb_ix_count == implicit_cb_ix_count(msg_kind, has_limit, has_price)`.
2. **`header`:** **2 fixed bytes** (`num_readonly_signed_accounts: u8`, `num_readonly_unsigned_accounts: u8`). `num_required_signatures` is omitted from `F1a` (`S7`) and reconstructed directly from Frame 0 v5 RLE `signature_counts[tx_index]`.
3. **Optional fee/CU fields (`F3`, in exact order):**
   - If `has_limit`: `limit: varint u32`
   - If `has_price`: `price: varint u64`
   - If `cu_class ∈ {2, 3}`: `cb_ix_count: varint u32`
4. **`static_account_keys`:** `static_len: varint u32` (`<= 256`), followed by `static_len` local pubkeys (`lid: varint u32`, `1 <= lid <= K_tx`). **Rule (`N13`):** `f0.signature_counts[tx_index] <= static_len` (fail-closed).
5. **`outer_program_indices`:** `ix_count: varint u32`, followed by `ix_count` literal `u8` bytes (`program_id_index` for each top-level instruction, moved out of `F1b` with zero duplication). **F1a-local validation:** `cb_ix_count <= ix_count`, `cu_class == 1` requires `cb_ix_count == 0 && ix_count == 1`, `cu_class == 2` requires `cb_ix_count + 1 == ix_count`.
6. **If `msg_kind == 1` (`V0`), `address_table_lookups`:** `lut_count: varint u32` (`<= 256`), followed by `lut_count` entries of:
   - `account_key`: local pubkey (`lid: varint u32`, `1 <= lid <= K_tx`)
   - `writable_indexes`: `w_len: varint u32`, followed by `w_len` literal `u8` bytes
   - `readonly_indexes`: `r_len: varint u32`, followed by `r_len` literal `u8` bytes
   *(Total lookup indexes across all entries are also capped so `static_len + sum(w_len + r_len) <= 256`.)*
7. **Resolved `loaded_addresses` (`alt_cache` rules, `T3`):**
   - `loaded_mode == 0`: `loaded_writable = []`, `loaded_readonly = []` (`0` bytes).
   - `loaded_mode == 1` (`AltCachePredicted`): walk all lookups in two passes — **first all `writable_indexes` of lookup `0..lut_count`, then all `readonly_indexes` of lookup `0..lut_count`**. For each `(alt_table_lid, table_idx: u8)` pair, check block-scoped `alt_cache[(alt_table_lid, table_idx)]`: on hit, emit `0` bytes and reuse cached `lid`; on miss, read `lid: varint u32` (`1 <= lid <= K_tx`) and insert into `alt_cache`.
   - `loaded_mode == 2` (`RawFallback`): `w_len: varint u32` + `w_len` local pubkeys (`1..=K_tx`), then `r_len: varint u32` + `r_len` local pubkeys (`1..=K_tx`). **Does NOT read or mutate `alt_cache`.**
   - **Per-tx key cap (`B4`):** `static_len + loaded_writable.len() + loaded_readonly.len() <= 256` (`MAX_SOLANA_TX_KEYS`).
   - Concatenate `all_keys = [static_account_keys, loaded_writable, loaded_readonly]`.

#### Sub-frame `F1b` — Instruction Bodies & Consensus Tail (`f1_len - frame1a_compressed_len` B, `T2`, `A1`)

| # | Field | Wire Encoding | Notes |
| :-: | :--- | :--- | :--- |
| 1 | `instr_section` | `byte_len: varint u32`, followed by `byte_len` bytes containing `tx_count` per-tx instruction bodies | Must consume `byte_len` exactly. `program_id_index` is NOT in `F1b`; it comes from `F1a.outer_program_indices`. |
| 2 | `consensus_block_id` | `Option<[u8; 32]>` (`0x00` or `0x01 + 32 B`; any other tag rejected) | Alpenglow consensus block ID when present. |
| 3 | `block_markers` | `count: varint u32`, then `count × (len: varint u32, raw_bytes)` | Alpenglow block markers; empty (`count == 0`) iff `BZSLOF3!` row bit `26` (`ALPENGLOW_MARKERS`) is `0`. No trailing bytes permitted. |

**Exact byte layout of each per-transaction body inside `F1b.instr_section` (`msg_kind ∈ {0, 1, 2}`):**
1. **If `msg_kind == 2` (`V1`), remaining `config` fields (`A1`):**
   - `v1_rem_mask: u8`: `bit 0 = has loaded_accounts_data_size_limit`, `bit 1 = has heap_size`, `bits 2..=7 MUST be 0` (fail-closed).
   - If `bit 0`: `loaded_accounts_data_size_limit: varint u32`.
   - If `bit 1`: `heap_size: varint u32`.
   *(Full `CompactTransactionConfig` combines `priority_fee = f1a.price`, `compute_unit_limit = f1a.limit`, plus these two optional fields.)*
2. **`recent_blockhash: OwnedCompactRecentBlockhash`:** `0x00 + zigzag i32` (`Id`) OR `0x01 + [u8; 32]` (`Nonce`; any other tag rejected).
3. **`ix_count` instruction bodies** *(using `ix_count` from `F1a.outer_program_indices`)*, each:
   - `accounts`: `len: varint u32`, followed by `len` literal `u8` account indices
   - `data`: `ArchiveV2HotInstructionData` (`tag: varint u32` in `0..=8`; unknown tags rejected):
     - **`F3` value-omission rule (Legacy/V0 only, `msg_kind ∈ {0, 1}`):** On the **first** `ComputeBudget::SetComputeUnitLimit` (`tag 3, cb_tag 2`) in the transaction, the `u32` payload is **omitted** from `F1b` (0 bytes after `cb_tag 2`) and restored from `F1a.limit`; on the **first** `ComputeBudget::SetComputeUnitPrice` (`tag 3, cb_tag 3`), the `u64` payload is **omitted** from `F1b` and restored from `F1a.price`. Any **2nd or subsequent** `SetComputeUnitLimit` / `SetComputeUnitPrice` in the same transaction keeps its literal varint payload inline in `F1b` for 100% lossless round-trip. For **`V1` (`msg_kind == 2`)**, all `ComputeBudget` instructions keep their varint payloads inline in `F1b`.
   - **Full-decoder `F1a`↔`F1b` cross-check (`A1` point 10, fail-closed):** After reading all `ix_count` instructions in `F1b`, the decoder MUST verify: (a) for `Legacy`/`V0`, `seen_first_limit == f1a.has_limit` and `seen_first_price == f1a.has_price`; (b) `actual_cb_ix_count == f1a.cb_ix_count` (counting tag `3` instructions only); and (c) `classify_cu_class(...) == f1a.cu_class`. Any discrepancy MUST be rejected.

| Tag | Variant | Wire Payload (strict minimal LEB128) |
| :-: | :--- | :--- |
| `0` | `Raw` | `bytes: Vec<u8>` |
| `1` | `UnknownSystem` | `bytes: Vec<u8>` (raw System ix not matching tags `0..=13`) |
| `2` | `UnknownVote` | `bytes: Vec<u8>` (raw Vote ix, including historical non-canonical TowerSync) |
| `3` | `ComputeBudget` | `cb_tag: varint u32`: `0 = Unused` (0 B), `1 = RequestHeapFrame(varint u32)`, `2 = SetComputeUnitLimit(varint u32)`, `3 = SetComputeUnitPrice(varint u64)`, `4 = SetLoadedAccountsDataSizeLimit(varint u32)` |
| `4` | `System` | `sys_tag: varint u32`: `0 = CreateAccount { lamports: varint u64, space: varint u64, owner: [u8; 32] }`, `1 = Assign { owner: [u8; 32] }`, `2 = Transfer { lamports: varint u64 }`, `3 = CreateAccountWithSeed { base: [u8; 32], seed: String, lamports: varint u64, space: varint u64, owner: [u8; 32] }`, `4 = AdvanceNonceAccount` (0 B), `5 = WithdrawNonceAccount { lamports: varint u64 }`, `6 = InitializeNonceAccount { authority: [u8; 32] }`, `7 = AuthorizeNonceAccount { authority: [u8; 32] }`, `8 = Allocate { space: varint u64 }`, `9 = AllocateWithSeed { base: [u8; 32], seed: String, space: varint u64, owner: [u8; 32] }`, `10 = AssignWithSeed { base: [u8; 32], seed: String, owner: [u8; 32] }`, `11 = TransferWithSeed { lamports: varint u64, from_seed: String, from_owner: [u8; 32] }`, `12 = UpgradeNonceAccount` (0 B), `13 = CreateAccountAllowPrefund { lamports: varint u64, space: varint u64, owner: [u8; 32] }` |
| `5` | `VoteCompactUpdateVoteState` | `update: ArchiveV2VoteStateUpdate` |
| `6` | `VoteCompactUpdateVoteStateSwitch` | `update: ArchiveV2VoteStateUpdate`, `switch_proof_hash: ArchiveV2VoteHashRef` |
| `7` | `VoteTowerSync` | `tower: ArchiveV2VoteTowerSync` |
| `8` | `VoteTowerSyncSwitch` | `tower: ArchiveV2VoteTowerSync`, `switch_proof_hash: ArchiveV2VoteHashRef` |

Where:
- `ArchiveV2VoteStateUpdate` = `root: Option<varint u64>`, `lockout_offsets: Vec<(offset: varint u64, confirmation_count: u8)>`, `hash: ArchiveV2VoteHashRef`, `timestamp: Option<zigzag i64>`.
- `ArchiveV2VoteTowerSync` = `update: ArchiveV2VoteStateUpdate`, `block_id_hash: ArchiveV2VoteHashRef`.
- `ArchiveV2VoteHashRef` = `0x00` (`Zero` = `[0u8; 32]`), `0x01 + block_id: varint u32` (`Block(block_id)` — resolves to `bank_hash` for `update.hash` and `block_id_hash` for `tower.block_id_hash`; **forbidden** on `switch_proof_hash`, `X3`), or `0x02 + [u8; 32]` (`Raw`).
- **Converter & live-writer normalization (`F2`/`S3`/`G1`):**
  - Both the Canonical V3 converter (`blockzilla-canonical-v3`) and the live archive writers (`ledger-archive`, `blockzilla-finalized-chunks`) bijectively normalize `Raw` payloads targeting `ComputeBudget`, `System`, or canonical `Vote` (`12..=15`) into typed tags `3`, `4`, and `5..=8` **strictly by round-trip proof** (`try_compact_hot_instruction_data` renders back with the production renderer and keeps `Raw` if any byte differs, `G2` point 5 / `N2`).
  - **Canonical `vote_hash_registry.bin` construction (`G1`):** The converter scans every vote instruction across the epoch in strict `(block_id, tx_index, ix_index)` order (both newly compacted raw votes and source typed votes with existing `Block(id)` refs). For each vote whose target slot (`root.unwrap_or(0) + sum(lockout_offsets.offset)`) is an in-epoch produced block `bid`: the first non-zero `bank_hash` / `block_id_hash` seen for `bid` defines row `bid` of `BZVHR002`; matching hashes become `ArchiveV2VoteHashRef::Block(bid)`; differing hashes or votes targeting slots outside the epoch remain `Raw([u8; 32])` (zero hashes become `Zero`; `switch_proof_hash` is never `Block`). Sources with raw votes and sources with pre-existing `Block` references therefore produce bit-identical Definitive V3 outputs.

**Reconstructing canonical `ArchiveV2HotMessagePayload` (`message_bytes`, `T10`, `W8`, `W10`):**
- **Joining `F1a` + `F1b` (`W10`):** Emit `variant: varint u32` (`0=Legacy, 1=V0, 2=V1`), `header: 3 B` (byte `0` = `f0.signature_counts[tx_index]`, bytes `1..=2` from `F1a`), `(config if V1: combining f1a.price, f1a.limit, and F1b v1_rem_mask fields)`, `account_keys: Vec<CompactPubkey>`, `recent_blockhash` (verbatim), `instructions: Vec<(program_id_index: u8 [from F1a], accounts: Vec<u8> [from F1b], data: ArchiveV2HotInstructionData [from F1b with first omitted CB limit/price restored from F1a])>`, `(address_table_lookups [from F1a] if V0)`. When materializing a V2-compatible `ArchiveV2HotBlockBlob`, map every block-local pubkey ID `lid` in `account_keys` and `address_table_lookups[i].account_key` to its epoch `registry.bin` ID `block_pubkey_ids[lid - 1]` (for `BZV3TX01`, map to tx-local IDs per §6.4).
- **Reconstructing raw Solana wire instruction bytes from `ArchiveV2HotInstructionData` (`W8`):**
  - Tags `0..=2` (`Raw`, `UnknownSystem`, `UnknownVote`): emit stored bytes verbatim.
  - Tag `3` (`ComputeBudget`): 1-byte `cb_tag`, followed by fixed LE payload (`0`: none; `1`/`2`/`4`: `u32` LE; `3`: `u64` LE).
  - Tag `4` (`System`): `sys_tag: u32` LE, followed by fields in table order (`u64` as 8-byte fixed LE, pubkeys as 32 raw bytes, each `String` seed as `byte_len: u64` LE followed by UTF-8 bytes).
  - Tags `5..=8` (`VoteCompactUpdateVoteState`, `*Switch`, `VoteTowerSync`, `*Switch`): `u32` LE (`12`, `13`, `14`, `15`); `root: u64` LE (**`u64::MAX` when `None`**); lockout count as Solana `short_u16`; for each lockout, `offset: varint u64` (LEB128) + `confirmation_count: u8`; `hash: [u8; 32]` (resolved); `timestamp`: `0x00` (`None`) or `0x01 + i64` LE; then 32-byte trailing hash(es): `switch_proof_hash` (tag 13), `block_id_hash` (tag 14), or **`block_id_hash` followed by `switch_proof_hash`** (tag 15).

**Frame 1 Deterministic Prediction State (`V5TxFrame1Predict::from_v5_f1a`, computed from `F0 + F1a` ALONE — `A1`/`F3`, `W7`):**
Let `sig_count = f0.signature_counts[tx_index]`, `ix_count = f1a.outer_program_indices.len()`, `cb_ix_count = f1a.cb_ix_count` (count of tag-`3` `ComputeBudget` instructions only; raw tag-`0` payloads targeting the ComputeBudget program count as `non_cb`), `non_cb_ix_count = ix_count - cb_ix_count`, and `writable_static = static_key_count - (num_readonly_signed + num_readonly_unsigned)`:
- **`cu_limit`:** `f1a.limit.map(|u| min(u, 1_400_000)).unwrap_or(min(non_cb_ix_count * 200_000, 1_400_000))`
- **`predicted_fee`:**
  - If `msg_kind == 2` (`V1`, `S3`): `sig_count * 5_000 + f1a.price.unwrap_or(0)` *(direct `priority_fee` in lamports)*
  - If `msg_kind ∈ {0, 1}` (`Legacy`/`V0`): `sig_count * 5_000 + f1a.price.map_or(0, |p| ceil(u128(cu_limit) * u128(p) / 1_000_000) as u64)` *(using the first `SetComputeUnitLimit` & first `SetComputeUnitPrice`)*
- **`predicted_cu`:**
  - `cu_class == 1` (`vote`): `2_100`
  - `cu_class == 2` (`single System`): `150 * (1 + cb_ix_count)`
  - `cu_class ∈ {0, 3}`: `0` *(no baseline; Frame 2 encodes unsigned `varint u64` directly)*

---

### 5.4 Frame 2 v5 — State & Balances (`O1` + `I3` + `I8`)

Exact top-level Frame 2 layout (no trailing bytes permitted after `state_arena`):

1. **`block_rewards: Option<ArchiveV2HotRewards>`:**
   - `0x00` if `None` (`rewards_kind == 0`).
   - `0x01`, followed by `num_partitions: Option<varint u64>` (`0x00` or `0x01 + varint u64`), followed by `reward_count: varint u64` (`<= 2,097,152`; `0` iff `rewards_kind == 1`, `>= 1` iff `rewards_kind == 2`), and `reward_count` `CompactReward` records:
     - `pubkey: CompactPubkey` (local ID in `1..=K_tx + K_rew`; `Raw` forbidden)
     - `lamports: zigzag i64`
     - `post_balance: varint u64`
     - `reward_type: zigzag i32` (`0 = Unspecified / null`, `1 = "Fee"`, `2 = "Rent"`, `3 = "Staking"`, `4 = "Voting"`)
     - **Commission union tag (`I3`, SIMD-0291 basis-points support):**
       - `0x00`: `commission = None, commission_bps = None`
       - `0x01, c: u8`: `commission = Some(c), commission_bps = None` *(historically mainnet `0..=1002`)*
       - `0x02, bps: varint u16`: `commission = None, commission_bps = Some(bps)` *(historically mainnet `1003+`)*
       - `0x03, c: u8, bps: varint u16`: `commission = Some(c), commission_bps = Some(bps)`
       *(All four tags are valid on any epoch; the epoch notes describe historical mainnet data.)*
   - *Streaming note (`I8`):* Readers can stream `CompactReward` records directly out of `frame2_bytes` without allocating a `Vec<CompactReward>` (critical for 1.3M-reward epoch-boundary blocks like epoch 650).
2. **`state_arena`:** `byte_len: varint u32`, followed by `byte_len` bytes containing one `CompactMetaStateV3` record for every transaction with `tx_flags & HAS_METADATA != 0` (in ascending `tx_index` order, maintaining block-scoped `sol_state` and `tok_state` across transactions; ALT loaded addresses live in `F1a`).

#### Per-Transaction `CompactMetaStateV3` Record (Exact Field Order)

- **Byte 0 — `mask: u8`:**
  - `bit 0`: `ERR` — `CompactTransactionError` present
  - `bit 1`: `CUSTOM_FEE` — `fee != predicted_fee`
  - `bit 2`: `LOADED_ADDRS` — **MUST be `0` in `BZV3 v5`** (fail-closed; V0 LUT loaded addresses live in `F1a`)
  - `bit 3`: `TOKEN_OPS` — explicit token balance delta ops present *(note: block-scoped `tok_state` prediction ALWAYS runs even when `bit 3 == 0`!)*
  - `bit 4`: `REWARDS` — per-tx rewards `Vec<CompactReward>` present
  - `bit 5`: `RETURN_DATA` — `CompactReturnData` (`program_id: CompactPubkey`, `data: Vec<u8>`) present
  - `bit 6`: `COMPUTE_UNITS` — `compute_units_consumed: Some(u64)` present
  - `bit 7`: `COST_UNITS` — `cost_units: Some(u64)` present

- **Fields emitted in strict order:**
  1. **`err`** *(if `bit 0`)*: `CompactTransactionError` (`tag: u8` in `0..=38`):
     - Unit tags: `0=AccountInUse`, `1=AccountLoadedTwice`, `2=AccountNotFound`, `3=ProgramAccountNotFound`, `4=InsufficientFundsForFee`, `5=InvalidAccountForFee`, `6=AlreadyProcessed`, `7=BlockhashNotFound`, `9=CallChainTooDeep`, `10=MissingSignatureForFee`, `11=InvalidAccountIndex`, `12=SignatureFailure`, `13=InvalidProgramForExecution`, `14=SanitizeFailure`, `15=ClusterMaintenance`, `16=AccountBorrowOutstanding`, `17=WouldExceedMaxBlockCostLimit`, `18=UnsupportedVersion`, `19=InvalidWritableAccount`, `20=WouldExceedMaxAccountCostLimit`, `21=WouldExceedAccountDataBlockLimit`, `22=TooManyAccountLocks`, `23=AddressLookupTableNotFound`, `24=InvalidAddressLookupTableOwner`, `25=InvalidAddressLookupTableData`, `26=InvalidAddressLookupTableIndex`, `27=InvalidRentPayingAccount`, `28=WouldExceedMaxVoteCostLimit`, `29=WouldExceedAccountDataTotalLimit`, `32=MaxLoadedAccountsDataSizeExceeded`, `33=InvalidLoadedAccountsDataSizeLimit`, `34=ResanitizationNeeded`, `36=UnbalancedTransaction`, `37=ProgramCacheHitMaxLimit`, `38=CommitCancelled`.
     - Payload tags: `8 = InstructionError(ix_idx: u8, CompactInstructionError)`, `30 = DuplicateInstruction(ix_idx: u8)`, `31 = InsufficientFundsForRent { account_index: u8 }`, `35 = ProgramExecutionTemporarilyRestricted { account_index: u8 }`.
     - **`CompactInstructionError`** (`tag: u8` in `0..=53`): `0=GenericError`, `1=InvalidArgument`, `2=InvalidInstructionData`, `3=InvalidAccountData`, `4=AccountDataTooSmall`, `5=InsufficientFunds`, `6=IncorrectProgramId`, `7=MissingRequiredSignature`, `8=AccountAlreadyInitialized`, `9=UninitializedAccount`, `10=UnbalancedInstruction`, `11=ModifiedProgramId`, `12=ExternalAccountLamportSpend`, `13=ExternalAccountDataModified`, `14=ReadonlyLamportChange`, `15=ReadonlyDataModified`, `16=DuplicateAccountIndex`, `17=ExecutableModified`, `18=RentEpochModified`, `19=NotEnoughAccountKeys`, `20=AccountDataSizeChanged`, `21=AccountNotExecutable`, `22=AccountBorrowFailed`, `23=AccountBorrowOutstanding`, `24=DuplicateAccountOutOfSync`, `25=Custom(code: varint u32)`, `26=InvalidError`, `27=ExecutableDataModified`, `28=ExecutableLamportChange`, `29=ExecutableAccountNotRentExempt`, `30=UnsupportedProgramId`, `31=CallDepth`, `32=MissingAccount`, `33=ReentrancyNotAllowed`, `34=MaxSeedLengthExceeded`, `35=InvalidSeeds`, `36=InvalidRealloc`, `37=ComputationalBudgetExceeded`, `38=PrivilegeEscalation`, `39=ProgramEnvironmentSetupFailure`, `40=ProgramFailedToComplete`, `41=ProgramFailedToCompile`, `42=Immutable`, `43=IncorrectAuthority`, `44=BorshIoError(msg: String)` *(JSON RPC rule: ALWAYS renders as the plain string `"BorshIoError"`, discarding `msg`, matching Agave 2.0+)*, `45=AccountNotRentExempt`, `46=InvalidAccountOwner`, `47=ArithmeticOverflow`, `48=UnsupportedSysvar`, `49=IllegalOwner`, `50=MaxAccountsDataAllocationsExceeded`, `51=MaxAccountsExceeded`, `52=MaxInstructionTraceLengthExceeded`, `53=BuiltinProgramsMustConsumeComputeUnits`.
  2. **`fee_delta`** *(if `bit 1`)*: `zigzag i64` = `fee.wrapping_sub(predicted_fee) as i64`. *(If `bit 1 == 0`, `fee = predicted_fee`.)*
  3. **`sol_balances`** *(always present; starts with 1-byte `hdr: u8`)*:
     - `hdr == 0x01` (`RawFallback`): `pre_balances: Vec<varint u64>`, `post_balances: Vec<varint u64>`. Does not mutate `sol_state`.
     - Otherwise (`(hdr & 1) == 0`, predicted mode using block-scoped `sol_state[pk] = last_post_balance`):
       - `has_pre_overrides = (hdr & (1 << 1)) != 0`
       - `sol_zero_sum = (hdr & (1 << 2)) != 0` *(v5)*
       - `ch_len_code = hdr >> 3` (`0..=30` = exact count; `31` followed by `ch_len: varint u32`)
       - **First-seen `pre` values (`W9`):** Walk `i` in `0..all_keys.len()` in index order; whenever `all_keys[i]` is not yet in `sol_state`, read `pre[i]: varint u64` and **insert into `sol_state` immediately** (so a duplicate occurrence of the same key later in `all_keys` reads nothing and reuses `sol_state`).
       - **Pre overrides** *(if `has_pre_overrides`)*: `ov_count: varint u32`, then `ov_count × (idx_or_gap: varint u32, delta: zigzag i64)` (first entry is raw `idx`, each subsequent entry is a strict gap `>= 1`; refuse `gap == 0` or `idx >= all_keys.len()`) → `pre[idx] = pre[idx].wrapping_add(delta as u64)`.
       - **Post changes:** Initialize `post = pre`. Read `ch_len × (idx_or_gap: varint u32, delta: zigzag i64)` (same first-value / `gap >= 1` rule; refuse `idx >= all_keys.len()`) → `post[idx] = pre[idx].wrapping_add(delta as u64)`.
       - **v5 Zero-Sum Reconstruction (`W9`)** *(if `sol_zero_sum`)*: Account `0` (fee payer) MUST NOT appear in `ch_len` (refuse `idx == 0`). Compute `post_0 = i128(pre[0]) - i128(fee) - sum(i128(emitted_deltas))` and **refuse any result outside `0..=u64::MAX`** (checked arithmetic, NOT wrapping).
       - Update `sol_state[all_keys[i]] = post[i]` for all `i`.
  4. **`token_balances`** *(prediction ALWAYS runs on every metadata tx, even when `mask` bit `3 == 0`!)*:
     - **Step A (Prediction, unconditional):** For every `i` in `0..all_keys.len()` where `all_keys[i]` is currently in `tok_state`, initialize `pre_map[i] = post_map[i] = tok_state[all_keys[i]]`.
     - **Step B (Delta ops, iff `mask` bit `3 == 1`):** Read `op_count: varint u32`.
       - If `op_count == u32::MAX` (`RawFallback`): clear predicted maps and read `pre_token_balances: Vec<CompactTokenBalance>`, `post_token_balances: Vec<CompactTokenBalance>` (where `CompactTokenBalance` = `{ account_index: varint u32, mint: Option<CompactPubkey>, owner: Option<CompactPubkey>, program_id: Option<CompactPubkey>, amount: varint u64, decimals: u8 }`). Does not mutate `tok_state`.
       - Otherwise, read `op_count` operations in strictly ascending `account_index` order (`idx_0 = raw_idx_0`, `idx_k = idx_{k-1} + gap_k` with `gap_k >= 1`; refuse `gap == 0` or `idx >= all_keys.len()`), each starting with `tag: u8`, `idx_or_gap: varint u32`, `op = tag & 0x07` (reserved tag bits: `bits 3..=7 MUST be 0`, except `op == 1` where `bits 5..=7 MUST be 0`):
         - `op == 0` (`Delta`): requires a predicted entry at `idx` (refuse if absent); `delta: zigzag i64` → `post.amount = pre.amount.wrapping_add(delta)`.
         - `op == 1` (`FirstSeen`): `kind = (tag >> 3) & 0x03` (`0=BothSame`, `1=BothDelta`, `2=PreOnly/Closed`, `3=PostOnly/Created`), `mint_idx: varint u32` (0-based index into Frame 0 `block_mints`), `owner: CompactPubkey` (`1..=K_tx`), `amount: varint u64`, plus `delta: zigzag i64` iff `kind == 1`.
         - `op == 2` (`Closed`): removes `idx` from `post_map` and removes `all_keys[idx]` from `tok_state`.
         - `op == 3` (`Absent`): removes `idx` from both `pre_map` and `post_map` without modifying `tok_state`.
         - `op == 4` (`Override`): `pmask: u8` (`bit 0 = has_pre`, `bit 1 = has_post`, `bits 2..=7 = 0` fail-closed). Clears any predicted `pre`/`post` at `idx`, then for each present side reads **`TokenAcctState`** in exact field order: `mint: Option<CompactPubkey>`, `owner: Option<CompactPubkey>`, `program_id: Option<CompactPubkey>`, **`decimals: u8`, `amount: varint u64`** *(note: `decimals` precedes `amount`, unlike `CompactTokenBalance`!)*. Updates or removes `tok_state` from `post`.
         - `op == 5` *(v5, `ZeroSumDelta`)*: requires a predicted entry at `idx`; 0 extra bytes. Computes `other_sum = sum(i128(post[j].amount) - i128(pre[j].amount))` **strictly over indices `j < idx` that have BOTH `pre` and `post` with the same mint as `idx`**; sets `post.amount = i128(pre.amount) - other_sum` and **refuses any result outside `0..=u64::MAX`** (`W9`).
         - `op == 6` *(v5, `ZeroSumFirstSeen`)*: `mint_idx: varint u32`, `owner: CompactPubkey`, `pre_amount: varint u64` (0 delta bytes; `kind = 1` implied; computes `post.amount = i128(pre_amount) - other_sum` using the exact same `j < idx` both-present matching-mint rule, refusing results outside `0..=u64::MAX`).
     - Materialize `pre_token_balances` and `post_token_balances` in strictly ascending `account_index` order and update `tok_state` from reconstructed `post` (removing closed entries).
  5. **`tx_rewards`** *(if `bit 4`)*: `Vec<CompactReward>` (pubkeys as local IDs in `1..=K_tx`).
  6. **`return_data`** *(if `bit 5`)*: `program_id: CompactPubkey` (`1..=K_tx`), `data: Vec<u8>`.
  7. **`compute_units_consumed`** *(if `bit 6`)*:
     - When `tx_pred.predicted_cu != 0`: `delta: zigzag i64` → `cu = tx_pred.predicted_cu.wrapping_add(delta as u64)`.
     - Otherwise: `cu: varint u64`.
  8. **`cost_units`** *(if `bit 7`)*:
     - `pred_cost = cu_opt.unwrap_or(0) + sig_count * 720 + (writable_static + loaded_writable.len()) * 300`; read `delta: zigzag i64` → `cost_units = pred_cost.wrapping_add(delta as u64)`.

---

### 5.5 Frame 3 v5 — Execution Trace (`O1`: Key Patching & Log Prediction)

Frame 3 concatenates `(inner_instructions, logs)` for every transaction with `tx_flags & HAS_METADATA != 0` (no trailing bytes permitted). Frame 3 v5 requires the transaction's resolved `all_keys` (32-byte keys from Frame 0 + `registry.bin`), `top_prog_lids` (from `F1a`), `tx_pred.cu_limit` (from `F1a`), and `meta.compute_units_consumed` (from `F2`).

#### 5.5.1 `v5_patched_bytes` Primitive (Used in CPI `ix.data` and `DataTable.bytes`)
Replaces any 32-byte slice matching one of the **same transaction's** account keys (`all_keys[acct_idx]`) with a compact `(gap, acct_idx)` varint pair (2 bytes when both `< 128`):
- Read `hdr: varint u32`: `total_len = hdr >> 1` (max `< 2^31`, `X8`), `has_patches = (hdr & 1) != 0`.
- If `!has_patches`: read `total_len` literal bytes directly.
- If `has_patches`:
  - `patch_count: varint u32` (MUST be `>= 1`, `patch_count * 32 <= total_len`)
  - `patch_count` pairs of `(gap: varint u32, acct_idx: varint u32)` where `sum(gap) <= total_len - patch_count * 32` (`X7`) and `acct_idx < all_keys.len()`.
  - `residual`: `total_len - patch_count * 32` remaining literal bytes.
  - **Encoder rule (`W14`):** Greedy left-to-right non-overlapping scan over `data`; on a 32-byte match against `all_keys`, emit the **highest** matching `acct_idx` (differs only if `all_keys` contains duplicate keys) and advance 32 bytes.
  - **Reconstruction:** Walk patches copying `gap` bytes from `residual` then 32 bytes from resolved `all_keys[acct_idx]`, then copy any trailing `residual` bytes. Output length is always `total_len`. Inline `Raw` pubkeys are forbidden (`X7`).

#### 5.5.2 `inner_instructions` (`Option<Vec<CompactInnerInstructions>>`)
- `0x00` = `None`. The writer sets row bit `27` (`INCOMPLETE_METADATA`) for every transaction with this value (there is no fees-only exception, `W5`).
- `0x01`, followed by `group_count: varint u32`, and for each group (in ascending top-level `index` order):
  - `index: varint u32` (top-level instruction index)
  - `ix_count: varint u32`, and for each CPI instruction:
    - `program_id_index: varint u32` (index into `all_keys`)
    - `accounts: Vec<u8>` (`len: varint u32` + raw account index bytes)
    - `data: v5_patched_bytes`
    - `stack_height: Option<varint u32>` (`0x00` or `0x01 + varint u32`)
  - Append `(group_index = index, prog_local_id = all_keys[program_id_index], stack_height)` to `cpi_trace` (used immediately by `V5LogState`).

#### 5.5.3 `logs` (`Option<CompactLogStream>`) & `V5LogState` State Machine (`W4`)
- `0x00` = `None`.
- `0x01`, followed by:
  1. `ev_count: varint u32`, then `ev_count` log events (`ev_tag: varint u32` + payload). Every `CompactPubkey` inside any `LogEvent` MUST be a local ID in `1..=K_tx` (`Raw` and reward-only IDs rejected on both full and direct decoders, `X7`).
  2. `strings: StringTable` = `lengths: Vec<varint u32>`, `bytes: Vec<u8>` (UTF-8 strings concatenated tightly; `sum(lengths) == bytes.len()` and every slice MUST be valid UTF-8).
  3. `data: DataTable` = **`arrays: Vec<varint u32>`** (chunk count per `DataId`), **`chunk_lengths: Vec<varint u32>`** (byte length per chunk; `sum(arrays) == chunk_lengths.len()`), and **`bytes: v5_patched_bytes`** (`total_len == sum(chunk_lengths)`). When rendering `DataId`, its `chunk_count` slices are individually base64-encoded (standard padded alphabet) and joined with single ASCII spaces `' '`.

**`V5LogState` exact rules (`W4`):**
- **Reset per transaction:** `top_idx = 0`, `cpi_idx = 0`, `cur_group = 0`, `has_group = false`, `call_stack = []`, `meter_remaining = sub_remaining = tx_pred.cu_limit`, `depth1_consumed = 0`, `tx_cu = meta.compute_units_consumed` (`None` if Frame 2 mask bit 6 is `0`).
- **Predicted `Invoke` (`exp_depth`, `exp_lid`):** `exp_depth = min(call_stack.len() + 1, 255)`.
  - If `exp_depth == 1`: `exp_lid = top_prog_lids[top_idx]` if `top_idx < top_prog_lids.len()` and `top_prog_lids[top_idx] != 0`, else no prediction.
  - Else (`exp_depth >= 2`): a prediction exists iff `has_group`, `cpi_idx < cpi_trace.len()`, `cpi_trace[cpi_idx].group_index == cur_group`, `cpi_trace[cpi_idx].prog_local_id != 0`, and `cpi_trace[cpi_idx].stack_height` is `None` or `Some(exp_depth)`.
- **On any `Invoke` (tag `14` with stored `depth`, or tag `64` with `exp_depth`):**
  - If `depth == 1`: set `call_stack = [prog_lid]`, `cur_group = top_idx`, `has_group = true`; increment `top_idx` iff `top_idx < top_prog_lids.len()`; advance `cpi_idx` while `cpi_trace[cpi_idx].group_index < cur_group`; set `sub_remaining = meter_remaining`.
  - Else (`depth != 1`): if `has_group && cpi_idx < cpi_trace.len() && cpi_trace[cpi_idx].group_index == cur_group && cpi_trace[cpi_idx].prog_local_id == prog_lid` (do NOT compare `stack_height` here), increment `cpi_idx`; then push `prog_lid` onto `call_stack`.
- **Predicted `Consumed` (`exp_prog`, `exp_limit`, `exp_used`):**
  - `exp_prog = call_stack.last()` (absent if stack empty or top ID is `0`).
  - `exp_limit = meter_remaining` if `call_stack.len() <= 1`, else `sub_remaining`.
  - `exp_used = Some((tx_cu as u32).saturating_sub(depth1_consumed))` **iff** `call_stack.len() == 1`, `top_prog_lids.len() > 0`, `top_idx == top_prog_lids.len()`, and `tx_cu` is `Some(v)` with `v <= u32::MAX`; otherwise `None`.
  - On any `Consumed` (`16` or `66..=69`): if `call_stack.len() <= 1`, `meter_remaining = limit.saturating_sub(used)` and `depth1_consumed = depth1_consumed.saturating_add(used)`; else `sub_remaining = limit.saturating_sub(used)`.
- **Pop:** On `Success` (`18`/`65`), `Failure` (`20`/`70`), or `FailureCustomProgramError` (`22`/`71`), pop `call_stack` if `call_stack.last() == Some(prog_lid)`.
- **Fail-closed refusals:** Readers MUST reject tag `64` without `exp_lid`, tags `65..=72` with an empty `call_stack` or top ID `0`, and tags `67`/`69` without `exp_used`.

**v5 Predicted Log Tags (`64..=72`, emitted whenever predictions hit):**

| Tag | Reconstructs Standard Tag | Wire Payload | Predicted Fields |
| :-: | :--- | :--- | :--- |
| **`64`** | `14` (`Invoke`) | *(0 bytes)* | `program = exp_lid`, `depth = exp_depth` |
| **`65`** | `18` (`Success`) | *(0 bytes)* | `program = call_stack.top()` |
| **`66`** | `16` (`Consumed`) | `used: varint u32` | `program = exp_prog`, `limit = exp_limit` |
| **`67`** | `16` (`Consumed`) | *(0 bytes)* | `program = exp_prog`, `limit = exp_limit`, `used = exp_used` |
| **`68`** | `16` (`Consumed`) | `used: varint u32`, `limit_delta: zigzag i64` | `program = exp_prog`, `limit = exp_limit + limit_delta` |
| **`69`** | `16` (`Consumed`) | `limit_delta: zigzag i64` | `program = exp_prog`, `used = exp_used`, `limit = exp_limit + limit_delta` |
| **`70`** | `20` (`Failure`) | `reason: varint u32` (`StrId`) | `program = call_stack.top()` |
| **`71`** | `22` (`FailureCustomProgramError`) | `code: varint u32` | `program = call_stack.top()` |
| **`72`** | `30` (`Return`) | `data_id: varint u32` (`DataId`) | `program = call_stack.top()` |

**Standard `LogEvent` Tags (`0..=45`, `5-10`):**
All `StrId` and `DataId` indices MUST be validated against `strings.len()` and `data.len()` before rendering (`X1`).

| Tag | Variant | Payload | Rendered Log Line |
| :-: | :--- | :--- | :--- |
| `0` | `System` | `SystemProgramLog` (Wincode enum) | `sys.render(st, pk)` |
| `1` | `LogTruncated` | *(0 B)* | `Log truncated` |
| `2` | `StakeMergingAccounts` | *(0 B)* | `Merging stake accounts` |
| `3` | `LoaderUpgradedProgram` | `program: CompactPubkey` | `Upgraded program <pk>` |
| `4` | `LoaderFinalizedAccount` | `account: CompactPubkey` | `Finalized account <pk>` |
| `5` | `ProgramLog` | `ProgramLog` (Wincode enum) | `Program log: <pl>` *(or `Program log:` if `<pl>` empty)* |
| `6` | `ProgramLogError` | `msg: StrId` | `Program log: Error: <msg>` |
| `7` | `ProgramIdLog` | `program: CompactPubkey`, `log: ProgramLog` | `Program <pk> log: <pl>` *(or `Program <pk> log:` if empty)* |
| `8` | `ProgramPlainLog` | `ProgramLog` (Wincode enum) | `<pl>` |
| `9` | `ProgramAccountNotWritable` | *(0 B)* | `Program account not writeable` |
| `10` | `ProgramIdMismatch` | *(0 B)* | `Program id mismatch` |
| `11` | `ProgramNotUpgradeable` | *(0 B)* | `Program not upgradeable` |
| `12` | `ProgramAndProgramDataAccountMismatch` | *(0 B)* | `Program and ProgramData account mismatch` |
| `13` | `ProgramWasExtendedInThisBlockAlready` | *(0 B)* | `Program was extended in this block already` |
| `14` | `Invoke` | `program: CompactPubkey`, `depth: u8` | `Program <pk> invoke [<depth>]` |
| `15` | `BpfInvoke` | `program: CompactPubkey` | `Call BPF program <pk>` |
| `16` | `Consumed` | `program: CompactPubkey`, `used: varint u32`, `limit: varint u32` | `Program <pk> consumed <used> of <limit> compute units` |
| `17` | `BpfConsumed` | `used: varint u32`, `limit: varint u32` | `BPF program consumed <used> of <limit> units` |
| `18` | `Success` | `program: CompactPubkey` | `Program <pk> success` |
| `19` | `BpfSuccess` | `program: CompactPubkey` | `BPF program <pk> success` |
| `20` | `Failure` | `program: CompactPubkey`, `reason: StrId` | `Program <pk> failed: <reason>` |
| `21` | `BpfFailure` | `program: CompactPubkey`, `reason: StrId` | `BPF program <pk> failed <reason>` |
| `22` | `FailureCustomProgramError` | `program: CompactPubkey`, `code: varint u32` | `Program <pk> failed: custom program error: 0x<code:x>` |
| `23` | `BpfFailureCustomProgramError` | `program: CompactPubkey`, `code: varint u32` | `BPF program <pk> failed custom program error: 0x<code:x>` |
| `24` | `FailureInvalidAccountData` | `program: CompactPubkey` | `Program <pk> failed: invalid account data for instruction` |
| `25` | `BpfFailureInvalidAccountData` | `program: CompactPubkey` | `BPF program <pk> failed invalid account data for instruction` |
| `26` | `FailureInvalidProgramArgument` | `program: CompactPubkey` | `Program <pk> failed: invalid program argument` |
| `27` | `BpfFailureInvalidProgramArgument` | `program: CompactPubkey` | `BPF program <pk> failed invalid program argument` |
| `28` | `FailedToComplete` | `reason: StrId` | `Program failed to complete: <reason>` |
| `29` | `CustomProgramError` | `code: varint u32` | `custom program error: 0x<code:x>` |
| `30` | `Return` | `program: CompactPubkey`, `data: DataId` | `Program return: <pk> <b64_chunks>` |
| `31` | `Data` | `data: DataId` | `Program data: <b64_chunks>` |
| `32` | `Consumption` | `units: varint u32` | `Program consumption: <units> units remaining` |
| `33` | `CbRequestUnits` | `units: varint u32` | `Program ComputeBudget111111111111111111111111111111 request units <units>` |
| `34` | `ProgramNotDeployed` | `program: Option<CompactPubkey>` | `Program <pk> is not deployed` / `Program is not deployed` |
| `35` | `ProgramNotCached` | `program: Option<CompactPubkey>` | `Program <pk> is not cached` / `Program is not cached` |
| `36` | `UnknownProgram` | `program: StrId` | `Unknown program <program>` |
| `37` | `UnknownAccount` | `account: StrId` | `Instruction references an unknown account <account>` |
| `38` | `VerifyEd25519` | *(0 B)* | `VerifyEd25519` |
| `39` | `VerifySecp256k1` | *(0 B)* | `VerifySecp256k1` |
| `40` | `RuntimeWritablePrivilegeEscalated` | `account: CompactPubkey` | `<pk>'s writable privilege escalated` |
| `41` | `RuntimeSignerPrivilegeEscalated` | `account: CompactPubkey` | `<pk>'s signer privilege escalated` |
| `42` | `RuntimeAccountOwnerBalanceVerificationFailed` | `account: CompactPubkey` | `failed to verify account <pk> instruction spent from the balance of an account it does not own` |
| `43` | `CloseContextState` | *(0 B)* | `CloseContextState` |
| `44` | `Plain` | `text: StrId` | `<text>` |
| `45` | `Unparsed` | `text: StrId` | `<text>` |

*(All nested `SystemProgramLog` and `ProgramLog` enum tags, fields, and exact rendered strings are specified byte-for-byte in **[Appendix A](#appendix-a--systemprogramlog--programlog-wirerender-tables-w3)** below and defined in [`crates/parser/blockzilla-program-logs/src/program_logs/`](../crates/parser/blockzilla-program-logs/src/program_logs/). Note `X9`: `RecordLog::ReallocatingPlusBytesDebug` renders `reallocating +<bytes> bytes` verbatim without quotes, and `MemoLog::MemoLenAndDebug` renders `Memo (len <len>): <memo>` verbatim without adding quotes.)*

---

### 5.6 End-to-End Block Reconstruction Algorithm (Third-Party Reader Checklist)

To decode block `slot` from an epoch directory:
1. Read `slot_offsets.bin[0..128]` (`BZSLOF3!`) and validate magic, version `3`, required flags (`CANONICAL_V3`, `COMPACT_HOT_PAYLOAD`, `INLINE_SIGNATURES`, `FRAME0_V4 ^ FRAME0_V5`), `vote_hash_row_len ∈ {0, 32, 64}`, `zstd_level ∈ {-1, 3, 6}`, and zero reserved bytes `[118..128)`.
2. Read the 32-byte row at `128 + (slot - first_slot) * 32`. If all zero, the slot was skipped.
3. Derive `parent_slot`, `block_height`, `block_time`, `blockhash_id`, `previous_blockhash_id`, `shard_id`, `byte_offset`, `frames_len`, and `compressed_len` (`1..=96 MiB`) using Section 3.
4. Read `[byte_offset .. byte_offset + compressed_len)` from `blocks-{shard_id:03}.zstd` (or `blocks.zstd`), split at `frames_len` into `frames_zstd` and `raw_sigs` (`signature_count * 64 B`).
5. Decompress Frame 0 (`frames_zstd[0..f0_len]`), decode `BZV3 v5`, verify `f0.slot == slot`, `0 < f0.frame1a_compressed_len < f1_len`, `sum(f0.signature_counts) == row.signature_count`, and confirm no trailing bytes.
6. Verify the RFC 8878 compressed size of the first Zstd frame inside `frames_zstd[f0_len .. f0_len + f1_len]` equals `f0.frame1a_compressed_len`, and the second Zstd frame consumes the exact remainder `f1_len - f0.frame1a_compressed_len` (`B1`/`B2`).
7. Resolve 32-byte pubkeys from `registry.bin` at `(id - 1) * 32` for `f0.block_pubkey_ids` (and `f0.reward_only_pubkey_ids` if rewards are requested); resolve `[prev_bh, cur_bh]` + `f0.block_blockhash_ids` from `blockhash_registry.bin`; resolve `f0.block_vote_refs` from `vote_hash_registry.bin` (if `vote_hash_row_len != 0`).
8. Decompress Frame 1a (`[f0_len .. f0_len + f1a_zlen]`) for `tx_flags`, fee/CU metadata (`F3`), static keys, V0 LUTs + ALT cache, and `outer_program_indices`, computing `V5TxFrame1Predict::from_v5_f1a` per tx. *(Per-tx account scanners stop after Frame 1a; complete SOL/fee/CU/token/reward scanners skip Frame 1b and jump straight to step 9!)*
9. Decompress Frame 1b (`[f0_len + f1a_zlen .. f0_len + f1_len]`) for instruction bodies & Alpenglow markers, restoring first omitted `SetComputeUnitLimit` / `SetComputeUnitPrice` (Legacy/V0) and V1 `config` fields from Frame 1a, and verifying exact `F1a`↔`F1b` agreement (`A1` point 10).
10. Decompress Frame 2 (`block_rewards` + `state_arena`), verifying `mask & LOADED_ADDRS == 0` and reconstructing `fee`, SOL balances (checked v5 zero-sum), token balances (unconditional prediction + checked v5 zero-sum), `compute_units_consumed`, and `cost_units`.
11. Decompress Frame 3 (`inner_instructions` + `logs`), expanding `v5_patched_bytes` using resolved transaction `all_keys` and replaying `V5LogState` to decode tags `64..=72`, rejecting raw/reward-only key IDs (`X7`), validating all `StringTable`/`DataTable` references (`X1`), and confirming no trailing bytes.
12. Slice `raw_sigs` into per-tx signature vectors using `f0.signature_counts` and resolve all 1-based local pubkey IDs via Frame 0's resolved key array.

---

# Part II — Ephemeral Serving Wire Formats (Never Stored on Disk)

## 6. Serving Wire Formats (`BZV3FRM1`, `BZV3RSV1`, `BZV3TX01`, `BZV3RES1`)

> **Important:** None of the formats in Section 6 are stored on disk in archive epochs. `BZV3FRM1`, `BZV3RSV1`, and `BZV3TX01` are constructed on-the-fly in memory by the Cloudflare Worker for `.bin` HTTP clients; `BZV3RES1` is the internal packed response returned by the `bz-2` resolution service to the Worker.

### 6.1 `BlockzillaGetBlockBundleV1` Envelope (`GET /block/:slot.bin`)
Serialized using **Wincode strict minimal LEB128** (`6-2`):

| # | Field | Wire Encoding | Notes |
| :-: | :--- | :--- | :--- |
| 1 | `version` | `varint u16` | `1` |
| 2 | `slot` | `varint u64` | Block slot |
| 3 | `hot_block_encoding` | `u8` | `0=Wincode`, `1=ZstdWincode`, **`2=V3StoredFrames` (`BZV3FRM1`)**, `3=V3ResolveInfo` |
| 4 | `hot_block` | `Vec<u8>` (`len: varint u32` + bytes) | Encoded block payload (`BZV3FRM1` for V3) |
| 5 | `block_access_encoding` | `u8` | **`3=V3ResolveInfo` (`BZV3RSV1`)** for V3 (or `0` when `?resolve=skip`) |
| 6 | `block_access` | `Option<Vec<u8>>` (`0x00` or `0x01 + len: varint u32 + bytes`) | `BZV3RSV1` resolve payload (`0x00` when `?resolve=skip`; client then resolves keys from its own `registry.bin`) |

### 6.2 `BZV3FRM1` — Stored-Frames Block Payload (`72 B` Fixed LE Header + Verbatim `[F0..F3]`)

Prepended in RAM by the Worker so the client receives verbatim compressed `[F0][F1a][F1b][F2][F3]` frames (2.3–2.5× smaller on wire than uncompressed Wincode; Worker decodes only Frame 0):

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3FRM1"` |
| `8` | `8` | `u64` | `slot` | Derived from `BZSLOF3!` |
| `16` | `8` | `u64` | `parent_slot` | Derived from `BZSLOF3!` (sent on wire because client lacks `slot_offsets.bin`) |
| `24` | `4` | `u32` | `blockhash_id` | Derived from `BZSLOF3!` |
| `28` | `4` | `u32` | `previous_blockhash_id` | Derived from `BZSLOF3!` |
| `32` | `8` | `i64` | `block_time` | `i64::MIN` = `None` |
| `40` | `8` | `u64` | `block_height` | `u64::MAX` = `None` |
| `48` | `4` | `u32` | `reward_count` | **Not a count (`W16`).** Strictly `0` (row `rewards_kind ∈ {0, 1}`) OR **`0xFFFF_FFFF` (`u32::MAX` = `ARCHIVE_V3_REWARD_COUNT_DEFERRED`)** when `rewards_kind == 2` and the exact count lives in Frame 2 (`6-3`/`X12`). Clients MUST treat `u32::MAX` as "deferred to Frame 2", never as `4,294,967,295` rewards! |
| `52` | `16` | `[u32; 4]` | `frame_zlens` | `[f0_zlen, f1_zlen, f2_zlen, f3_zlen]` (`f1_zlen = f1a_zlen + f1b_zlen` in `BZV3 v5`) |
| `68` | `4` | `u32` | `flags` | `bit 0 = HAS_REWARDS_ENVELOPE`; **`bit 1 = INCOMPLETE_METADATA`** (`X13`, mirrors `BZSLOF3!` row bit 27 so WASM filters never skip incomplete blocks); `bits 2..=31 = 0` |
| `72` | `sum(frame_zlens)` | `[u8]` | `frames` | Verbatim compressed `[F0][F1a][F1b][F2][F3]` bytes. No trailing bytes permitted. |

### 6.3 `BZV3RSV1` — Flat ID-Free Block Resolve Info (`92 B` Fixed LE Header + Contiguous Arrays)

Replaces `(id, [u8; 32])` mapping pairs with pure flat `[u8; 32]` arrays aligned with Frame 0's sorted ID lists:

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3RSV1"` |
| `8` | `4` | `u32` | `flags` | `bit 0 = HAS_REWARD_PUBKEYS`; `bit 1 = HAS_SIGNATURE_COUNTS` (legacy v2 F0 only); `bits 2..=31 = 0` |
| `12` | `32` | `[u8; 32]` | `blockhash` | Resolved blockhash |
| `44` | `32` | `[u8; 32]` | `previous_blockhash` | Resolved previous blockhash |
| `76` | `4` | `u32` | `pubkey_count` | Count of `[u8; 32]` entries in `pubkeys` (`<= 4,194,304`) |
| `80` | `4` | `u32` | `blockhash_count` | Count of `[u8; 32]` entries in `blockhashes` (`== f0.block_blockhash_ids.len()`, `<= 4,194,304`) |
| `84` | `4` | `u32` | `vote_hash_count` | Count of `[u8; 32]` entries in `vote_hashes` (`<= 4,194,304`) |
| `88` | `4` | `u32` | `sig_bytes_len` | Byte length of raw `signatures` (`total_sigs * 64`, multiple of `64`, `<= 33,554,432`) |
| `92` | var | arrays | payload | Flat `pubkeys`, `blockhashes`, `vote_hashes`, `signatures`, optional `(tx_count: u32 LE, signature_counts: [u8; tx_count])`. No trailing bytes permitted. |

**Exact Key & Vote-Hash Alignment Rules (`6-5`):**
- **`pubkeys` order:** When `HAS_REWARD_PUBKEYS == 0`, `pubkeys` aligns 1:1 with `f0.block_pubkey_ids` (tx local IDs `1..=K_tx`). When **`HAS_REWARD_PUBKEYS == 1`**, `pubkeys` aligns 1:1 with **`f0.all_pubkey_ids_sorted()`** (the ascending epoch-ID merge of `f0.block_pubkey_ids` and `f0.reward_only_pubkey_ids` — NOT `[block_pubkey_ids, reward_only_pubkey_ids]` concatenation!). Readers map local ID `lid` to `pubkeys` by finding `epoch_id` in `all_pubkey_ids_sorted()` (using a two-pointer merge over `block_pubkey_ids` and `reward_only_pubkey_ids` in `O(K_tx + K_rew)`).
- **`vote_hashes` count & order:** Walk `f0.block_vote_refs` in order; for each entry, append `bank_hash` if `(presence_mask & 1) != 0`, then `block_id_hash` if `(presence_mask & 2) != 0`. Total count MUST equal `vote_hash_count`.

### 6.4 `BZV3TX01` — Single-Transaction Bundle (`40 B` Fixed LE Header + Flat Tx Resolve Info)

Produced on-the-fly by the Worker on `GET /v1/block/:slot/:txIndex.bin` (`6-6`, `6-8`, `W1`):

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3TX01"` |
| `8` | `1` | `u8` | `flags` | `0=MSG_V0`, `1=MSG_V1`, `2=HAS_METADATA`, `3=HAS_ERROR`, `4=HAS_RESOLVE_INFO`, `5=HAS_BLOCK_TIME`, `6=HAS_RECENT_BLOCKHASH`, `7=0` |
| `9` | `1` | `u8` | `signature_count` | Number of 64 B signatures |
| `10` | `2` | `u16` | `static_account_count` | Leading entries in `resolve_info.pubkeys` that are `static_account_keys` in tx order |
| `12` | `8` | `u64` | `slot` | Block slot |
| `20` | `8` | `i64` | `block_time` | `i64::MIN` if `HAS_BLOCK_TIME == 0` (note: a stored `block_time` of `0` becomes `None` here) |
| `28` | `4` | `u32` | `tx_index` | 0-based transaction index in block |
| `32` | `4` | `u32` | `message_len` | Byte length of Wincode LEB128 `ArchiveV2HotMessagePayload` (`1..=262,144`, reconstructed per §5.3) |
| `36` | `4` | `u32` | `metadata_len` | Byte length of Wincode LEB128 `CompactMetaV1` (`0` if `HAS_METADATA == 0`, `<= 8,388,608`) |
| `40` | var | payload | body | `signatures` (`sig_count × 64 B`), `message_bytes`, `metadata_bytes`, optional `resolve_info`. No trailing bytes permitted. |

**Tx-local IDs & `CompactMetaV1` Layout (`6-6`, `W1`):**
- **When `HAS_RESOLVE_INFO == 1`:** `resolve_info` is: `pubkey_count: u32 LE` (`<= 65,536`), `vote_hash_count: u16 LE` (`<= 1,024`), `pubkeys: [[u8; 32]; pubkey_count]`, optional `recent_blockhash: [u8; 32]` (iff `HAS_RECENT_BLOCKHASH == 1`), and `vote_hashes: [(mask: u8, optional bank_hash: [u8; 32], optional block_id_hash: [u8; 32]); vote_hash_count]` (`mask` bits `2..=7 == 0`). Every `CompactPubkey::Id(id)` inside `message_bytes` and `metadata_bytes` is a **1-based index into `resolve_info.pubkeys`** (`1..=static_account_count` = `static_account_keys` in tx order; remaining IDs = LUT/meta/log keys in encounter order). Any `OwnedCompactRecentBlockhash::Id(_)` resolves to `resolve_info.recent_blockhash`. **Vote hash index (`W1`):** `ArchiveV2VoteHashRef::Block(n)` is **1-based** here — it resolves to `resolve_info.vote_hashes[n - 1]`, and `n == 0` MUST be rejected as an error!
- **When `HAS_RESOLVE_INFO == 0` (`?resolve=skip`):** all pubkey, blockhash, and vote-hash IDs remain **epoch IDs** (`registry.bin`, `blockhash_registry.bin`, epoch `block_id`), NOT tx-local IDs.
- **`CompactMetaV1` Wincode LEB128 field order** (used in `BZV3TX01.metadata_bytes` and `BZRMO001` replay overlays):
  1. `err: Option<CompactTransactionError>`
  2. `fee: varint u64`
  3. `pre_balances: Vec<varint u64>`
  4. `post_balances: Vec<varint u64>`
  5. `inner_instructions: Option<Vec<CompactInnerInstructions>>`
  6. `logs: Option<CompactLogStream>` *(unpatched `DataTable.bytes`, no v5 tags `64..=72`)*
  7. `pre_token_balances: Vec<CompactTokenBalance>`
  8. `post_token_balances: Vec<CompactTokenBalance>`
  9. `rewards: Vec<CompactReward>`
  10. `loaded_writable_addresses: Vec<CompactPubkey>`
  11. `loaded_readonly_addresses: Vec<CompactPubkey>`
  12. `return_data: Option<CompactReturnData>`
  13. `compute_units_consumed: Option<varint u64>`
  14. `cost_units: Option<varint u64>`

### 6.5 Documented `getBlock` REST / JSON-RPC Differences vs Vanilla Solana RPC (`6-7`)
1. Omitting `encoding` on JSON-RPC `getBlock` defaults to `"base64"` (JSON-RPC `getBlock` serves `"base64"` only).
2. `maxSupportedTransactionVersion` is validated (`0 | 1 | 2`), while the cached `/v1/block/:slot.json` payload serves all versions in one cache entry.
3. Skipped slots return `{"jsonrpc":"2.0","result":null,"id":...}` on JSON-RPC and HTTP `404` (`block_unavailable`) on `/v1/block/:slot.bin` (rather than Solana RPC errors `-32007`/`-32009`).
4. `numRewardPartitions: null` is emitted when reward partitions are absent and rewards are requested; when `rewards: false`, both `rewards` and `numRewardPartitions` are omitted.
5. JSON-RPC accepts only `transactionDetails: "full"` and commitments `"finalized"` / `"confirmed"` (other values return `-32602`; error `-32015` is not emitted).
6. A stored `blockTime` of `0` renders as `null`.

### 6.6 `BZV3RES1` — Internal Resolver Packed Response (`GET /v1/block/{slot}`, `6-7`/`R10`)
Returned by the `bz-2` resolution service when requested with `Accept: application/vnd.blockzilla.v3-slot-resolution` (max `80 MiB`; all fixed integers little-endian; no trailing bytes permitted):
1. `magic`: `b"BZV3RES1"` (8 B)
2. `locator_len: u32` (`1..=4,096`) + Wincode LEB128 `LocatorV1`: `{ version: varint u16, source_prefix: String, generation: String, epoch: varint u64, row: (block_id: varint u32, slot: varint u64, compressed_offset: varint u64, compressed_len: varint u32, uncompressed_len: varint u32, tx_count: varint u32, first_tx_ordinal: varint u64, first_signature_ordinal: varint u64, signature_count: varint u32), parent_slot: varint u64, blockhash: [u8; 32], previous_blockhash: [u8; 32], message_schema: u8, metadata_schema: u8, blocks_file: (length: varint u64, etag: String), sigs_file: (length: varint u64, etag: String) }`
3. `frame0_compressed_len: u32`, `slot_stored_lens: [u32; 3]` (`[f1_len, f2_len, f3_len]`)
4. `flags: u8`: `bit 0 = HAS_REWARDS_ENVELOPE`, `bit 1 = HAS_BLOCK_TIME`, `bit 2 = HAS_BLOCK_HEIGHT`, `bit 3 = INLINE_SIGNATURES`, `bit 4 = BLOCKS_SHORT_NAME`, `bit 5 = SHARDED_BLOCKS`, `bit 6 = INCOMPLETE_METADATA` (`X13`), `bit 7 = 0`
5. Conditional fixed fields: `shard_id: u16` (if bit 5), `block_time: i64` (if bit 1), `block_height: u64` (if bit 2)
6. `reward_count: u32` (`0` or `u32::MAX` deferred marker), `refs_sha256: [u8; 32]` (`SHA-256` commitment over `b"BZV3REF1"` + slot/parent/hashes + `all_pubkey_ids_sorted()` + blockhashes + vote refs + signature counts)
7. RLE `signature_counts`: `run_count: u32`, then `run_count × (run_len: u32, sig_count: u8)`
8. `pubkeys`: `pubkey_count: u32`, then `pubkey_count × [u8; 32]` in exact **`f0.all_pubkey_ids_sorted()`** order (`6-5`/`R10`)
9. `blockhashes`: `bh_count: u32`, then `bh_count × (id: i32, hash: [u8; 32])` in strictly ascending `id` order
10. `vote_hashes`: `vh_count: u32`, then `vh_count × (block_id: u32, mask: u8, optional bank_hash: [u8; 32], optional block_id_hash: [u8; 32])` in strictly ascending `block_id` order

---

# Part III — Integrity, Historical Repairs & Empirical Estimates

## 7. Integrity Model, Validation Invariants & Historical Repairs

### 7.1 Integrity Guarantees & Validation Scope (`7-1`)
- **What `generation.json` proves:** Exact byte length and SHA-256 of every listed epoch file, conversion parameters (`zstd_level`, `registry_order`, and the `tower_sync_canonical: true` canonical reader/data contract), encoder ruleset (`encoder_rules = "v5-f1a-fee-g1-g3-g4"`, `N4`), and optional provenance (`source_v2_digest`, `seed`, `converter_version`, `verify_stride`, `replay_metadata_provenance`), all bound into `generation_digest`. Every file and parent directory is `fsync`ed before atomic rename.
- **What `generation.json` does NOT prove on its own:** PoH chain validity and Ed25519 signature verification (including cryptographic proof that no unpatched historical `VoteTowerSync` survived in the V2 source) are enforced by `verify --verify-poh-hashes` / `--verify-ed25519` (or `--ed25519-sample`) and the `bztx02-full` scan / external replay — a sealed manifest alone guarantees tamper-evidence of the sealed bytes, not that those optional checks ran unless audited via receipts/logs.
- **Cross-File Binding (`I4`):** Every conversion derives a content-addressed 16-byte `build_id` (always hashing emitted block shards, even with `--defer-manifest`, `X15`), mirrored in `slot_offsets.bin`, `frame0.zstd`, and `vote_hash_registry.bin`, plus 8-byte SHA-256 prefixes of `registry.bin`, `blockhash_registry.bin`, and `vote_hash_registry.bin` inside `slot_offsets.bin`.
- **In-Block Integrity (`I1`, `B2`, `N10`):** Frame 0 v5 embeds `slot` (`f0.slot == row.slot`), `frame1a_compressed_len` (verified against actual Zstd `F1a` length on every block across both readers, `blocks()` iterators, and `verify`), RLE `signature_counts`, and exact `pubkey`/`program`/`mint`/`blockhash`/`vote_ref` sets verified by `verify_v3_frame0_filters_against_block`. `ruzstd` in Worker & WASM enforces `get_checksum_from_data() == get_calculated_checksum()` whenever a frame carries a Zstd checksum.

### 7.2 Converter Fail-Closed Rules, Gap Normalization & `INCOMPLETE_METADATA` (`I2`, `I5`, `I6`, `G3`, `G4`, `N3`, `W5`)
- **Built-in Mainnet Grammar Table:** Epochs `0..=2` select `May24PreUnknownFallbacks`; `>= 3` select `Current` (zero `.marker` files).
- **Mandatory Inputs & Hard Fails:** Converter fails closed on: missing `vote_hash_registry.bin` when referenced, missing previous-epoch seed for `epoch > 0` when `seed_prev_epoch_top > 0`, missing `generation.json` replay provenance when a V3 source sets header bit `6` (`X10`), `--defer-manifest` combined with `--replay-metadata-overlay` (`N11`), and `B11` source transaction flag mismatches (`N3`, never silently falling back to a relaxed path). All mainnet V2 epochs `0..=1121` already contain strictly canonical `VoteTowerSync*` after patching the two historical votes in epochs `935` and `947` to verbatim `UnknownVote` (`2026-12-22`).
- **Pre-Merge Empty-List → `None` Gap Normalization (`G3` / `G4`):** Applied uniformly across all converter paths BEFORE any optional replay merge:
  - **7 full-gap mainnet epochs (`150, 151, 152, 154, 155, 157, 289`, `G4`):** Every empty log list (`Some([])`) becomes `None` and tx flag bit `5` (`HAS_LOGS`) is cleared. On epoch `157`, every empty `inner_instructions` list (`Some([])`) also becomes `None` and bit `6` (`HAS_INNER_IX`) is cleared.
  - **3 partial-gap mainnet epochs (`148, 156, 158`, `G3`):** On any block with `tx_count > 0` and zero recorded log lines across all metadata transactions, every empty log list becomes `None` (clearing bit `5`). Empty `inner_instructions` lists become `None` (clearing bit `6`) **only when the block ALSO has zero recorded inner instructions** (decoupled rule: blocks with real CPI data and no logs preserve empty CPI lists on other txs).
  - `verify` enforces that gap blocks on these epochs do not retain empty `Some([])` lists.
- **When `BZSLOF3!` row bit `27` (`INCOMPLETE_METADATA`) is set (`W5`, `G3`, `G4`):**
  1. Any transaction in the block has `HAS_METADATA == 0` (e.g., mainnet epochs `0..=9`).
  2. Any transaction with metadata has `inner_instructions == None` (no fees-only exception: every `None` CPI list sets bit 27, including epochs `10..=89`, `150..=152`, `154`, `155`, `157`, `289`, and 0-log/0-CPI gap blocks of `148, 156, 158` after `G3`/`G4` normalization).
  3. On the 7 full-gap mainnet epochs (`150, 151, 152, 154, 155, 157, 289`) only, the encoder enables `mark_absent_logs_incomplete` so any metadata transaction whose `logs` are `None` also sets bit `27` (on all other epochs, `logs == None` alone does NOT set bit 27).
  *(Blocks with bit 27 set are never skipped by Frame-0 filters in `blockzilla-compact-v2-reader`, `blockzilla-read-sdk` — both with and without `frame0.zstd` and even when `filter.impossible` is set (`N8`) — or the WASM browser client via `BZV3FRM1` bit 1.)*

### 7.3 Historical Data Repairs & `BZCARR01` Overlay Layout (`I3`)
- **Commission basis points (mainnet `1003..=1030`):** Extracted from Old Faithful CAR reward blocks (`~300–380` blocks/epoch) via `blockzilla-canonical-v3 extract-car-repairs --mode rewards-bps` into a sparse `BZCARR01` file and applied via `--car-repair-overlay`.
- **Logs & missing-log epochs (`150..=152, 154, 155, 157, 289`):** Bulk conversion skips CAR log re-reading (accepting V2's `0.017%` trailing-whitespace loss until replay backfills them via `BZRMO001`). Because `G3`/`G4` converts empty gap lists to `None` before merge, replay overlays populate backfilled logs/CPI cleanly without ever overwriting real data.
- **`BZCARR01` Binary Layout (all fixed integers little-endian; loaded into memory by `upgrade`):**
  1. Header (`28 B`): `magic = b"BZCARR01"` (8 B), `version: u16 = 1`, `mode_flags: u16` (`bit 0 = rewards_bps`, `bit 1 = logs`), `epoch: u64`, `source_blocks_scanned: u64`.
  2. Rewards section: `reward_slot_count: u32`, then `reward_slot_count` blocks of `(slot: u64, entry_count: u32, entries[entry_count])`, where each entry is `(reward_index: u32, pubkey: [u8; 32], lamports: i64, post_balance: u64, reward_type: i32, commission_bps: u16)`.
  3. Logs section: `log_slot_count: u32`, then `log_slot_count` blocks of `(slot: u64, tx_count: u32, txs[tx_count])`, where each tx is `(tx_index: u32, line_count: u32, lines[line_count])`, where each line is `(byte_len: u32, utf8_bytes: [u8; byte_len])`.
  4. No byte follows the last record; `upgrade` fails closed if any slot in the overlay is unused.

### 7.4 Codec vs Serving Limits (`7-2`, `I8`, `W15`)
| Limit | Codec / Format Wire Cap | Native Reader / Firehose | Worker / Resolver Serving Cap |
| :--- | ---: | ---: | ---: |
| **Transactions / block** | `262,144` (`MAX_FRAME0_TX_COUNT`) | `262,144` | `262,144` |
| **Keys / transaction** | `256` (`static + loaded`, `B4`) | `256` | `256` |
| **Pubkeys / block (`K_tx + K_rew`)** | — *(unbounded in Frame 0)* | — *(unbounded)* | `2,097,152` (`I8`; `BZV3RSV1` decoder: `4,194,304`) |
| **Rewards / block** | `2,097,152` | `2,097,152` | `2,097,152` (streamed via `V3RewardsStream`) |
| **Signatures / block** | `16,777,215` (24-bit wire field) | `524,288` (`32 MiB`) | `524,288` (`32 MiB`) |
| **Stored block (frames + signatures)** | `u32` | `96 MiB` (`100,663,296 B`, row check) | `96 MiB` (`100,663,296 B`) |
| **Decoded block bytes** | `u32` | `256 MiB` (`DEFAULT_MAX_BLOCK_BYTES`) | `96 MiB` (`MAX_DECODED_BLOCK_BYTES`) |
| **Resolver `BZV3RES1` payload** | — | — | `80 MiB` (`MAX_RESOLUTION_BYTES`) |

---

## 8. Projected Storage & Sample Benchmark Summary

> **Provenance Note (`8-1`, `T8`, `W11`):** Full-archive numbers in §8.1 are **projections** extrapolated as of **2026-12-22** from 9 full mainnet reference epochs (`0, 100, 300, 500, 700, 800, 900, 1000, 1100`). No full 1,114-epoch `BZV3 v5` bulk conversion has been run yet. Exact measured full-epoch `v5-f1a-fee-g1-g3-g4` Rust encoder numbers are recorded in §8.2 below.

### 8.1 Full-Archive Projection (`1,114` Epochs: `0..=1113`, Zstd L6, as of 2026-12-22, `W12`)

| Component | Compact V2 | Definitive V3 (`v4`) | **Definitive V3 (`v5` + `O8`)** | Est. Win vs V2 |
| :--- | ---: | ---: | ---: | ---: |
| **Compressed block frames (`F0..F3`)** | `52.46 TiB` | `37.91 TiB` (`-27.7%`) | **`~33.0 TiB`** (`~36.3 TB`) | **`-19.5 TiB` (`-37.1%`)** |
| **Raw Ed25519 signatures** *(incompressible)* | `~35.3 TiB` | `~35.3 TiB` *(inlined)* | **`~35.3 TiB`** *(inlined)* | `0%` *(2 → 1 R2 GET)* |
| **Registries + serving indexes (incl. `registry.mphf` v3)** | `~0.89 TiB` | `~0.79 TiB` *(excl. mphf)* | **`~0.92 TiB`** *(incl. ~129 GiB mphf v3)* | **`+0.03 TiB`** *(no recompute)* |
| **Total R2 Serving Set** | **`88.65 TiB`** | `74.0 TiB` | **`~69.2 TiB`** (`~76.1 TB`) | **`-19.5 TiB` (`-22.0%`)** |
| **`bz-2` Mirror (`registry` + `frame0` + `mphf` v3 + idx)** | `~2.1 TB` | `~2.0 TB` | **`~1.85–1.90 TB`** (`mphf` `299 → 129 GiB`) | **`-170 GiB`** |
| **NAS Master (R2 set + `poh` + `shred` + `counts`)** | `~106 TB` | `~90 TB` | **`~84.5 TB`** | **`~21.5 TB`** |

### 8.2 Sample Serving & Full-Epoch Benchmarks
- **0-part `< 4 GiB` sharding (`FLAG_SHARDED_BLOCKS`, live R2 benchmark on `epoch-800`, Dec 2026):** Cuts R2 range-GET latency from `661–944 ms` (3,186-part monolithic object) to **`46–105 ms`**, increasing cold RPS `+79%` to `+120%` and cutting cold `p50` `-32%` to `-46%`.
- **Single-GET `getBlock` & `.bin` wire payloads:** Inlining `raw_sigs` drops cold `getBlock` from 2 R2 GETs to **1 single R2 GET**; `BZV3FRM1` + `BZV3RSV1` cut `.bin` wire payloads **`2.3×–2.5×`** vs uncompressed Wincode bundles.
- **Full-epoch `v5-f1a-fee-g1-g3-g4` Rust encoder benchmark (`A1` point 13 / `W11`, measured `2026-12-23` on `bz-2`, AMD EPYC 9555P 64-Core, mainnet `epoch-1100` — all `431,888` produced blocks / `140,346,982` transactions / `24,602,519` registry keys, seeded from `epoch-1099` Top-65,536, Zstd L6, 4 GiB sharded = 10 shards, `verify_stride=1`):**
  - **Command:** `blockzilla-canonical-v3 upgrade --source .../src/epoch-1100 --target .../out/v5-f3-e1100 --prev-epoch-dir .../src/epoch-1099 --epoch 1100 --emit-frame0-dir .../out/v5-f3-e1100-f0 --zstd-level 6 --registry-order first-seen --shard-max-bytes 4294967295 --threads 24 --verify-stride 1`
  - **Conversion & Verification:** `1m 59.5s` wall time (`3,870 blk/s`, `357.5 MiB/s_in`, `4.66 GiB` max RSS, `431,888/431,888` inline verified incl. `N2` production rendering & `N3/B11` flag checks, vs `1m 51.4s` / `4.84 GiB` RSS pre-A1 baseline). Passed `audit --epoch-dir` (`0` drifts) and `verify --compare-v2-source --ed25519-sample 32 --threads 64` (`source_parity_verified: true`, `compact_reader_canonical_v3: true`, `read_sdk_canonical_v3: true`, `ed25519_blocks_verified: 32`, `generation_digest = 07825b63e4d5f8718b09c2fedc0a461e5361936517cf9e7c5c659796d1da28d9`).
  - **Size delta vs pre-A1 single-Frame-1 v5 baseline (identical source, seed, and L6):** `blocks-000..009.zstd` shrank from `39,789,369,172 B` (`37.0567 GiB`) to **`39,323,388,888 B`** (`36.6228 GiB`) = **`-465,980,284 B` (`-444.39 MiB`, `-1.17%` of `blocks-*.zstd`, `-1.54%` of compressed frames `30,174,662,036 -> 29,708,681,752 B`)** even after splitting Frame 1 into two independent Zstd frames and hoisting `F3` fee/CU metadata into Frame 1a.

  | Component / Scan Tier (`epoch-1100`, `431,888` blocks) | Exact Bytes | GiB | Share of Compressed Frames | Share of `blocks-*.zstd` |
  | :--- | ---: | ---: | ---: | ---: |
  | **Frame 0** (directory + filters + `f1a_len`) | `842,859,625` | `0.7850` | `2.84%` | `2.14%` |
  | **Frame 1a** (tx keys + LUTs + `F3` fee/CU meta) | `3,269,965,137` | `3.0454` | `11.01%` | `8.32%` |
  | **Frame 1b** (tx bodies & instructions) | `10,156,781,230` | `9.4592` | `34.19%` | `25.83%` |
  | **Frame 2** (state diffs, balances, tokens, rewards) | `4,860,348,628` | `4.5266` | `16.36%` | `12.36%` |
  | **Frame 3** (CPI inner instructions + logs) | `10,578,727,132` | `9.8522` | `35.61%` | `26.90%` |
  | **Total Compressed Frames (`F0+F1a+F1b+F2+F3`)** | **`29,708,681,752`** | **`27.6684`** | **`100.00%`** | **`75.55%`** |
  | **Inline Raw Ed25519 Signatures** | `9,614,707,136` | `8.9544` | — | `24.45%` |
  | **Total `blocks-000..009.zstd`** | **`39,323,388,888`** | **`36.6228`** | — | **`100.00%`** |
  | **Tier 2: `F0 + F1a` (tx/account/LUT/program scan)** | **`4,112,824,762`** | **`3.8304`** | **`13.84%`** | **`10.46%`** |
  | **Tier 3: `F0 + F1a + F2` (fee/SOL/token/CU scan, no `F1b`)** | **`8,973,173,390`** | **`8.3569`** | **`30.20%`** | **`22.82%`** |
  | **Tier 4: `F0 + F1a + F3` (events/logs/CPI scan)** | **`14,691,551,894`** | **`13.6826`** | **`49.45%`** | **`37.36%`** |

---

# Appendix A — `SystemProgramLog` & `ProgramLog` Wire/Render Tables (`W3`)

All discriminants are Wincode LEB128 `varint u32` in declaration order. Field types: `pk` = `CompactPubkey` (`1..=K_tx`), `str` = `StrId` (`varint u32` into `StringTable`), `u8`/`u32`/`u64`/`u128` = Wincode LEB128 (`u8` = 1 B), `bytes` = `Vec<u8>`, `text` = `String`, `opt(T)` = `0x00` or `0x01 + T`. Ranges `a..b | prefix * | v0, v1, ...` denote unit variants with tags `a..=b` rendering as `prefix v_i`.

```text
enum SystemProgramLog (LogEvent tag 0)
0 SystemInstruction | {0}
1 pk PkOrStr | Create: address {0} does not match derived address {1}
2 Address | Create Account: account {0} already in use
3 Address | Allocate: account {0} already in use
4 Address | Allocate: 'to' account {0} must sign
5 Address | Allocate: account {0} already in use
6 u64 u64 | Allocate: requested {0}, max allowed {1}
7 Address | Assign: account {0} must sign
8 Address | Create Account: account {0} already in use
9 u64 | SystemProgram::CreateAccount data size limited to {0} in inner instructions
10 - | Transfer: `from` must not carry data
11 pk | Transfer: `from` account {0} must sign
12 u64 u64 | Transfer: insufficient lamports {0}, need {1}
13 pk PkOrStr | Transfer: 'from' address {0} does not match derived address {1}
14 - | Advance nonce account: recent blockhash list is empty
15 - | Initialize nonce account: recent blockhash list is empty
16 str | Authorize nonce account: {0}
17 NonceAction PkOrStr | {0} nonce account: Account {1} must be writeable
18 NonceAction PkOrStr | {0} nonce account: Account {1} must be a signer
19 NonceAction PkOrStr | {0} nonce account: Account {1} must sign
20 NonceAction PkOrStr | {0} nonce account: Account {1} state is invalid
21 NonceAction u64 u64 | {0} nonce account: insufficient lamports {1}, need {2}
22 NonceAction | {0} nonce account: nonce can only advance once per slot

enum SystemInstruction: 0 - | Instruction: RevokePendingActivation
enum PkOrStr: 0 pk | {0} ; 1 str | {0}
enum Address: 0 PkOrStr | {0} ; 1 PkOrStr opt(PkOrStr) | Address { address: {0}, base: Some({1}) } | Address { address: {0}, base: None }
enum NonceAction: 0..3 | * | Advance, Withdraw, Initialize, Authorize

enum ProgramLog (LogEvent tags 5, 7, 8)
0 - | (empty)
1 TokenLog | {0}
2 Token2022Log | {0}
3 AtaLog | {0}
4 AddressLookupTableLog | {0}
5 LoaderV3Log | {0}
6 LoaderV4Log | {0}
7 MemoLog | {0}
8 RecordLog | {0}
9 TransferHookLog | {0}
10 AccountCompressionLog | {0}
11 StakeProgramLog | {0}
12 ZkElgamalProofLog | {0}
13 str | Instruction: {0}
14 str u32 str | AnchorError occurred. Error Code: {0}. Error Number: {1}. Error Message: {2}.
15 str u32 str u32 str | AnchorError thrown in {0}:{1}. Error Code: {2}. Error Number: {3}. Error Message: {4}.
16 str | {0}
17 KnownProgramLog | {0}   (present when `known-program-logs` feature is enabled — always enabled in archive readers)

enum TokenLog
0 TokenError | {0}
1 - | Please upgrade to SPL Token 2022 for immutable owner support
2..29 | Instruction: * | GetAccountDataSize, Batch, InitializeMint, InitializeMint2, InitializeAccount, InitializeAccount2, InitializeAccount3, InitializeMultisig, InitializeMultisig2, InitializeImmutableOwner, Transfer, TransferChecked, Approve, ApproveChecked, Revoke, SetAuthority, MintTo, MintToChecked, Burn, BurnChecked, CloseAccount, FreezeAccount, ThawAccount, SyncNative, AmountToUiAmount, UiAmountToAmount, WithdrawExcessLamports, UnwrapLamports

enum TokenError
0 - | Error: Lamport balance below rent-exempt threshold
1 - | Error: insufficient funds
2 - | Error: Invalid Mint
3 - | Error: Account not associated with this Mint
4 - | Error: owner does not match
5 - | Error: the total supply of this token is fixed
6 - | Error: account or token already in use
7 - | Error: Invalid number of provided signers
8 - | Error: Invalid number of required signers
9 - | Error: State is uninitialized
10 - | Error: Instruction does not support native tokens
11 - | Error: Non-native account can only be closed if its balance is zero
12 - | Error: Invalid instruction
13 - | Error: Invalid account state for operation
14 - | Error: Operation overflowed
15 - | Error: Account does not support specified authority type
16 - | Error: This token mint cannot freeze accounts
17 - | Error: Account is frozen
18 - | Error: decimals different from the Mint decimals
19 - | Error: Instruction does not support non-native tokens

enum Token2022Log
0 Token2022Error | {0}
1 Token2022Static | {0}
2 u64 u64 | Calculated fee {0}, received {1}
3 u64 | account needs resize, +{0} bytes
4 u64 | account needs resize, +{0} bytes
5 pk str | Error harvesting from {0}: {1}
6 pk str | Error harvesting from {0}: {1}
7 pk str | Error harvesting from {0}: {1}
8 pk str | Error harvesting from {0}: {1}

enum Token2022Error
0..19 = TokenError
20 - | Error: New extension type does not match already existing extensions
21 - | Error: Extension does not match the base type provided
22 - | Error: Extension already initialized on this account
23 - | Error: An account can only be closed if its confidential balance is zero
24 - | Error: Account not approved for confidential transfers
25 - | Error: Account not accepting deposits or transfers
26 - | Error: ElGamal public key mismatch
27 - | Error: Balance mismatch
28 - | Error: Mint has non-zero supply. Burn all tokens before closing the mint
29 - | Error: No authority exists to perform the desired operation
30 - | Error: Transfer fee exceeds maximum of 10,000 basis points
31 - | Mint required for this account to transfer tokens, use `transfer_checked` or `transfer_checked_with_fee`
32 - | Calculated fee does not match expected fee
33 - | Fee parameters associated with zero-knowledge proofs do not match fee parameters in mint
34 - | The owner authority cannot be changed
35 - | Error: An account can only be closed if its withheld fee balance is zero, harvest fees to the mint and try again
36 - | Error: No memo in previous instruction required for recipient to receive a transfer
37 - | Transfer is disabled for this mint
38 - | Non-transferable tokens can't be minted to an account without immutable ownership
39 - | The total number of `Deposit` and `Transfer` instructions to an account cannot exceed the associated `maximum_pending_balance_credit_counter`
40 - | Deposit amount exceeds maximum limit
41 - | CPI Guard status cannot be changed in CPI
42 - | CPI Guard is enabled, and a program attempted to transfer user funds without using a delegate
43 - | CPI Guard is enabled, and a program attempted to burn user funds without using a delegate
44 - | CPI Guard is enabled, and a program attempted to close an account without returning lamports to owner
45 - | CPI Guard is enabled, and a program attempted to approve a delegate
46 - | CPI Guard is enabled, and a program attempted to add or change an authority
47 - | Account ownership cannot be changed while CPI Guard is enabled
48 - | Extension not found in account data
49 - | Non-confidential transfers disabled
50 - | Account has non-zero confidential withheld fee
51 - | Mint or account is initialized to an invalid combination of extensions
52 - | Extension allocation with overwrite must use the same length
53 - | Failed to decrypt a confidential transfer account
54 - | Failed to generate proof
55 - | An invalid proof instruction offset was provided
56 - | Harvest of withheld tokens to mint is disabled
57 - | Split proof context state accounts not supported for instruction
58 - | Not enough proof context state accounts provided
59 - | Ciphertext is malformed
60 - | Ciphertext arithmetic failed
61 - | Pedersen commitments did not match
62 - | Range proof lengths did not match
63 - | Illegal transfer amount bit length
64 - | Transfer fee calculation failed
65 - | Conversions from normal to confidential token balance and vice versa are illegal if the confidential-mint-burn extension is enabled
66 - | Invalid scale for scaled ui amount
67 - | Transferring, minting, and burning is paused on this mint
68 - | Key rotation attempted while pending balance is not zero

enum Token2022Static
0 - | Warning: Mint has a permanent delegate, so tokens in this account may be seized at any time
1 - | Permissioned burn authority is None; use the standard burn
2..38 | Instruction: * | Batch, InitializeMint, InitializeMint2, InitializeAccount, InitializeAccount2, InitializeAccount3, InitializeMultisig, InitializeMultisig2, Transfer, Approve, Revoke, SetAuthority, MintTo, Burn, CloseAccount, FreezeAccount, ThawAccount, TransferChecked, ApproveChecked, MintToChecked, BurnChecked, SyncNative, GetAccountDataSize, InitializeMintCloseAuthority, InitializeImmutableOwner, AmountToUiAmount, UiAmountToAmount, Reallocate, CreateNativeMint, InitializeNonTransferableMint, InitializePermanentDelegate, WithdrawExcessLamports, ConfidentialMintBurnExtension, ScaledUiAmountExtension, PausableExtension, PermissionedBurnExtension, UnwrapLamports
39..41 | PausableInstruction::* | Initialize, Pause, Resume
42..43 | GroupPointerInstruction::* | Initialize, Update
44..45 | GroupMemberPointerInstruction::* | Initialize, Update
46..47 | CpiGuardInstruction::* | Enable, Disable
48..49 | DefaultAccountStateInstruction::* | Initialize, Update
50..51 | RequiredMemoTransfersInstruction::* | Enable, Disable
52 - | Metadata for a mint must be initialized in the mint itself.
53 - | A mint with metadata must have the metadata-pointer extension initialized
54..58 | TokenMetadataInstruction: * | Initialize, UpdateField, RemoveKey, UpdateAuthority, Emit
59..60 | ScaledUiAmountMintInstruction::* | Initialize, UpdateScale
61..64 | PermissionedBurnInstruction::* | Initialize, Burn, BurnChecked, ConfidentialBurn
65 - | Encryption public-key mismatch
66 - | Available balance mismatch
67..81 | ConfidentialTransferInstruction::* | InitializeMint, UpdateMint, ConfigureAccount, ApproveAccount, EmptyAccount, Deposit, Withdraw, Transfer, ApplyPendingBalance, DisableConfidentialCredits, EnableConfidentialCredits, DisableNonConfidentialCredits, EnableNonConfidentialCredits, TransferWithFee, ConfigureAccountWithRegistry
82 - | The transfer hook extension requires at least an authority or a program id for initialization, neither was provided
83..84 | TransferHookInstruction::* | Initialize, Update
85 - | The metadata pointer extension requires at least an authority or an address for initialization, neither was provided
86..87 | MetadataPointerInstruction::* | Initialize, Update
88..89 | InterestBearingMintInstruction::* | Initialize, UpdateRate
90..95 | ConfidentialMintBurnInstruction::* | InitializeMint, RotateSupplyElGamal, UpdateDecryptableSupply, ConfidentialMint, ConfidentialBurn, ApplyPendingBurn
96..101 | ConfidentialTransferFeeInstruction::* | InitializeConfidentialTransferFeeConfig, WithdrawWithheldTokensFromMint, WithdrawWithheldTokensFromAccounts, HarvestWithheldTokensToMint, EnableHarvestToMint, DisableHarvestToMint
102..106 | TransferFeeInstruction: * | TransferCheckedWithFee, WithdrawWithheldTokensFromMint, WithdrawWithheldTokensFromAccounts, HarvestWithheldTokensToMint, SetTransferFee
107 - | Group configurations for a mint must be initialized in the mint itself.
108 - | Group member configurations for a mint must be initialized in the mint itself.
109..112 | TokenGroupInstruction: * | InitializeGroup, UpdateGroupMaxSize, UpdateGroupAuthority, InitializeMember

enum AtaLog
0 AtaError | {0}
1..3 | Instruction: * | Create, CreateIdempotent, RecoverNested
4..6 | * | Create, CreateIdempotent, RecoverNested
7 - | Initialize the associated token account

enum AtaError
0 - | Error: Associated address does not match seed derivation
1 - | Error: Owner associated address does not match seed derivation
2 - | Error: Nested associated address does not match seed derivation
3 - | Error: Destination associated address does not match seed derivation
4 - | Wallet of the owner associated token account must sign
5 - | Owner mint not owned by provided token program
6 - | Owner associated token account not owned by provided token program, recreate the owner associated token account first
7 - | Nested associated token account not owned by provided token program
8 - | Nested associated token account not owned by provided associated token account
9 - | Nested mint account not owned by provided token program
10 - | Owner associated token account not owned by provided wallet
11 - | Error: Associated token account owner does not match address derivation

enum AddressLookupTableLog
0 LookupTableError | {0}
1 LookupTableInstruction | {0}
2 str | {0} is not a recent slot
3 str | Table address must match derived address: {0}
4 str str | Extended lookup table length {0} would exceed max capacity of {1}
5 str | Table cannot be closed until it's fully deactivated in {0} blocks

enum LookupTableError
0 - | Length of the seed is too long for address generation
1 - | Provided seeds do not result in a valid address
2 - | Provided owner is not allowed
3 - | Instruction modified data of a read-only account
4 - | Instruction changed the balance of a read-only account

enum LookupTableInstruction
0..4 | Instruction: * | CreateLookupTable, FreezeLookupTable, ExtendLookupTable, DeactivateLookupTable, CloseLookupTable

enum LoaderV3Log
0 LoaderV3Static | {0}
1 str str | Write overflow: {0} < {1}
2 str | Deployed program: {0}
3 str | Deployed program {0}
4 str | Upgraded program: {0}
5 str | Upgraded program {0}
6 str | New authority: {0}
7 str | New authority {0}
8 str | Closed Uninitialized {0}
9 str | Closed Buffer {0}
10 str | Closed Program {0}
11 str str | Extended ProgramData length of {0} bytes exceeds max account data length of {1} bytes
12 str | Extended ProgramData account by {0} bytes
13 str | New authority: {0}

enum LoaderV3Static
0 - | BPF loader management instructions are no longer supported
1 - | Deprecated loader is no longer supported
2 - | Invalid BPF loader id
3 - | Program is not cached
4 - | Program is not deployed
5 - | Buffer account already initialized
6 - | Buffer is immutable
7 - | Incorrect buffer authority provided
8 - | Buffer authority did not sign
9 - | Invalid Buffer account
10 - | Program account already initialized
11 - | Program account too small
12 - | Program account not rent-exempt
13 - | Buffer and upgrade authority don't match
14 - | Upgrade authority did not sign
15 - | Buffer account too small
16 - | Max data length is too small to hold Buffer data
17 - | Max data length is too large
18 - | ProgramData address is not derived
19 - | Program account not writeable
20 - | Program account not owned by loader
21 - | Program and ProgramData account mismatch
22 - | Invalid Program account
23 - | ProgramData account not large enough
24 - | Buffer account balance too low to fund upgrade
25 - | Program was deployed in this block already
26 - | Program not upgradeable
27 - | Incorrect upgrade authority provided
28 - | Invalid ProgramData account
29 - | Buffer authority is not optional
30 - | Account does not support authorities
31 - | New authority did not sign
32 - | Recipient is the same as the account being closed
33 - | Program account is not writable
34 - | ProgramData account does not match ProgramData account
35 - | Account does not support closing
36 - | Additional bytes must be greater than 0
37 - | ProgramData owner is invalid
38 - | ProgramData is not writable
39 - | Program account does not match ProgramData account
40 - | Program was extended in this block already
41 - | Cannot extend ProgramData accounts that are not upgradeable
42 - | ProgramData state is invalid
43 - | Account is immutable
44 - | Incorrect authority provided
45 - | Authority did not sign

enum LoaderV4Log
0 LoaderV4Static | {0}
1 str | Insufficient lamports, {0} are required

enum LoaderV4Static
0 - | Program not owned by loader
1 - | Program is not writeable
2 - | Authority did not sign
3 - | Incorrect authority provided
4 - | Program is finalized
5 - | Program is not retracted
6 - | Write out of bounds
7 - | Source is not a program
8 - | Read out of bounds
9 - | Recipient is not writeable
10 - | Closing a program requires a recipient account
11 - | Program was deployed recently, cooldown still in effect
12 - | Destination program is not retracted
13 - | Program is not deployed
14 - | New authority did not sign
15 - | No change
16 - | Program must be deployed to be finalized
17 - | Next version is not owned by loader
18 - | Next version has a different authority
19 - | Next version is finalized
20 - | Program is not cached

enum MemoLog
0 str | Signed by {0}
1 str | Invalid UTF-8, from byte {0}
2 str str | Memo (len {0}): {1}

enum RecordLog
0 str | reallocating +{0} bytes

enum TransferHookLog: 0 TransferHookError | {0}
enum TransferHookError
0 - | Incorrect account provided
1 - | Mint has no mint authority
2 - | Incorrect mint authority has signed the instruction
3 - | Program called outside of a token transfer

enum AccountCompressionLog
0 str str | Canopy byte length {0} is not a multiple of {1}
1 str str str | Failed to load {0}. Size is {1}, expected {2}

enum StakeProgramLog
0 StakeStatic | {0}
1 str | ERROR: {0}

enum StakeStatic
0 - | Checking if destination stake is mergeable
1 - | Checking if source stake is mergeable
2 - | Merging stake accounts
3 - | Delegation calculations violated lamport balance assumptions
4 - | Unable to merge due to metadata mismatch
5 - | Unable to merge due to voter mismatch
6 - | Unable to merge due to stake deactivation
7..23 | Instruction: * | Initialize, Authorize, DelegateStake, Split, Withdraw, Deactivate, SetLockup, Merge, AuthorizeWithSeed, InitializeChecked, AuthorizeChecked, AuthorizeCheckedWithSeed, SetLockupChecked, GetMinimumDelegation, DeactivateDelinquent, MoveStake, MoveLamports

enum ZkElgamalProofLog
0 ZkProofStatic | {0}
1 str | proof verification failed: {0}

enum ZkProofStatic
0 - | invalid proof data
1 - | zk-elgamal-proof program is temporarily disabled
2..14 | * | CloseContextState, VerifyZeroCiphertext, VerifyCiphertextCiphertextEquality, VerifyCiphertextCommitmentEquality, VerifyPubkeyValidity, VerifyPercentageWithCap, VerifyBatchedRangeProofU64, VerifyBatchedRangeProofU128, VerifyBatchedRangeProofU256, VerifyGroupedCiphertext2HandlesValidity, VerifyBatchedGroupedCiphertext2HandlesValidity, VerifyGroupedCiphertext3HandlesValidity, VerifyBatchedGroupedCiphertext3HandlesValidity

enum KnownProgramLog
0 DriftLog | {0}
1 OkxLog | {0}
2 PerpsLog | {0}
3 PhoenixLog | {0}
4 RaydiumLog | ray_log: {0}
5 BotLog | {0}

enum DriftLog
0 bytes | {0}
1 u64 | Price updated to {0}
2 u64 u64 | Posting new lazer update. current ts {0} < next_timestamp {1}
3 - | Skipping lazer price update. next_timestamp is None
4 - | Pyth lazer price is zero, not enough publishers
5 u64 u64 | Posting new lazer update. current ts {0} < next ts {1}
6 u64 u64 | Skipping new lazer update. current ts {0} >= next ts {1}
7 - | no fulfillment methods found
8 - | No base filled on phoenix
9 - | no partial fill
10 - | Error RevertFill thrown at programs/drift/src/instructions/keeper.rs:215
11 - | Error Place and take order success condition failed thrown at programs/drift/src/instructions/user.rs:2803
12 u64 u64 | filler last active slot ({0}) != current slot ({1})
13 - | Invalid Perp 0 MM Oracle: Stale (oracle_delay=1), (stale_for_amm_immediate=true, stale_for_amm_low_risk=false, stale_for_margin=false)
14 - | Invalid Perp 0 SafeMM Oracle: Stale (oracle_delay=1), (stale_for_amm_immediate=true, stale_for_amm_low_risk=false, stale_for_margin=false)
15 - | AMM cannot fill order: oracle not valid for immediate fills
16 u64 u64 | taker does not cross amm: taker price {0} amm price {1}

enum OkxLog
0 text u64 u64 OkxSpelling | Dex::{0} {3}: {1}, offset: {2}
1 text | Dex::{0} ABORT
2 u64 | data.len: {0}
3 u64 | res: {0}
4 u64 | calculate_sol_amount_out: {0}
5 - | Token account already initialized
6 u64 u64 | Insufficient sender balance: {0} < {1}
7 u64 u64 | InvalidActualAmountIn: actual_amount_in={0}, amount_in={1}
8 u64 u64 text | SOL transferred with rent exemption: {0} lamports (requested: {1}) to {2}
9 u8 u64 u64 | SwapEvent { dex: {0}, amount_in: {1}, amount_out: {2} }
10 OkxLabel | {0}
11 - | No profitable route
12 OkxMarker | {0}
enum OkxSpelling: 0..1 | * | amount_in, amount in
enum OkxLabel: 0..3 | * | V5 TO V2, V2 TO V5, V5 -> V10, V5 -> V5
enum OkxMarker: 0..5 | * | <U+1F41F>, <U+1F420>, <U+1F42C>, <U+1F990>, <U+1F988>, <U+1F980>

enum PerpsLog
0 bytes | {0}
1 PerpsStatic | {0}
2 u64 | Bid {0} placed successfully
enum PerpsStatic
0..10 | MatchingEngine: * | PlaceOrder: Reduce-only check, Insert limit order, Remove order from book inner, Reduce order inner, Check for cross, Uncross book, Match splines against orderbook, Handle cross, Match order, Match splines until, Match orderbook
11..23 | * | Interacting with matching engine, Settling funding and updating snapshot and initializing trader position, Pre-margin check, Placing order, Order placed, Post-margin check, Attempting to activate trader, Successfully activated selected trader, Cancel executed, Cancel with matching engine, Executing cancel, Settling funding for cancel, Check permissions
24 - | Phoenix Eternal <U+1F426><U+200D><U+1F525>: Update Spline Price
25 - | Spline price updated successfully
26 - | Phoenix Eternal <U+1F426><U+200D><U+1F525>: Update Spline Parameters
27 - | Spline parameters updated successfully
28 - | Phoenix: Eternal: Place limit order
29 - | Phoenix: Eternal: Place multiple limit orders in batch
30 - | Phoenix Eternal: Cancel Up To

enum PhoenixLog
0 PhoenixInstruction | PhoenixInstruction::{0}
1 u64 u64 u64 | Sending batch {0} with header and {1} market events, total events sent: {2}
2 text u64 | Discriminant for {0} is {1}
3 PhoenixStatic | {0}
enum PhoenixInstruction: 0..26 | * | Initialize, Swap, SwapWithFreeFunds, PlaceLimitOrder, PlaceLimitOrderWithFreeFunds, PlaceMultiplePostOnlyOrders, PlaceMultiplePostOnlyOrdersWithFreeFunds, ReduceOrder, ReduceOrderWithFreeFunds, CancelAllOrders, CancelAllOrdersWithFreeFunds, CancelMultipleOrders, CancelUpToWithFreeFunds, CancelMultipleOrdersById, CancelMultipleOrdersByIdWithFreeFunds, WithdrawFunds, DepositFunds, ForceCancelOrders, EvictSeat, ClaimAuthority, NameSuccessor, ChangeMarketStatus, RequestSeatAuthorized, RequestSeat, ChangeSeatStatus, CollectFees, ChangeFeeRecipient
enum PhoenixStatic
0 - | Failed to convert discriminant hash to u64
1 - | Invalid parameters for market
2 - | Market has been removed
3 - | Seat status is unchanged
4 - | No orders to cancel
5 - | Failed to decode order packet
6 - | WARNING: Vault context was not provided
7 - | WARNING: Deposited amount of funds were insufficient to execute the order
8 - | Deposited amount of funds were insufficient to execute the order
9 - | Invalid input. MultipleOrderPacket contains crossing bids and asks
10 - | WARNING: Empty order found in check_for_cross
11 - | Market is uninitialized
12 - | Sequence number exceeded maximum
13 - | Bid price is too low
14 - | Either num_base_lots or num_quote_lots must be nonzero
15 - | Order parameters include a last_valid_slot or last_valid_unix_timestamp_in_seconds in the past, skipping matching and posting
16 - | PostOnly order crosses the book - order rejected
17 - | PostOnly order crosses the book and can not be amended to a valid price - order rejected
18 - | PostOnly order crosses the book - order amended
19 - | Encountered error matching order
20 - | Book is full. Evicting order
21 - | Failed to insert order into book
22 - | Trader does not have enough deposited funds to process order
23 - | Matching engine response withdraws base or quote lots
24 - | New order is not aggressive enough to evict an existing order
25 - | Book is empty

enum RaydiumLog (renders base64 of little-endian struct bytes)
0 u64 u8 u8 u64 u64 u64 u64 pk
1 u64 u64 u64 u64 u64 u64 u128 u128 u64 u64 u64
2 u64 u64 u64 u64 u64 u128 u128 u64 u64
3 u64 u64 u64 u64 u64 u64 u64
4 u64 u64 u64 u64 u64 u64 u64

enum BotLog
0 - | SolanaMevBot.com
1 - | No profitable arbitrage found
2 - | No profitable arbitrage opportunity found
3 - | No arbitrage profit found!
4 - | <U+1F911>
5 u64 | No arbitrage profit found! ({0})
```
