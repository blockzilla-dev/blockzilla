# Blockzilla Definitive V3 (`BZSLOF3! v4` + `BZV3 v6`) Binary Format & Wire Specification

> **Document Role:** Single authoritative, byte-for-byte specification for the **Definitive Lean V3 on-disk archive format** (Part I, Sections 1–5) and **ephemeral serving wire formats** (Part II, Section 6).
> **Format Version:** Definitive Lean V3 (`BZSLOF3! v4` `40 B` rows + `BZV3 v6` 1-RTT prefix span `[F0 v6][F1a SoA][F2 flipped][F1b][F3][main_raw_sigs][C]` + Dedicated Consensus Frame `C` `[C_zstd][raw_vote_sigs]` + `BZF003` + `BZBHR001` + `BZVHR002` + `BZKIDX1!` v3 + `generation.json` `schema_version = 3`, `encoder_rules = "v6-f1a-soa-f2-order-frame-c"`).
> **Version History & Read Compatibility:** All readers retain full backward read compatibility for `BZSLOF3! v3` (`32 B` row) + `BZV3 v4`/`v5` (`encoder_rules = "v5-f1a-fee-g1-g3-g4"`) and serving formats `BZV3FRM1`/`BZV3RSV1`/`BZV3RES1`. All new conversions emit `BZSLOF3! v4` + `BZV3 v6`, and serving endpoints emit `BZV3FRM2`/`BZV3RSV2`/`BZV3RES2` for `v4`/`v6` epochs.
> **Reference Implementation:** [`blockzilla-archive-v2`](../crates/compact-v2/blockzilla-archive-v2/src/), [`blockzilla-compact`](../crates/compact-v2/blockzilla-compact/src/), [`blockzilla-registry`](../crates/compact-v2/blockzilla-registry/src/registry.rs).

---

## Table of Contents

- [Part I — On-Disk Archive Format](#part-i--on-disk-archive-format)
  - [1. Conventions & Wire Primitives](#1-conventions--wire-primitives)
  - [2. Epoch Directory Layout (R2 vs `bz-2` vs NAS)](#2-epoch-directory-layout-r2-vs-bz-2-vs-nas)
  - [3. Zero-Storage Derived Fields (Recomputation Formulas)](#3-zero-storage-derived-fields-recomputation-formulas)
  - [4. Index, Registry & Archival Sidecar Files](#4-index-registry--archival-sidecar-files)
  - [5. Block Store (`blocks-NNN.zstd` / `blocks.zstd`) & `BZV3 v6` Frames](#5-block-store-blocks-nnnzstd--blockszstd--bzv3-v6-frames)
- [Part II — Ephemeral Serving Wire Formats (Never Stored on Disk)](#part-ii--ephemeral-serving-wire-formats-never-stored-on-disk)
  - [6. Serving Wire Formats (`BZV3FRM2`, `BZV3RSV2`, `BZV3RES2`, `BZV3TX01`, & Legacy `v1`)](#6-serving-wire-formats-bzv3frm2-bzv3rsv2-bzv3res2-bzv3tx01--legacy-v1)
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
  - `id: varint u32` where `id >= 1` $\Rightarrow$ `CompactPubkey::Id(id)` (1-based index into Frame 0's local pubkey table inside Frames `1a`/`1b`/`2`/`3`/`C`, or into `registry.bin` at the epoch level).
  - `id == 0` followed immediately by `[u8; 32]` $\Rightarrow$ `CompactPubkey::Raw(bytes)`. **Forbidden in all frames (`F0`, `F1a`, `F2`, `F1b`, `F3`, `C`) of `BZV3 v5`/`v6`**; every pubkey lives in `registry.bin` and is referenced by local ID.
- **`OwnedCompactRecentBlockhash`:**
  - `0x00` followed by `id: zigzag i32` $\Rightarrow$ `Id(id)` (signed index into `blockhash_registry.bin`).
  - `0x01` followed by `[u8; 32]` $\Rightarrow$ `Nonce(bytes)` (raw durable-nonce or out-of-window blockhash).
- **Zstd Frames:** Standard RFC 8878 dictionary-free Zstd frames. Canonical V3 permits **only** Zstd levels `-1` (fast-decode mirror), `3` (fast archival), and **`6`** (canonical archival default); all main readers, the Worker, and the verifier reject any other level. Every non-empty Zstd frame (`F0`, `F1a`, `F2`, `F1b`, `F3`, `C_zstd`) MUST set `Frame_Content_Size` in its Zstd header; in `BZV3 v6`, empty frames are **canonically elided to `0` bytes** (`len == 0` in `BZSLOF3! v4` row). Per-frame Zstd content checksums are **not** written by default (integrity is sealed via PoH verification + full-epoch SHA-256 in `generation.json` + `I4` cross-file digests + Frame 0 `slot`), though native libzstd and `ruzstd` in Worker/WASM verify any frame checksum that happens to be present.

---

## 2. Epoch Directory Layout (R2 vs `bz-2` vs NAS)

Definitive V3 separates cold block serving (**R2**: 6–7 logical objects + R2-scoped `generation.json`, counting all `blocks-NNN.zstd` shards as one logical store and excluding optional `frame0.zstd`), low-latency resolution (**`bz-2`**: 5–6 small files), and complete archival proofs (**NAS**: 9–10 logical data objects + NAS `generation.json`, plus `genesis.bin` on epoch `0` and optional `frame0.zstd` / `car-slot-meta.v1.bin`):

| File | Magic / Encoding | Typical Size (`ep100`–`ep1100`) | R2 | `bz-2` | NAS | Purpose |
| :--- | :--- | ---: | :-: | :-: | :-: | :--- |
| **`blocks-000.zstd ..`** *(or `blocks.zstd`)* | `[F0 v6][F1a][F2][F1b][F3][main_sigs][C]` | `7.5–107 GiB` (`≤ 4 GiB` shards) | ✅ | ❌ | ✅ | Produced blocks only (0 skipped slots) + inline 64 B Ed25519 signatures + trailing Consensus Frame `C` (`[C_zstd][raw_vote_sigs]`). Shards stay strictly `≤ 4,294,967,295 B` (`< 5 GiB` R2 single-PUT limit). |
| **`slot_offsets.bin`** | `BZSLOF3! v4` (`128 B` + `slots × 40 B`) | `16.48 MiB` | ✅ | ✅ | ✅ | O(1) dense slot index + epoch header (`block_version = 6`, `stored_frames_mask`) + per-frame lengths + cross-file `build_id` & registry SHA-256 prefixes. |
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
| **`slot`** | `header.first_slot + row_idx` | O(1). Cross-checked against Frame 0's embedded `slot` (`f0.slot == row_slot`). |
| **`is_skipped`** | **`v4`:** `(row.f0_len_and_flags & (1 << 31)) == 0` (all `40` row bytes MUST be `0x00`, so `f0_len == 0` is valid on partial consensus-only shards!). **`v3`:** `row.f0_len == 0` (all `32` bytes `0x00`). | O(1). |
| **`parent_slot`** | Scan backward `row_idx - 1, row_idx - 2, ...` in `slot_offsets.bin` to the first produced row (`SLOT_PRODUCED == 1`). If `row.block_id == 0`: `0` when `epoch == 0`, else `header.first_slot - header.prev_last_slot_delta`. | O(skip run). |
| **`block_height`** | `None` if `first_block_height_block_id == u32::MAX` or `block_id < first_block_height_block_id`; else `Some(first_block_height + (block_id - first_block_height_block_id))`. | O(1). |
| **`block_time`** | `None` if `row.block_time_delta == i32::MIN`; else `Some(header.base_block_time + i64::from(row.block_time_delta))`. | O(1). Signed `i32` covers `±68 years` (handles clock skew & halts). |
| **`blockhash_id`** | `row.block_id + 1` on `BZSLOF3! v4` (unconditional `BOUNDARY_ID_ZERO`; on `v3`, `row.block_id + u32::from(BOUNDARY_ID_ZERO)`). | O(1). |
| **`previous_blockhash_id`** | `blockhash_id.saturating_sub(1)` (`block_id`; `0` on slot `0`). | O(1). |
| **`[prev_bh, cur_bh]`** | Read the two 32-byte hashes from `blockhash_registry.bin` at byte offset `(1 + tail_count + block_id - 1) * 32` (`tail_count >= 1`). Note: for `slot == 0`, Solana RPC `previousBlockhash` is `32` zero bytes (`11111111111111111111111111111111`) in Worker/resolver responses, whereas `BZBHR001` ID `0` stores `genesis_hash` for transaction `recent_blockhash` resolution. | O(1), 1 single 64 B read. |
| **`shard_id` & `byte_offset`** | When `header.shard_count > 0` (`v4`) or `FLAG_SHARDED_BLOCKS` (`v3`): `byte_offset = compressed_offset & 0xFFFF_FFFF`, `shard_id = (compressed_offset >> 32) as u16` → file `blocks-{shard_id:03}.zstd`. Otherwise `blocks.zstd` at `compressed_offset`. | O(1). |
| **`frames_len`** | **`v4`:** `f0_len + f1a_len + f2_len + f1b_len + f3_len`. **`v3`:** `f0_len + f1_len + f2_len + f3_len`. | O(1). Exact Main-Lane Zstd frames prefix. |
| **`main_sigs_bytes`** | **`v4`:** `row.main_sig_units` if `FLAG_VARIABLE_SIG_BYTES` (future PQ), else `row.main_sig_units * 64`. | O(1). |
| **`main_end` (`votes=false` prefix)** | **`v4`:** `frames_len + main_sigs_bytes`. | O(1). 1-GET prefix `[byte_offset .. byte_offset + main_end)` drops 100% of Consensus Frame `C`! |
| **`compressed_len` (`span_len`)** | **`v4`:** `main_end + row.c_len`. **`v3`:** `frames_len + 64 * row.signature_count`. | O(1). Exact block span `[byte_offset .. byte_offset + compressed_len)`. |
| **`c_zstd_len` & `raw_vote_sigs`** | **`v4`:** `vote_sig_bytes = f0.vote_sig_total() * 64`; `c_zstd_len = row.c_len - vote_sig_bytes`; `C_zstd = span[main_end .. main_end + c_zstd_len]`, `raw_vote_sigs = span[main_end + c_zstd_len .. span_len]`. | O(1) — zero extra row field needed! |
| **Single-tx sig slice** | **`v4`/`v6`:** Using `f0.vote_bitmap` (`vote_rank_before(tx_index)` via word `POPCNT`): if `is_vote_tx(tx_index)`, read inside `raw_vote_sigs` at `64 * sum(f0.vote_sig_counts[0..vote_idx])`; else read inside `main_raw_sigs` at `64 * sum(f0.main_sig_counts[0..main_idx])`. | O(1) range read on either lane. |
| **`uncompressed_len`** | Sum of RFC 8878 `Frame_Content_Size` across all non-empty Zstd frames (`F0`, `F1a`, `F2`, `F1b`, `F3`, `C_zstd`). | O(1); bounded by `96 MiB` in Worker/`slot_index` and `256 MiB` in native archive reader/firehose. |
| **`rewards_kind`** | 2 bits in row (`bits 24..=25` of `f0_len_and_flags` in `v4`): `0` = `None`, `1` = `Some([])` (0 rewards), `2` = `Some(non-empty)` (exact count at tail of Frame 2). | O(1). |
| **`main_program_ids`** | Frame 0 v6 stores 1-based local IDs `lid` into `7a`: `epoch_id = main_pubkey_ids[lid - 1]`. | O(1). |
| **`registry_bytes`** | `header.registry_pubkey_count * 32` | O(1). |
| **`blockhash_registry_bytes`** | `32 + (header.blockhash_tail_count + header.block_count) * 32` | O(1). |
| **`vote_hash_registry_bytes`** | `0` if `vote_hash_row_len == 0`; else `64 + header.block_count * header.vote_hash_row_len` (`row_len ∈ {32, 64}` in Definitive V3; legacy V2 `65 B` format is headerless and forbidden in Definitive V3). | O(1). |
| **Vote hash presence** | `Some(h)` iff `h != [0u8; 32]`, else `None` (`block_id_hash` is always `None` when `row_len == 32`). | O(1). |

---

## 4. Index, Registry & Archival Sidecar Files

### 4.1 `slot_offsets.bin` — `BZSLOF3! v4` (40 B Row, Authoritative) & `v3` (32 B Read Compat)

For **`BZSLOF3! v4`** (authoritative Definitive Lean V3), total file size = `128 + slot_count * 40` bytes (`17,280,128 B` = `16.48 MiB` for `432,000` slots; `+3.30 MiB/epoch` vs `v3`). Every row carries all 6 frame lengths (`f0_len`, `f1a_len`, `f2_len`, `f1b_len`, `f3_len`, `c_len`) plus `main_sig_units` so every 1-RTT prefix range read (`F0`, `F0+F1a`, `F0+F1a+F2`, `votes=false`, `C`-only, full block) is O(1) directly from the index without decoding Frame 0 first.

#### Fixed Header (`128 B` = 2 CPU cachelines)

| Offset | Size | Alignment | Type | Field | Semantics / Validation |
| ---: | ---: | :---: | :--- | :--- | :--- |
| `0` | `8` | 8 | `[u8; 8]` | `magic` | `b"BZSLOF3!"` |
| `8` | `2` | 2 | `u16` | `version` | **`4`** (authoritative `BZV3 v6+`; `3` retained for `BZV3 v4/v5` read compat) |
| `10` | `2` | 2 | `u16` | `header_len` | `128` |
| `12` | `2` | 2 | `u16` | `row_len` | **`40`** when `version == 4` (`32` when `version == 3`) |
| `14` | `2` | 2 | `u16` | `flags` | See `v4` / `v3` bitfields below |
| `16` | `4` | 4 | `u32` | `epoch` | Epoch number |
| `20` | `4` | 4 | `u32` | `slot_count` | `1..=4,194,303` (`2^22 - 1`, Alpenglow-safe) |
| `24` | `8` | 8 | `u64` | `first_slot` | Explicit first slot of epoch (`first_slot + slot_count` must not overflow `u64`) |
| `32` | `4` | 4 | `u32` | `block_count` | Produced blocks (`1..=slot_count`) |
| `36` | `4` | 4 | `u32` | `registry_pubkey_count` | Exact count of 32 B keys in `registry.bin` |
| `40` | `8` | 8 | `u64` | `blocks_bytes` | Exact sum of byte lengths of `blocks*.zstd` (`1..=2^42 - 1`, up to `4 TiB`) |
| `48` | `4` | 4 | `u32` | `prev_last_slot_delta` | `0` for `epoch == 0`; **strictly `> 0`** (and `<= first_slot`) for `epoch > 0` |
| `52` | `4` | 4 | `u32` | `first_block_height_block_id` | `u32::MAX` if all `None`; else `< block_count` |
| `56` | `8` | 8 | `u64` | `first_block_height` | `0` if `first_block_height_block_id == u32::MAX` |
| *—* | *—* | *—* | *—* | *Cacheline 1 (`byte 64`)* | *Time anchor, mirrored aux geometry, `I4` cross-file binding, & `v4` dispatch* |
| `64` | `8` | 8 | `i64` | `base_block_time` | Anchor Unix seconds for `row.block_time_delta` (`0` if all `None`) |
| `72` | `2` | 2 | `u16` | `blockhash_tail_count` | `0..=300` (`>= 1` on `v4`; mirrors `BZBHR001`) |
| `74` | `1` | 1 | `u8` | `vote_hash_row_len` | `0` (omitted), `32` (`bank_hash`), or `64` (`[bank_hash, block_id_hash]`) (`65` rejected, `D4`) |
| `75` | `1` | 1 | `i8` | `zstd_level` | Strictly one of `-1`, `3`, or `6` (canonical archival default `6`) |
| `76` | `2` | 2 | `u16` | `shard_count` | `0` (monolithic `blocks.zstd`) or `1..=1024` (sharded `blocks-000.zstd ..`) |
| `78` | `16` | 2 | `[u8; 16]` | `build_id` | `I4` conversion ID mirrored in `BZF003` & `BZVHR002` (`[0; 16]` only on pre-`I4` fixtures) |
| `94` | `8` | 2 | `[u8; 8]` | `registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(registry.bin)` |
| `102` | `8` | 2 | `[u8; 8]` | `blockhash_registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(blockhash_registry.bin)` |
| `110` | `8` | 2 | `[u8; 8]` | `vote_hash_registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(vote_hash_registry.bin)` (MUST be `[0; 8]` when `vote_hash_row_len == 0`) |
| `118` | `1` | 1 | `u8` | `block_version` | **`v4` only:** **`6`** (`BZV3 v6`; future `7` for PQ/TxV2). MUST be `0` on `version == 3`. |
| `119` | `1` | 1 | `u8` | `stored_frames_mask` | **`v4` only:** Bitmask of physical span sections stored in `blocks*.zstd`: `bit 0 = F0`, `1 = F1a`, `2 = F2`, `3 = F1b`, `4 = F3`, `5 = MAIN_SIGS`, `6 = FRAME_C`, `bit 7 = 0` (`0x7F` for full canonical archives; supports future partial/consensus-only stores cleanly without ambiguity!). MUST be `0` on `version == 3`. |
| `120` | `8` | 2 | `[u8; 8]` | `reserved` | Strictly zero (`[0u8; 8]`; all readers fail closed on non-zero bytes) |

**Header `flags: u16` for `BZSLOF3! v4` (`version == 4`):**
Canonical V3, compact payload, and `BOUNDARY_ID_ZERO` are unconditional on `v4`, and sharding is derived directly from `shard_count > 0`, leaving clean non-redundant flags:
- `bit 0` (`0x0001`): `V4_FLAG_FIRST_SEEN_REGISTRY` *(set iff `registry_order == "first-seen"`)*
- `bit 1` (`0x0002`): `V4_FLAG_HAS_REPLAY_BACKFILLED_METADATA` *(required whenever any tx carries replay bits `11..=14` or `generation.json` carries `replay_metadata_provenance`)*
- `bit 2` (`0x0004`): `V4_FLAG_VARIABLE_SIG_BYTES` *(future SIMD-0759 Post-Quantum mode; MUST be `0` when `block_version == 6`. When set on a future `block_version >= 7`, `row.main_sig_units` carries exact `main_sigs_bytes` instead of `sig_count` × `64 B`.)*
- `bits 3..=11` (`0x0FF8`): reserved zero (fail-closed)
- `bits 12..=15` (`0xF000`): **advisory flags** (readers MUST ignore unrecognized bits here)

*(Legacy `BZSLOF3! v3` `flags: u16` retain `bit 0 = CANONICAL_V3`, `bit 1 = COMPACT_HOT_PAYLOAD`, `bit 2 = INLINE_SIGNATURES`, `bit 3 = FRAME0_V4`, `bit 4 = BOUNDARY_ID_ZERO`, `bit 5 = FIRST_SEEN_REGISTRY`, `bit 6 = HAS_REPLAY_BACKFILLED_METADATA`, `bit 7 = SHARDED_BLOCKS`, `bit 8 = FRAME0_V5`, `bits 9..=11 = 0`, `bits 12..=15 = advisory`.)*

#### Fixed Dense Row for `BZSLOF3! v4` (`40 B`, at `128 + (slot - first_slot) * 40`)

Worker index pages (`BZIP` v2) carry 512 rows = `20,480 B` (`20 KiB`) per page (vs `16 KiB` for `v3`).

| Offset | Size | Alignment | Type | Field | Bit Layout / Rules |
| ---: | ---: | :---: | :--- | :--- | :--- |
| `0` | `8` | 8 | `u64` | `offset_and_id` | `bits 0..=41` = `compressed_offset` (if `shard_count > 0`: `bits 0..=31` = intra-shard `u32` offset, `bits 32..=41` = `shard_id` `0..=1023`; else byte offset in `blocks.zstd`); `bits 42..=63` = `block_id` (`0..=4,194,302`, strictly contiguous `0, 1, ..., block_count - 1` across produced rows) |
| `8` | `4` | 4 | `i32` | `block_time_delta` | `i32::MIN` = `None`; else `Some(base_block_time + delta)` |
| `12` | `4` | 4 | `u32` | `f0_len_and_flags` | `bits 0..=23` = `f0_len` (`u24`, max `16 MiB - 1`; `0` allowed iff `F0` omitted by `stored_frames_mask`); `bits 24..=25` = `rewards_kind` (`0=None`, `1=Some([])`, `2=Some(rows)`, `3` rejected); `bit 26` = `HAS_VOTE_LANE`; `bit 27` = `HAS_CONSENSUS_META` (`consensus_block_id` or `block_markers`); `bit 28` = `INCOMPLETE_METADATA` (`I6`/`G3`/`G4`); `bits 29..=30` = zero (fail-closed); **`bit 31` = `SLOT_PRODUCED`** (`1` on every produced row; `0` = skipped slot, where all `40` bytes MUST be `0x00`) |
| `16` | `4` | 4 | `u32` | `f1a_len` | Zstd Frame 1a byte length (`0` iff elided: `main_tx_count == 0` or `F1a` omitted by mask) |
| `20` | `4` | 4 | `u32` | `f2_len` | Zstd Frame 2 byte length (`0` iff elided: no Main-Lane metadata AND no emitted rewards tail) |
| `24` | `4` | 4 | `u32` | `f1b_len` | Zstd Frame 1b byte length (`0` iff elided: `main_tx_count == 0`) |
| `28` | `4` | 4 | `u32` | `f3_len` | Zstd Frame 3 byte length (`0` iff elided: no Main-Lane metadata) |
| `32` | `4` | 4 | `u32` | `c_len` | Total Consensus Frame `C` byte length (`C_zstd + raw_vote_sigs`; `0` iff `!HAS_VOTE_LANE && !HAS_CONSENSUS_META` or `FRAME_C` omitted by mask) |
| `36` | `4` | 4 | `u32` | `main_sig_units` | Main-Lane raw signature count (`× 64 B` when `VARIABLE_SIG_BYTES == 0`; exact byte length when `VARIABLE_SIG_BYTES == 1`; cap `32 MiB`) |

**Row Validation Invariants (`v4`):** Every produced row (`bit 31 == 1`) MUST satisfy: `block_id < header.block_count`, `main_sigs_bytes <= 32 MiB`, `f0_len > 0` whenever `(stored_frames_mask & STORED_FRAME_0) != 0`, `c_len == 0` iff neither `HAS_VOTE_LANE` nor `HAS_CONSENSUS_META` is set (when `STORED_FRAME_C` is set), `span_len = f0_len + f1a_len + f2_len + f1b_len + f3_len + main_sigs_bytes + c_len` is between `1` and **`100,663,296` bytes (`96 MiB`, `W15`)**, and `[byte_offset .. byte_offset + span_len)` lies inside `4,294,967,295 B` (when `shard_count > 0`, with `shard_id < header.shard_count`) or `header.blocks_bytes` (when monolithic). Across the whole file, produced rows MUST have contiguous `block_id = 0, 1, ..., header.block_count - 1`, and byte spans MUST tile `header.blocks_bytes` exactly without gaps or overlaps.

*(Legacy `BZSLOF3! v3` `32 B` row: `[0..8] offset_and_id`, `[8..12] block_time_delta`, `[12..16] f0_len`, `[16..20] f1_len`, `[20..24] f2_len`, `[24..28] f3_len`, `[28..32] sig_count(u24) | rewards_kind(u2) | ALPENGLOW_MARKERS(b26) | INCOMPLETE_METADATA(b27) | zero(b28..=31)`.)*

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
    "encoder_rules": "v6-f1a-soa-f2-order-frame-c",
    "verify_stride": 1,
    "files": [
      { "name": "blocks-000.zstd", "size": 4294901234, "sha256": "<64-hex-lowercase>" }
    ]
  }
  ```
  *(Note: each entry in `files` uses `"size"`, NOT `"bytes"`; default `generation_id` is `"canonical-v3-epoch-<epoch>"`; `converter_version` appends `"-dirty"` when built from a modified git tree; `source_v2_digest`, `seed`, `converter_version`, `encoder_rules`, and `verify_stride` are optional and omitted when `null` — `upgrade` writes all applicable fields including `encoder_rules = "v6-f1a-soa-f2-order-frame-c"`, while `seal` writes `converter_version` + `encoder_rules` and omits `source_v2_digest`/`seed`/`verify_stride`. `replay_metadata_provenance` also rejects unknown fields.)*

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

## 5. Block Store (`blocks-NNN.zstd` / `blocks.zstd`) & `BZV3 v6` Frames

### 5.1 Physical Block Span, 1-RTT Prefix Ordering & Canonical Empty-Frame Elision

Produced blocks are concatenated with **zero padding and zero per-block wrappers**. When `shard_count > 0`, shards (`blocks-000.zstd`, `blocks-001.zstd`, …) roll over strictly on block boundaries whenever `cur_offset > 0 && cur_offset + block_span > shard_max_bytes` (default `4,294,967,295` = `2^32 - 1`).

Each `BZV3 v6` block span `[byte_offset .. byte_offset + span_len)` orders frames strictly by 1-RTT serving/indexing prefix so **every common query is a single contiguous byte-range read** with zero wasted bytes:

```text
├── Frame 0 v6     (f0_len B, Zstd w/ content_size)        ← Directory, Stage-1 filters FIRST, 7c LAST
├── Frame 1a v6    (f1a_len B, Zstd or 0 B if M == 0)      ← Main Lane SoA: [tx_flags][accounts_arena][exec_meta_arena]
├── Frame 2 v6     (f2_len B, Zstd or 0 B if empty)        ← Main Lane State + Rewards (Flipped: [state_len][state][rewards])
├── Frame 1b v6    (f1b_len B, Zstd or 0 B if M == 0)      ← Main Lane Pure Execution (V1 rem config, rbh, ix accounts/data)
├── Frame 3 v6     (f3_len B, Zstd or 0 B if no trace)     ← Main Lane Execution Trace (key-patched CPI + predicted logs)
├── main_raw_sigs  (main_sigs_bytes B, raw)                ← Uncompressed Main-Lane Ed25519 signatures (64 B × main_sig_units)
└── Frame C        (c_len B, [C_zstd][raw_vote_sigs] or 0) ← Dedicated Consensus Frame: Alpenglow meta FIRST + TowerBFT Vote Lane
```

**Canonical empty-frame elision:** Whenever any frame has 0 logical bytes (e.g., `F1a`/`F1b` when `main_tx_count == 0`, `F2` when Main Lane has no metadata and no emitted rewards tail, `F3` when Main Lane has no metadata, or `C` when `!HAS_VOTE_LANE && !HAS_CONSENSUS_META`), the encoder writes **`0` bytes** (NO empty Zstd header) and records `len == 0` in the `BZSLOF3! v4` row. Readers fail closed if an elided condition carries non-zero bytes.

**Single-Range-GET Selective Prefix Tiers (O(1) directly from `BZSLOF3! v4` `40 B` row):**
1. **Block filter / directory:** `[0 .. f0_len)` (`F0` only)
2. **Two-stage account / LUT / wallet tx filter:** `[0 .. f0_len + f1a_len)` (`F0 + F1a`; skips `exec_meta_arena` in `0 ns`, never reads `F2`/`F1b`/`F3`/`C`)
3. **Complete State, SOL/Token Balances, Fees & Rewards (`mode=state`):** `[0 .. f0_len + f1a_len + f2_len)` (`F0 + F1a + F2`; 1 single range GET, **skips `F1b`, `F3`, `main_raw_sigs`, and `C`**! And `F2`'s leading `state_len` skips up to 1.32M epoch-boundary rewards in `0 ns`!)
4. **Full Block Without Consensus Votes (`?votes=false` / `?excludeVotes=true`):** `[0 .. main_end)` (`F0 + F1a + F2 + F1b + F3 + main_raw_sigs`; 1 single range GET, drops 100% of Consensus Frame `C` = `44%–82%` byte reduction on TowerBFT epochs, zero `vote_hash_registry.bin` reads!)
5. **Consensus-Only (`?mode=consensus`):** `[main_end .. span_len)` (`C` only; decodes Alpenglow `consensus_block_id` & `block_markers` with **zero Frame 0 and zero `registry.bin` dependency**)
6. **Full `getBlock`:** `[0 .. span_len)` in **1 single range read**

---

### 5.2 Frame 0 v6 — Stage-1 Filter Prefix, 3-Tier Local Pubkey Space & Reward-Only Tail

**Unified 1-based block-local pubkey ID space (`[7a][7b][7c]` — zero permutation / zero merge on `BZV3RSV2` & `BZV3RES2`):**
- **`1 ..= K_main`** (`7a`, `main_pubkey_ids`): sorted ascending epoch `registry.bin` IDs touched by Main Lane (`F1a`/`F1b`/`F2`/`F3` and `block_mints`). Every Main-Lane key reference MUST lie in `1..=K_main`.
- **`K_main + 1 ..= K_main + K_vote`** (`7b`, `vote_only_pubkey_ids`, present iff `HAS_VOTE_LANE`): sorted ascending epoch IDs touched **only** by the Vote Lane in Frame `C`, strictly disjoint from `7a`. Vote-Lane references may index `1..=K_main + K_vote`.
- **`K_main + K_vote + 1 ..= K_total`** (`7c`, `reward_only_pubkey_ids`): sorted ascending epoch IDs touched **only** by `F2.block_rewards`, strictly disjoint from `7a ∪ 7b`. Placed **LAST** in Frame 0 so all account/program/mint filters and `rewards=false` callers stop parsing before `7c`!
- Raw inline pubkeys (`CompactPubkey::Raw`) are **forbidden** across all `BZV3 v6` frames.

| # | Field | Wire Encoding | Validation / Purpose |
| :-: | :--- | :--- | :--- |
| 1 | `magic` | `[u8; 4] = b"BZV3"` | Fixed |
| 2 | `version` | `u8 = 6` | Fixed (`4`/`5` retained for `BZSLOF3! v3` read compat) |
| 3 | `f0_flags` | `u8` | `bit 0 = HAS_VOTE_LANE` (`0x01`); `bits 1..=7 MUST be 0` (fail-closed) |
| 4 | `slot` | `varint u64` | **MUST equal** `slot` derived from `BZSLOF3! v4` |
| 5 | `main_tx_count` | `varint u32` | Main-Lane tx count `M` (`M + V <= 262,144`) |
| 6 | `vote_tx_count` | *(iff `HAS_VOTE_LANE`)* `varint u32` | Vote-Lane tx count `V >= 1` (`0` rejected when `HAS_VOTE_LANE == 1`) |
| — | *Stage-1 Filter Prefix* | *(placed FIRST so filters stop early!)* | *Zero-alloc prefix scan terminates as soon as `target_id > max_main_id`!* |
| 7a.0 | `max_main_id` | `varint u32` | `0` if `7a` empty, else `main_pubkey_ids.last()` (O(1) upper-bound early-out!) |
| 7a | `main_pubkey_ids` | `count: varint u32` + `count` gaps (`>= 1`) | Strictly ascending epoch IDs (`1..=K_main`) |
| 8 | `main_program_lids` | `count: varint u32` + `count` gaps (`>= 1`) | Strictly ascending local IDs in `1..=K_main` invoked by Main Lane (top-level + CPI) |
| 9 | `block_mints` | `count: varint u32` + `count × (mint_lid: varint u32, prog_lid: varint u32, decimals: u8)` | 100%-complete mint table (`mint_lid ∈ 1..=K_main`; `prog_lid == 0` = `None`, else `1..=K_main`) |
| — | *Optional Vote-Lane Tables* | *(present iff `HAS_VOTE_LANE == 1`)* | *0 bytes on Alpenglow epochs `1065+`!* |
| 7b.0 | `max_vote_id` | *(iff `HAS_VOTE_LANE`)* `varint u32` | `0` if `7b` empty, else `vote_only_pubkey_ids.last()` |
| 7b | `vote_only_pubkey_ids` | *(iff `HAS_VOTE_LANE`)* `count: varint u32` + `count` gaps | Strictly ascending epoch IDs disjoint from `7a` (`K_main + 1 ..= K_main + K_vote`) |
| — | *Hashes, Signatures & Lane Map* | | |
| 10 | `block_blockhash_ids` | `count: varint u32` + `count` `zigzag i64` deltas | Strictly ascending signed epoch blockhash IDs (`i32` range) across both lanes |
| 11 | `block_vote_refs` | *(iff `HAS_VOTE_LANE`)* `count: varint u32` + `count × packed: varint u32 = (gap << 2) \| mask` | Strictly ascending Vote-Lane `BZVHR002` refs (`mask ∈ {1, 2, 3}`; 0 bytes when `!HAS_VOTE_LANE`) |
| 12a | `main_sig_counts` | *(iff `M > 0`)* RLE: `runs: varint u32`, `runs × (run_len: varint u32, sig_count: u8)` | `sum(run_len) == M`; `sum(run_len * sig_count) == row.main_sig_units` (when `!VARIABLE_SIG_BYTES`) |
| 12b | `vote_sig_counts` | *(iff `HAS_VOTE_LANE`)* RLE: `runs: varint u32`, `runs × (run_len: varint u32, sig_count: u8)` | `sum(run_len) == V`; every `sig_count ∈ {1, 2}` |
| 12c | `vote_bitmap` | *(iff `HAS_VOTE_LANE`)* `ceil((M + V) / 8)` raw bytes | LSB-first bit `ti & 7` of byte `ti >> 3` is `1` iff block tx `ti` is in Frame `C` Vote Lane. Exact popcount MUST equal `V`; unused high bits in final byte MUST be `0`. |
| — | *Reward-Only Tail* | *(placed LAST so tx filters skip it!)* | |
| 7c | `reward_only_pubkey_ids` | `count: varint u32` + `count` gaps (`>= 1`) | Strictly ascending epoch IDs disjoint from `7a ∪ 7b` (`K_main + K_vote + 1 ..= K_total`). No trailing bytes permitted. |

---

### 5.3 Frame 1a v6 (Main Lane SoA) & Frame 1b v6 (Main Lane Pure Execution)

#### Sub-frame `F1a` — Main Lane Structure-of-Arrays (`f1a_len` B; elided to `0 B` when `M == 0`)

`F1a` separates per-tx flags, account keys/LUTs, and execution metadata into **three contiguous arenas** so Stage-2 account filters (`find_v6_f1a_matching_txs`) scan `accounts_arena` with `exclude_failed` via `tx_flags` and **skip `exec_meta_arena` in `0 ns`**:

| # | Field | Wire Encoding | Purpose / Validation |
| :-: | :--- | :--- | :--- |
| 1 | `main_tx_flags` | `[u16 LE; M]` (`2 * M` fixed bytes) | O(1) indexable per-Main-tx flags (`0=HAS_METADATA`, `1=MESSAGE_V0`, `2=TX_RAW_FALLBACK` *(forbidden)*, `3=METADATA_RAW_FALLBACK` *(forbidden)*, `4=HAS_RETURN_DATA`, `5=HAS_LOGS`, `6=HAS_INNER_IX`, `7=HAS_TOKEN_BALANCES`, `8=HAS_LOADED_ADDRESSES`, `9=HAS_ERROR`, `10=HAS_COMPACT_VOTE_IX`, `11..=14=REPLAY_BACKFILLED`, `15=0` fail-closed). Replay bits `11..=14` require `bit 0` AND `BZSLOF3! v4` header bit `1`. |
| 2 | `accounts_arena` | `byte_len: varint u32`, followed by `byte_len` bytes | `M` packed per-tx account entries (exact byte layout below). |
| 3 | `exec_meta_arena` | Remainder of `F1a` (`M` packed entries, no trailing bytes) | Per-tx header bytes `[1..3]`, `F3` fee/CU metadata, and `outer_program_indices` (never read by account filters!). |

**Exact byte layout of each entry in `F1a.accounts_arena`:**
1. **`acct_tag: u8`** = `msg_kind | (loaded_mode << 2) | (inline_static << 4)`:
   - `msg_kind = acct_tag & 0x03` ∈ `{0: Legacy, 1: V0, 2: V1}` (**`3` reserved for future Transaction V2**, rejected in `v6`).
   - `loaded_mode = (acct_tag >> 2) & 0x03` ∈ `{0: None, 1: AltCachePredicted, 2: RawFallback, 3: RawTxFallback}` (`3` requires `TX_RAW_FALLBACK`, forbidden in Canonical V3; `1` requires `msg_kind == 1` (`V0`) and `HAS_METADATA`; `loaded_mode != 0` requires `HAS_METADATA`).
   - `inline_static = acct_tag >> 4`: if `0..=14`, exact `static_len`; if **`15`**, followed immediately by `static_len: varint u32` (`<= 256`; saves 1 byte on `~90%` of transactions!).
2. **`static_account_keys`:** `static_len` local pubkeys (`lid: varint u32`, `1 <= lid <= K_main`). Must satisfy `main_sig_counts[mi] <= static_len`.
3. **If `msg_kind == 1` (`V0`), single-pass per-LUT `address_table_lookups` + inline `AltCache` misses:** `lut_count: varint u32` (`<= 256`), then `lut_count` entries of:
   - `table_lid: varint u32` (`1 <= table_lid <= K_main`)
   - `w_len: varint u32` + `w_len` literal `u8` `writable_indexes`; if `loaded_mode == 1`, immediately followed by one `resolved_lid: varint u32` (`1..=K_main`) for each `(table_lid, w_idx)` **cache miss** (inserting into `main_alt_cache` immediately, **zero rewind / zero temp buffer**!)
   - `r_len: varint u32` + `r_len` literal `u8` `readonly_indexes`; if `loaded_mode == 1`, immediately followed by one `resolved_lid: varint u32` for each `(table_lid, r_idx)` **cache miss**.
4. **If `loaded_mode == 2` (`RawFallback`):** `loaded_w: Vec<local_id>` then `loaded_r: Vec<local_id>` (does NOT read or mutate `main_alt_cache`). Total `static_len + loaded_w.len() + loaded_r.len() <= 256`.

**Exact byte layout of each entry in `F1a.exec_meta_arena`:**
1. **`exec_tag: u8`** = `inline_ix | (has_limit << 4) | (has_price << 5) | (cu_class << 6)`:
   - `inline_ix = exec_tag & 0x0F`: if `0..=14`, exact `ix_count`; if `15`, `ix_count: varint u32` follows after optional fee/CU fields.
   - `has_limit` (`bit 4`), `has_price` (`bit 5`), and `cu_class` (`bits 6..=7`: `0=none`, `1=vote`, `2=single-System`, `3=explicit cb_ix_count`) follow the exact `F3`/`A1` rules: for `Legacy`/`V0`, `has_limit`/`has_price` hoist the **first** `SetComputeUnitLimit`/`SetComputeUnitPrice`; for `V1`, they hoist `CompactTransactionConfig.{compute_unit_limit, priority_fee}`.
2. **`header_tail`:** 2 fixed bytes (`num_readonly_signed_accounts: u8`, `num_readonly_unsigned_accounts: u8`). `num_required_signatures` is reconstructed from `f0.main_sig_counts[mi]`.
3. **Optional fee/CU fields (`F3`):** `limit: varint u32` (if `has_limit`), `price: varint u64` (if `has_price`), `cb_ix_count: varint u32` (if `cu_class ∈ {2, 3}`).
4. **`outer_program_indices`:** optional `ix_count: varint u32` (iff `inline_ix == 15`), followed by `ix_count` literal `u8` bytes (`program_id_index` for each top-level instruction).

#### Sub-frame `F1b` — Main Lane Pure Execution Bodies (`f1b_len` B; elided to `0 B` when `M == 0`)

`F1b` contains **strictly** the `M` concatenated per-transaction instruction bodies (zero outer length prefix, **zero consensus tail** — `consensus_block_id` and `block_markers` live in Dedicated Consensus Frame `C`!):

1. **If `msg_kind == 2` (`V1`), remaining `config` fields (`A1`):**
   - `v1_rem_mask: u8`: `bit 0 = has loaded_accounts_data_size_limit`, `bit 1 = has heap_size`, `bits 2..=7 MUST be 0` (fail-closed).
   - Optional `loaded_accounts_data_size_limit: varint u32` (bit 0) and `heap_size: varint u32` (bit 1).
2. **`recent_blockhash: OwnedCompactRecentBlockhash`:** `0x00 + zigzag i32` (`Id`) OR `0x01 + [u8; 32]` (`Nonce`).
3. **`ix_count` instruction bodies** *(using `ix_count` from `F1a.exec_meta_arena`)*, each `(accounts: Vec<u8>, data: ArchiveV2HotInstructionData)` using the exact `F3` first-limit/first-price omission rule (for Legacy/V0, the first `SetComputeUnitLimit` and first `SetComputeUnitPrice` omit their varint payloads in `F1b`, restored from `F1a.exec_meta_arena`; subsequent occurrences and all V1 instructions keep payloads inline) and strict `F1a`↔`F1b` cross-validation.
   - **G1 Main-Lane Vote Hash Rule (Fail-Closed):** Any compact vote instruction (tags `5..=8`) residing in Main Lane (e.g., mixed vote + ComputeBudget, multi-vote, or V0 vote) **MUST** store its hashes inline as `ArchiveV2VoteHashRef::Zero` or `Raw([u8; 32])` and **MUST NEVER** emit `ArchiveV2VoteHashRef::Block(bid)`. Readers reject `Block(bid)` in `F1b`, guaranteeing `votes=false` never touches `vote_hash_registry.bin`!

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

### 5.4 Frame 2 v6 — Main Lane State & Balances (Flipped for O(1) `0 ns` Reward Skip)

**Flipped top-level Frame 2 layout (`f2_len` B; elided to `0 B` iff `main_state_arena` is empty AND no rewards tail is emitted):**

1. **`state_arena` FIRST:** `state_len: varint u32`, followed by `state_len` bytes containing one `CompactMetaStateV3` record for every **Main-Lane** transaction with `tx_flags & HAS_METADATA != 0` (in ascending Main-Lane order, maintaining Main-Lane-only `sol_state` and `tok_state`; ALT loaded addresses live in `F1a`).
   - Because `state_arena` precedes `block_rewards`, readers with `rewards=false` (`discard_rewards=true`) finish after `state_len` bytes and **skip up to 1.32M epoch-boundary rewards in `0 ns`** without touching a single reward byte!
2. **`block_rewards` TAIL:** Present iff `row.rewards_kind == 2` (`Some(non-empty)`) OR (`row.rewards_kind == 1` AND `num_partitions.is_some()`). When omitted (`rewards_kind == 0` or `rewards_kind == 1` with `num_partitions == None`), `0` bytes follow `state_arena` (no trailing bytes permitted). When present, encoded as Wincode LEB128 `ArchiveV2HotRewards`:
   - `num_partitions: Option<varint u64>` (`0x00` or `0x01 + varint u64`)
   - `reward_count: varint u64` (`<= 2,097,152`; `0` iff `rewards_kind == 1`, `>= 1` iff `rewards_kind == 2`), followed by `reward_count` `CompactReward` records:
     - `pubkey: CompactPubkey` (local ID in `1..=K_total` across `[7a][7b][7c]`; `Raw` forbidden)
     - `lamports: zigzag i64`
     - `post_balance: varint u64`
     - `reward_type: zigzag i32` (`0 = Unspecified / null`, `1 = "Fee"`, `2 = "Rent"`, `3 = "Staking"`, `4 = "Voting"`)
     - **Commission union tag (`I3`, SIMD-0291 basis-points support):**
       - `0x00`: `commission = None, commission_bps = None`
       - `0x01, c: u8`: `commission = Some(c), commission_bps = None` *(historically mainnet `0..=1002`)*
       - `0x02, bps: varint u16`: `commission = None, commission_bps = Some(bps)` *(historically mainnet `1003+`)*
       - `0x03, c: u8, bps: varint u16`: `commission = Some(c), commission_bps = Some(bps)`
   - *Streaming note (`I8`):* Readers stream `CompactReward` records directly out of `frame2_bytes[state_end..]` without allocating a `Vec<CompactReward>`.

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
- `0x00` = `None`. The writer sets the `INCOMPLETE_METADATA` row bit (bit `28` in `BZSLOF3! v4`, bit `27` in `v3`) for every transaction with `inner_instructions == None` **except** Solana fees-only pre-execution failures (`err: Some(_) && inner_instructions == None && logs == None`, which never executed BPF/CPI and therefore have complete Frame-0 account/program/mint metadata).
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

### 5.6 Dedicated Consensus Frame `C` (`[C_zstd][raw_vote_sigs]`)

Frame `C` occupies the trailing `row.c_len` bytes of the block span (`[main_end .. span_len)`), elided completely (`c_len == 0`) whenever `!HAS_VOTE_LANE && !HAS_CONSENSUS_META`:

```text
Frame C (row.c_len B):
  ├── C_zstd        (c_len - 64 * vote_sig_total B, RFC 8878 Zstd w/ content_size)
  └── raw_vote_sigs (64 * vote_sig_total B, uncompressed raw Ed25519 signatures)
```

#### Exact Uncompressed `C_zstd` Layout (Alpenglow Meta FIRST, TowerBFT Vote Lane SECOND)
1. **`c_flags: u8`** (MUST be non-zero; fail-closed on unknown bits):
   - `bit 0` (`0x01`): `C_FLAG_HAS_CONSENSUS_BLOCK_ID`
   - `bit 1` (`0x02`): `C_FLAG_HAS_BLOCK_MARKERS`
   - `bit 2` (`0x04`): `C_FLAG_HAS_VOTE_LANE` *(MUST match `BZSLOF3! v4` row bit `26` and `F0` bit `0`)*
   - `bit 3` (`0x08`): `C_FLAG_HAS_TLV_EXT` *(reserved for future TLV consensus extensions; fail-closed in `v6`)*
   - `bit 4` (`0x10`): `C_FLAG_HAS_RAW_PQ_TAIL` *(reserved for future uncompressed PQ consensus cert tail; fail-closed in `v6`)*
   - `bits 5..=7`: zero (fail-closed)
2. **Alpenglow Consensus Metadata (0 Frame-0 / 0 `registry.bin` dependency!):**
   - If `bit 0`: `consensus_block_id: [u8; 32]` (32 literal bytes)
   - If `bit 1`: `marker_count: varint u32` (`1..=1,024`), then `marker_count × (len: varint u32, raw_bytes)`
   *(A consensus-only reader stops immediately after step 2 without decoding Frame 0, `registry.bin`, or the Vote Lane!)*
3. **TowerBFT Vote Lane (iff `bit 2` is set, `V = f0.vote_tx_count >= 1`):**
   - `vote_tx_flags`: `[u16 LE; V]` (`2 * V` fixed bytes)
   - `vote_msgs_arena`: `len: varint u32` + `len` bytes (`V` simplified Legacy 1-ix vote messages, each: `[h1, h2]: 2 B`, `key_count: varint u32`, `key_count` local pubkeys in `1..=K_main + K_vote`, `recent_blockhash: OwnedCompactRecentBlockhash`, `program_id_index: u8`, `accounts: Vec<u8>`, `data: ArchiveV2HotInstructionData`).
   - `vote_state_arena`: `len: varint u32` + `len` bytes (`CompactMetaStateV3` for each Vote-Lane tx with `HAS_METADATA`, using its own strictly isolated `vote_sol_state`, `tx_pred` with `predicted_cu = 2_100` and `predicted_fee = sig_count * 5_000`, and zero Main-Lane coupling!).
   - `vote_trace_arena`: remainder of `C_zstd` (`inner_instructions` + `logs` using V5 trace codec for each Vote-Lane tx with `HAS_METADATA`; no trailing bytes permitted).

#### Exact Consensus-Vote Predicate & `G1` Vote Hash Rule
A transaction is placed in Frame `C`'s **Vote Lane** if and only if **all** of the following hold:
1. Legacy message (`msg_kind == 0`, not raw fallback) with `signature_count ∈ {1, 2}` and exactly `1` top-level instruction targeting `VOTE_PROGRAM_ID`.
2. The single instruction is a typed consensus vote (`tags 5..=8`: `VoteCompactUpdateVoteState*` / `VoteTowerSync*`), or raw/unknown vote bytes whose 4-byte LE discriminant is one of the **8 consensus vote discriminants** `{2: Vote, 6: VoteSwitch, 8: UpdateVoteState, 9: UpdateVoteStateSwitch, 12: CompactUpdateVoteState, 13: CompactUpdateVoteStateSwitch, 14: TowerSync, 15: TowerSyncSwitch}`. Administrative Vote program instructions (`VoteWithdraw`, `Authorize`, `InitializeAccount`, `UpdateCommission`, etc.) stay in **Main Lane**.
3. `is_consensus_vote_metadata_eligible`: if `HAS_METADATA`, the transaction has **no** loaded addresses, **no** token balances, **no** return data, **no** per-tx rewards, and **no** non-empty `inner_instructions`.

**`G1` Canonical `vote_hash_registry.bin` Construction:** Only **Vote-Lane** consensus votes populate `vote_hash_registry.bin` (in strict `(block_id, tx_index, ix_index)` order) and emit `ArchiveV2VoteHashRef::Block(bid)`. Main-Lane compact vote instructions keep hashes `Zero`/`Raw`. Consequently, `?votes=false` / `MainOnlyNoVotes` readers **never** read `vote_hash_registry.bin` or `7b`.

---

### 5.7 Future Protocol Runway (Alpenglow, Post-Quantum SIMD-0759, Full PDA State Diffs)

`BZSLOF3! v4` + `BZV3 v6` is designed so major Solana protocol upgrades slot in cleanly without invalidating historical epochs:
- **Alpenglow Consensus Cutoff (`epoch 1065+`):** On Alpenglow epochs, `HAS_VOTE_LANE == 0` so `7b`, `block_vote_refs`, `vote_sig_counts`, `vote_bitmap`, `vote_hash_registry.bin`, and Vote-Lane arenas take **0 bytes**; Frame `C` carries only `consensus_block_id` and `block_markers` (`?mode=consensus` decodes them in 1 range GET with zero Frame 0 / registry dependency).
- **Transaction V2 & Post-Quantum Signatures (SIMD-0759):** `BZSLOF3! v4` header `block_version` (byte `118`) bumps cleanly to `7`; `V4_FLAG_VARIABLE_SIG_BYTES` (flag bit `2`) switches `row.main_sig_units` from `sig_count × 64 B` to exact byte length; `F1a` `msg_kind == 3` is reserved for Transaction V2; and `C_FLAG_HAS_RAW_PQ_TAIL` (bit `4`) reserves an uncompressed post-quantum certificate tail after `C_zstd`.
- **Future Full PDA Account-State & Lamport Diffs:** Because `stored_frames_mask` (byte `119`) and `block_version` (byte `118`) self-describe stored frames per epoch, full replayed account-data state diffs (`5–25 MB raw/block`) can be appended as a dedicated optional frame or companion delta stream in a future version without bloating `getBlock` hot frames (`F0..F3`).

---

### 5.8 End-to-End Block Reconstruction Algorithm (Third-Party Reader Checklist — `BZV3 v6`)

To decode block `slot` from a Definitive Lean V3 (`BZSLOF3! v4` + `BZV3 v6`) epoch directory:
1. Read `slot_offsets.bin[0..128]` (`BZSLOF3!`) and validate `version == 4`, `row_len == 40`, `block_version == 6`, `stored_frames_mask`, `vote_hash_row_len ∈ {0, 32, 64}`, `zstd_level ∈ {-1, 3, 6}`, and zero reserved bytes `[120..128)`.
2. Read the 40-byte row at `128 + (slot - first_slot) * 40`. If `(f0_len_and_flags & (1 << 31)) == 0`, confirm all 40 bytes are `0x00` and return skipped slot.
3. Derive `parent_slot`, `block_height`, `block_time`, `blockhash_id`, `previous_blockhash_id`, `shard_id`, `byte_offset`, `frames_len`, `main_sigs_bytes`, `main_end`, and `span_len` (`1..=96 MiB`) using Section 3.
4. Issue **1 single range read** for the desired tier (`[0..f0_len+f1a_len+f2_len)` for `mode=state`, `[0..main_end)` for `votes=false`, `[main_end..span_len)` for `mode=consensus`, or `[0..span_len)` for full `getBlock`).
5. Decompress Frame 0 (`span[0..f0_len]`), decode `BZV3 v6`, verify `f0.slot == slot`, `f0.has_vote_lane() == row.has_vote_lane()`, `f0.main_sig_total() == row.main_sig_units`, and no trailing bytes.
6. Resolve 32-byte pubkeys from `registry.bin` in direct local-ID order `[7a][7b?][7c?]` (skipping `7b` when `!include_votes`, skipping `7c` when `!include_rewards`); resolve `[prev_bh, cur_bh]` + `f0.block_blockhash_ids` from `blockhash_registry.bin`; resolve `f0.block_vote_refs` from `vote_hash_registry.bin` only when `include_votes && !f0.block_vote_refs.is_empty()`.
7. Decompress `F1a` (if `f1a_len > 0`): parse `main_tx_flags`, `accounts_arena` (updating `main_alt_cache` inline per LUT), and `exec_meta_arena` (computing `V5TxFrame1Predict` per Main tx). *(Stage-2 account filters stop after `accounts_arena`!)*
8. Decompress `F2` (if `f2_len > 0`): decode `state_arena` (Main-Lane `CompactMetaStateV3` records with `sol_zero_sum` and `tok_state`), then decode or skip (`0 ns`) the trailing `block_rewards`. *(State-only readers stop here!)*
9. Decompress `F1b` (if `f1b_len > 0`) and `F3` (if `f3_len > 0`): reconstruct Main-Lane messages (verifying strict `F1a`↔`F1b` fee/CU parity and forbidding `ArchiveV2VoteHashRef::Block`) and execution traces (`v5_patched_bytes` + `V5LogState`).
10. If `c_len > 0` and `(include_votes || row.has_consensus_meta())`: split `C` at `c_zstd_len = c_len - 64 * f0.vote_sig_total()` into `(C_zstd, raw_vote_sigs)`, decompress `C_zstd`, extract `consensus_block_id` + `block_markers`, and (if `include_votes && has_vote_lane`) decode Vote-Lane messages, isolated `vote_state_arena`, and `vote_trace_arena`.
11. Interleave Main-Lane and Vote-Lane transactions and signatures into exact block `tx_index` order using `f0.vote_bitmap` (or emit Main Lane directly when `!include_votes || !has_vote_lane`).

---

# Part II — Ephemeral Serving Wire Formats (Never Stored on Disk)

## 6. Serving Wire Formats (`BZV3FRM2`, `BZV3RSV2`, `BZV3RES2`, `BZV3TX01`, & Legacy `v1`)

> **Important:** None of the formats in Section 6 are stored on disk in archive epochs. `BZV3FRM2`, `BZV3RSV2`, and `BZV3TX01` (and legacy `BZV3FRM1`/`BZV3RSV1` for `v3`/`v5` epochs) are constructed on-the-fly in memory by the Cloudflare Worker for `.bin` HTTP clients; `BZV3RES2` (and `BZV3RES1` for `v3`/`v5`) is the internal packed response returned by the `bz-2` resolution service to the Worker. All wire formats are self-describing by their 8-byte magic, so the outer `BlockzillaGetBlockBundleV1` envelope requires zero encoding-enum churn!

### 6.1 `BlockzillaGetBlockBundleV1` Envelope (`GET /block/:slot.bin`)
Serialized using **Wincode strict minimal LEB128** (`6-2`). Supports query modes `?votes=false` / `?excludeVotes=true`, `?mode=state`, `?mode=consensus`, `?rewards=false`, and `?resolve=skip`:

| # | Field | Wire Encoding | Notes |
| :-: | :--- | :--- | :--- |
| 1 | `version` | `varint u16` | `1` |
| 2 | `slot` | `varint u64` | Block slot |
| 3 | `hot_block_encoding` | `u8` | `0=Wincode`, `1=ZstdWincode`, **`2=V3StoredFrames` (`BZV3FRM2` for `v6`, `BZV3FRM1` for `v4/v5`)**, `3=V3ResolveInfo` |
| 4 | `hot_block` | `Vec<u8>` (`len: varint u32` + bytes) | Encoded block payload (`BZV3FRM2` / `BZV3FRM1`) |
| 5 | `block_access_encoding` | `u8` | **`3=V3ResolveInfo` (`BZV3RSV2` for `v6`, `BZV3RSV1` for `v4/v5`)** (or `0` when `?resolve=skip`) |
| 6 | `block_access` | `Option<Vec<u8>>` (`0x00` or `0x01 + len: varint u32 + bytes`) | `BZV3RSV2` / `BZV3RSV1` resolve payload (`0x00` when `?resolve=skip`) |

### 6.2 `BZV3FRM2` — `BZV3 v6` Stored-Frames Payload (`64 B` Cacheline Header + Verbatim Frames)

Prepended in RAM by the Worker for `BZV3 v6` blocks (1 single 64 B cacheline; supports full and partial 1-GET serving modes; raw signatures live in `BZV3RSV2`):

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3FRM2"` |
| `8` | `8` | `u64` | `slot` | Derived from `BZSLOF3! v4` |
| `16` | `8` | `u64` | `parent_slot` | Derived from `BZSLOF3! v4` |
| `24` | `8` | `i64` | `block_time` | `i64::MIN` = `None` |
| `32` | `8` | `u64` | `block_height` | `u64::MAX` = `None` |
| `40` | `4` | `u32` | `f0_len_and_flags` | `bits 0..=23` = `f0_len` (`u24`); `bits 24..=25` = `rewards_kind` (`0..=2`); `bits 26..=31` = 6 delivery flags: `0=HAS_VOTE_LANE`, `1=HAS_CONSENSUS_META`, `2=INCOMPLETE_METADATA`, `3=PARTIAL_NO_VOTES`, `4=PARTIAL_STATE_ONLY`, `5=PARTIAL_CONSENSUS_ONLY` |
| `44` | `4` | `u32` | `f1a_len` | Compressed `F1a` byte length (`0` if elided or omitted by partial mode) |
| `48` | `4` | `u32` | `f2_len` | Compressed `F2` byte length (`0` if elided or omitted) |
| `52` | `4` | `u32` | `f1b_len` | Compressed `F1b` byte length (`0` if elided or omitted) |
| `56` | `4` | `u32` | `f3_len` | Compressed `F3` byte length (`0` if elided or omitted) |
| `60` | `4` | `u32` | `c_zstd_len` | Compressed `C_zstd` byte length (`0` if elided or omitted by `PARTIAL_NO_VOTES`/`PARTIAL_STATE_ONLY`) |
| `64` | `sum` | `[u8]` | `frames` | Verbatim compressed `[F0][F1a][F2][F1b][F3][C_zstd]`. No trailing bytes permitted. |

*(Legacy `BZV3FRM1` for `BZSLOF3! v3` / `BZV3 v4/v5` epochs retains its `72 B` header: `magic = b"BZV3FRM1"`, `slot`, `parent_slot`, `blockhash_id`, `previous_blockhash_id`, `block_time`, `block_height`, `reward_count` (`0` or `u32::MAX` deferred marker), `frame_zlens: [u32; 4]`, `flags: u32` (`bit 0 = HAS_REWARDS_ENVELOPE`, `bit 1 = INCOMPLETE_METADATA`), followed by `[F0..F3]`.)*

### 6.3 `BZV3RSV2` — `BZV3 v6` Zero-Copy Local-ID Resolve Info (`96 B` Fixed LE Header + Contiguous Arrays)

Carries flat `[u8; 32]` pubkeys in **exact `BZV3 v6` local-ID order `[7a][7b?][7c?]`** so local ID `lid >= 1` indexes `pubkeys[lid - 1]` in **O(1) with zero ID translation or merge**, plus separate `main_signatures` and `vote_signatures` slices:

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3RSV2"` |
| `8` | `4` | `u32` | `flags` | `bit 0 = HAS_VOTE_PUBKEYS` (`7b` present); `bit 1 = HAS_REWARD_PUBKEYS` (`7c` present); `bits 2..=31 = 0` |
| `12` | `32` | `[u8; 32]` | `blockhash` | Resolved blockhash |
| `44` | `32` | `[u8; 32]` | `previous_blockhash` | Resolved previous blockhash |
| `76` | `4` | `u32` | `pubkey_count` | Count of `[u8; 32]` entries in `[7a][7b?][7c?]` (`<= 4,194,304`) |
| `80` | `4` | `u32` | `blockhash_count` | Count of `[u8; 32]` entries in `f0.block_blockhash_ids` order |
| `84` | `4` | `u32` | `vote_hash_count` | Count of `[u8; 32]` entries in `f0.block_vote_refs` order (`0` when `PARTIAL_NO_VOTES`) |
| `88` | `4` | `u32` | `main_sig_bytes` | Byte length of `main_signatures` (multiple of `64`, `<= 32 MiB`) |
| `92` | `4` | `u32` | `vote_sig_bytes` | Byte length of `vote_signatures` (multiple of `64`, `0` when `PARTIAL_NO_VOTES`, sum `<= 32 MiB`) |
| `96` | var | arrays | payload | Flat `pubkeys`, `blockhashes`, `vote_hashes`, `main_signatures`, `vote_signatures`. No trailing bytes permitted. |

*(Legacy `BZV3RSV1` for `v4/v5` retains its `92 B` header with `pubkeys` aligned to `f0.all_pubkey_ids_sorted()` when `HAS_REWARD_PUBKEYS == 1`, plus a single `signatures` region.)*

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

### 6.6 `BZV3RES2` — `BZV3 v6` Internal Resolver Packed Response (`GET /v1/block/{slot}?votes=...&rewards=...`)
Returned by the `bz-2` resolution service for `BZSLOF3! v4` + `BZV3 v6` epochs when requested with `Accept: application/vnd.blockzilla.v3-slot-resolution` (max `80 MiB`; all fixed integers little-endian; no trailing bytes permitted; `BZV3RES1` is returned for legacy `v3`/`v4`/`v5` epochs):
1. `magic`: `b"BZV3RES2"` (8 B)
2. `locator_len: u32` (`1..=4,096`) + Wincode LEB128 `LocatorV1`
3. Per-frame lengths & sig counts (`32 B`): `f0_len`, `f1a_len`, `f2_len`, `f1b_len`, `f3_len`, `c_len`, `main_sig_units`, `vote_sig_count` (each `u32 LE`)
4. `rewards_kind: u8` (`0..=2`), `row_flags: u8` (`bit 0 = HAS_VOTE_LANE`, `bit 1 = HAS_CONSENSUS_META`, `bit 2 = INCOMPLETE_METADATA`, `bits 3..=7 = 0`)
5. `flags: u8`: `bit 0 = HAS_BLOCK_TIME`, `bit 1 = HAS_BLOCK_HEIGHT`, `bit 2 = SHARDED_BLOCKS`, `bit 3 = INCLUDE_VOTES`, `bit 4 = INCLUDE_REWARDS`, `bit 5 = BLOCKS_SHORT_NAME`, `bits 6..=7 = 0`
6. Conditional fixed fields: `shard_id: u16` (bit 2), `block_time: i64` (bit 0), `block_height: u64` (bit 1)
7. `refs_sha256: [u8; 32]` (`BZV3REF2` SHA-256 commitment binding `slot`, `parent_slot`, `blockhash_id`, `previous_blockhash_id`, `rewards_kind`, flags `(has_vote_lane, has_consensus_meta, include_votes, include_rewards)`, tx counts, `[7a][7b?][7c?]`, `block_blockhash_ids`, optional `block_vote_refs`, `main_sig_counts`, `vote_sig_counts`, and `vote_bitmap`)
8. Flat `[u8; 32]` arrays (each prefixed by `count: u32 LE`):
   - `pubkeys`: exact `[7a][7b?][7c?]` local-ID order (skips `7b` when `!include_votes`, skips `7c` when `!include_rewards` — `O(1)` `pubkeys[lid - 1]` with zero translation!)
   - `blockhashes`: exact `f0.block_blockhash_ids` order
   - `vote_hashes`: exact `f0.block_vote_refs` order (**empty** and zero `vote_hash_registry.bin` I/O when `!include_votes`!)

*(Legacy `BZV3RES1` for `v3`/`v4`/`v5` epochs: `b"BZV3RES1"`, `locator`, `f0_len`, `[f1, f2, f3]`, `flags`, optional `shard_id`/`block_time`/`block_height`, `reward_count`, `BZV3REF1` `refs_sha256`, RLE `signature_counts`, `pubkeys` in `all_pubkey_ids_sorted()`, `(id, hash)` blockhashes, and `(block_id, mask, hashes)` vote hashes.)*

---

# Part III — Integrity, Historical Repairs & Empirical Estimates

## 7. Integrity Model, Validation Invariants & Historical Repairs

### 7.1 Integrity Guarantees & Validation Scope (`7-1`)
- **What `generation.json` proves:** Exact byte length and SHA-256 of every listed epoch file, conversion parameters (`zstd_level`, `registry_order`, and the `tower_sync_canonical: true` canonical reader/data contract), encoder ruleset (`encoder_rules = "v6-f1a-soa-f2-order-frame-c"` for `BZSLOF3! v4`/`BZV3 v6`, or `"v5-f1a-fee-g1-g3-g4"` for `v3`/`v5`, `N4`), and optional provenance (`source_v2_digest`, `seed`, `converter_version`, `verify_stride`, `replay_metadata_provenance`), all bound into `generation_digest`. Every file and parent directory is `fsync`ed before atomic rename.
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
- **When `BZSLOF3!` `INCOMPLETE_METADATA` row bit (`bit 28` in `v4`, `bit 27` in `v3`) is set (`I6`, `G3`, `G4`):**
  1. Any transaction in the block has `HAS_METADATA == 0` (e.g., mainnet epochs `0..=9`).
  2. Any transaction with metadata has `inner_instructions == None` **and is NOT a Solana fees-only pre-execution failure** (`!(err.is_some() && inner_instructions.is_none() && logs.is_none())`; fees-only failed transactions never executed the SVM/CPI and carry complete Frame-0 metadata, avoiding ~8,400 false-positive incomplete blocks per modern epoch).
  3. On the 7 full-gap mainnet epochs (`150, 151, 152, 154, 155, 157, 289`) only, the encoder enables `mark_absent_logs_incomplete` so any non-fees-only metadata transaction whose `logs` are `None` also sets `INCOMPLETE_METADATA` (on all other epochs, `logs == None` alone does NOT set it).
  *(Blocks with `INCOMPLETE_METADATA` set are never skipped by Frame-0 filters in `blockzilla-compact-v2-reader`, `blockzilla-read-sdk` — both with and without `frame0.zstd` and even when `filter.impossible` is set (`N8`) — or the WASM browser client via `BZV3FRM2` bit 2 / `BZV3FRM1` bit 1.)*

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

- **Full-epoch `BZSLOF3! v4` + `BZV3 v6` (`v6-f1a-soa-f2-order-frame-c`) Rust encoder, reader & live resolver benchmarks (measured `2026-12-23` on `bz-2`, AMD EPYC 9555P 64C/128T, Zstd L6, 4 GiB sharded, `verify_stride=1`, `--emit-frame0`):**
  - Three representative mainnet epochs converted end-to-end, audited (`0` drifts), verified (`compact-v2-reader` + `read-sdk` + `ed25519-sample 32`), microbenchmarked (`v3_reader_microbench --mmap`, `24t`), and served live via `blockzilla-resolution-service` (`BZV3RES2` + `BZIP v2`):

  | Mainnet Epoch (Type) | Blocks / Txs | V2 Dir (GiB) | V3 `blocks-*.zstd` (GiB) | `F0` | `F1a` (SoA) | `F2` (Flipped) | `F1b` | `F3` | `main_sigs` | `C` (Votes / Alpenglow) | 1-GET `F0+F1a` | 1-GET `F0+F1a+F2` | 1-GET `votes=false` | `upgrade` (`24t`, `stride=1`) |
  | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
  | **`epoch-1100`** (Alpenglow) | `431,888` / `140.35M` | `53.44` | **`36.77`** (`+0.39%` vs v5) | `2.14%` | `8.67%` | `12.31%` | `25.14%` | `26.80%` | `24.35%` | `0.59%` | **`10.80%`** | **`23.11%`** | `99.41%` | **`1m 43s`** idle (`2m 10s` loaded) |
  | **`epoch-800`** (TowerBFT peak) | `430,282` / `681.75M` | `130.88` | **`88.85`** (23 shards) | `1.63%` | `6.45%` | `8.35%` | `10.21%` | `17.71%` | `14.39%` | **`41.27%`** | **`8.07%`** | **`16.42%`** | **`58.73%`** | **`4m 18s`** (`load ~45`) |
  | **`epoch-650`** (TowerBFT + 1.32M-rew) | `419,531` / `663.23M` | `104.00` | **`78.98`** (20 shards) | `1.19%` | `3.43%` | `4.70%` | `12.27%` | `18.19%` | `11.43%` | **`48.79%`** | **`4.62%`** | **`9.31%`** | **`51.21%`** | **`2m 58s`** (pre-fix, loaded) |

  - **Reader hot-path throughput (`v3_reader_microbench --mmap`, `24t`, `epoch-1100` / `epoch-800` / `epoch-650`):**
    - Two-stage F0+F1a account filter (`3v3. v6_find_1key_nv_24t`): **`400k` / `291k` / `899k blk/s`** (`1.1–3.4 ms` per 1,000 blocks).
    - SoA `F1a` tx account visitor (`3e. visit_tx_accounts_24t`): **`45.3M–101.0M` / `79.9M` / `121.2M tx/s`**.
    - Single-core pure in-memory SoA bitset scan (`3f1. pure_v6_f1a_soa_filter_1t`): **`9.80M` / `6.17M` / `11.10M tx/s`**.
    - Single-core zero-alloc `V6DirectCursor` `StateOnly` (`3f2`): **`2.01M` / `1.54M` / `2.95M tx/s`** (`38–124` allocs across 1,024 blocks); `Full` (`3f3`): **`708k` / `1.75M` / `2.22M tx/s`** (`1.7×–2.2×` faster than materialized `read_block_full_1t`).
    - Consensus-only Frame `C` scan (`3v2. read_consensus_only_24t`): **`986k` / `326k` / `329k blk/s`** (`1.0–3.1 ms`).
    - O(1) Main-Lane 64 B signature lookup (`3g2. surgical_v6_main_sig_1t`): **`34.6M sig/s`** (`0` allocs); `5a. source_local_64b_24t` (`--mmap`): **`544M–861M op/s`**.
    - Full-epoch `verify --ed25519-sample 32 --threads 32`: **`56.7s`** (`epoch-1100`), **`1m 50s`** (`epoch-800`), **`1m 05s`** (`epoch-650`).
  - **Live `blockzilla-resolution-service` (`BZV3RES2` + `BZIP v2`) on `bz-2` loopback:**
    - `epoch-800` warm 200-slot HTTP bench: full `p50 = 0.36 ms` (`avg 154,908 B`) → **`?votes=false&rewards=false` `p50 = 0.25 ms`, `p95 = 0.31 ms` (`avg 81,668 B`, `-47.3%` bytes)**.
    - `epoch-1100` warm 200-slot HTTP bench: **`p50 = 0.30 ms`, `p95 = 0.54 ms`** (`avg 54,865 B`).
    - `epoch-650` 1.32M-reward monster block (`slot 280800004`): full `/v1/block/280800004` = `68.26 ms` / `42,205,481 B` → **`?rewards=false` = `1.82 ms` / `233 B` (`181,139×` smaller, `37.5×` faster)** via `7c`-last pubkey omission.
    - `/v1/index-page/{slot}` (`BZIP v2`, `512 × 40 B` rows = `20,640 B`): **`0.16–0.17 ms`**.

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
