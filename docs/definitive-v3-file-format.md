# Blockzilla Definitive V3 (`BZV3 v5`) Binary Format & Wire Specification

> **Document Role:** Single authoritative specification for the **Definitive V3 on-disk archive format** (Part I, Sections 1–5) and **ephemeral serving wire formats** (Part II, Section 6).
> **Format Version:** Definitive V3 (`BZSLOF3!` + `BZV3 v5` + `BZF003` + `BZBHR001` + `BZVHR002` + `BZKIDX1!` v3 + `generation.json` `schema_version = 3`).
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
  - [6. `.bin` HTTP & Live-Stream Formats (`BZV3FRM1`, `BZV3RSV1`, `BZV3TX01`)](#6-bin-http--live-stream-formats-bzv3frm1-bzv3rsv1-bzv3tx01)
- [Part III — Integrity, Historical Repairs & Empirical Summary](#part-iii--integrity-historical-repairs--empirical-summary)
  - [7. Integrity Model, Validation Invariants & Historical Repairs](#7-integrity-model-validation-invariants--historical-repairs)
  - [8. Measured Storage & Latency Summary](#8-measured-storage--latency-summary)

---

# Part I — On-Disk Archive Format

## 1. Conventions & Wire Primitives

All fixed-width multi-byte integers are **little-endian**. Every reserved byte and unknown non-advisory flag bit MUST be `0x00` on write and rejected on read (fail-closed).

### 1.1 Variable-Length Integers (Strict Minimal LEB128)
- **Unsigned `varint u16` / `u32` / `u64`:** Standard base-128 unsigned LEB128 (7 payload bits per byte, MSB `0x80` = continuation). **Strict minimal rule:** multi-byte encodings MUST NOT terminate with a `0x00` final byte, and bit shifts MUST NOT overflow the target integer width (max 3 bytes for `u16`, 5 bytes for `u32` with byte 4 $\le \text{0x0f}$, 10 bytes for `u64` with byte 9 $\le \text{0x01}$). Readers MUST reject non-minimal encodings.
- **Signed `zigzag i32` / `i64`:** ZigZag-mapped to unsigned and encoded as strict minimal LEB128:
  - Encode (`i64`): `z = ((v << 1) ^ (v >> 63)) as u64`
  - Decode (`i64`): `v = ((z >> 1) as i64) ^ -((z & 1) as i64)`
  - Encode (`i32`): `z = ((v << 1) ^ (v >> 31)) as u32`
  - Decode (`i32`): `v = ((z >> 1) as i32) ^ -((z & 1) as i32)`

### 1.2 Core Composite Primitives
- **`CompactPubkey`:** Encoded WITHOUT a separate tag byte using `0` as the raw sentinel:
  - `id: varint u32` where `id >= 1` $\Rightarrow$ `CompactPubkey::Id(id)` (1-based index into Frame 0's local pubkey table inside Frames 1–3, or into `registry.bin` at the epoch level).
  - `id == 0` followed immediately by `[u8; 32]` $\Rightarrow$ `CompactPubkey::Raw(bytes)` (forbidden in `BZV3 v5` Frame 0; all v5 keys live in `registry.bin`).
- **`OwnedCompactRecentBlockhash`:**
  - `0x00` followed by `id: zigzag i32` $\Rightarrow$ `Id(id)` (signed index into `blockhash_registry.bin`).
  - `0x01` followed by `[u8; 32]` $\Rightarrow$ `Nonce(bytes)` (raw durable-nonce / inline blockhash).
- **`Option<T>`:** `0x00` = `None`; `0x01` followed by `T` = `Some(T)`.
- **`Vec<T>` / `[u8]`:** `len: varint u32` followed by `len` elements (or raw bytes).
- **Zstd Frames:** Standard RFC 8878 dictionary-free Zstd frames (archival default level `6`; any non-zero level in `-7..=22` accepted). Every frame MUST set `Frame_Content_Size` in its Zstd header. Per-frame Zstd content checksums are **not** written by default (integrity is sealed via PoH verification + full-epoch SHA-256 in `generation.json` + `I4` cross-file digests + Frame 0 `slot`), though readers verify any frame checksum that happens to be present.

---

## 2. Epoch Directory Layout (R2 vs `bz-2` vs NAS)

Definitive V3 cleanly separates cold block serving (**R2**, 4–5 data files + `generation.json`), low-latency resolution (**`bz-2`**, 5–6 small files), and complete archival proofs (**NAS**, 8–10 files):

| File | Magic / Encoding | Typical Size (`ep100`–`ep1100`) | R2 | `bz-2` | NAS | Purpose |
| :--- | :--- | ---: | :-: | :-: | :-: | :--- |
| **`blocks-000.zstd ..`** *(or `blocks.zstd`)* | `[F0 v5][F1 v5][F2 v5][F3 v5][raw_sigs]` | `7.5–107 GiB` (`≤ 4 GiB` shards) | ✅ | ❌ | ✅ | Produced blocks only (0 skipped slots) + trailing uncompressed 64 B Ed25519 signatures. Shards stay strictly `≤ 4,294,967,295 B` (`< 5 GiB` R2 single-PUT limit). |
| **`slot_offsets.bin`** | `BZSLOF3!` (`128 B` + `slots × 32 B`) | `13.18 MiB` | ✅ | ✅ | ✅ | O(1) dense slot index + epoch header + cross-file `build_id` & registry SHA-256 prefixes. |
| **`registry.bin`** | Raw `N × 32 B` pubkeys | `150 MiB – 1.14 GiB` | ✅ | ✅ | ✅ | Epoch pubkey dictionary (`id` → byte offset `(id - 1) << 5`). |
| **`blockhash_registry.bin`** | `BZBHR001` (`32 B` + `(tail + blocks) × 32 B`) | `~13.8 MiB` | ✅ | ✅ | ✅ | Contiguous predecessor tail + epoch blockhashes (1-GET `[-151..=0]` lookback). |
| **`vote_hash_registry.bin`** | `BZVHR002` (`64 B` + `blocks × {32, 64} B`) | `0 B` / `12.9 MiB` / `26.3 MiB` | Cond.¹ | Cond.¹ | Cond.¹ | Cacheline-aligned vote hashes. **Omitted completely** when `vote_hash_row_len == 0`. |
| **`generation.json`** | JSON (`schema_version = 3`) | `~2 KiB` | ✅ | ❌ | ✅ | Full-epoch SHA-256 seal + `generation_digest` + provenance. |
| **`frame0.zstd`** | `BZF003` (`64 B` + `(blocks+1)×8 B` + F0 Zstd) | `150 MiB – 1.0 GiB` | Opt. | ✅ | Opt. | Verbatim Frame-0 projection of `blocks*.zstd` (0 recompression). |
| **`registry.mphf`** | `BZKIDX1!` **v3** (`1 B` tag, `5.3 B/key`) | `15 – 185 MiB` | Opt. | ✅ | ✅ | O(1) reverse `pubkey → id` lookup (always verified against `registry.bin`). |
| **`poh.wincode`** | `BZPOH001` (`40 B` + framed records) | `5 – 10 GiB` | ❌ | ❌ | ✅ | Archival Proof-of-History entry chain. |
| **`shredding.wincode`** | `BZSHR001` (`32 B` + framed records) | `100 – 500 MiB` | ❌ | ❌ | ✅ | Archival shred boundaries. |
| **`registry_counts.bin`** | `N` minimal LEB128 `u32` counts | `5 – 50 MiB` | ❌ | ❌ | ✅ | Seeds next epoch's deterministic `Top-65,536` hot prefix. |
| **`genesis.bin`** | Raw Solana genesis | `~1 MiB` | ❌ | ❌ | `ep0` | Epoch `0` bootstrap only. |

¹ *Conditional:* On epochs with zero vote-hash references (e.g. mainnet epochs `100` and `1100`), `slot_offsets.bin` sets `vote_hash_row_len = 0` and `vote_hash_registry.bin` is omitted.

### Eliminated Legacy V2 Files
`signatures.bin` (inlined into `blocks*.zstd`), `archive-v2-blocks.index` (superseded by `BZSLOF3!`), `archive-v2-meta.wincode` (moved to `BZSLOF3!` header), `prev_blockhash_tail.bin` (merged into `BZBHR001`), `blockhash_index_v3.bin`, `skipped_slots.bin`, `block-time-gaps.bin` (all recomputable O(1) from `BZSLOF3!`), and `frame0.index` (embedded in `BZF003`).

---

## 3. Zero-Storage Derived Fields (Recomputation Formulas)

Definitive V3 **does not store** `parent_slot`, `block_height`, `blockhash`, `previous_blockhash`, `blockhash_id`, `previous_blockhash_id`, `compressed_len`, `frames_len`, `uncompressed_len`, or `skipped_slots` inside block frames. Every reader recomputes them deterministically from `slot_offsets.bin` and the Zstd headers:

| Derived Field | Recomputation Formula | Complexity / Invariant |
| :--- | :--- | :--- |
| **`slot`** | `header.first_slot + row_idx` | O(1). Cross-checked against Frame 0 v5's embedded `slot` (`f0.slot == row_slot`). |
| **`is_skipped`** | `row.f0_len == 0` (all 32 row bytes MUST be `0x00`) | O(1). |
| **`parent_slot`** | Scan backward `row_idx - 1, row_idx - 2, ...` in `slot_offsets.bin` to the first non-zero row (`f0_len != 0`). If `row.block_id == 0`: `0` when `epoch == 0`, else `header.first_slot - header.prev_last_slot_delta`. | O(skip run); `>96%` hit `-32 B` in the same CPU cacheline. |
| **`block_height`** | `None` if `first_block_height_block_id == u32::MAX` or `block_id < first_block_height_block_id`; else `Some(first_block_height + (block_id - first_block_height_block_id))`. | O(1). |
| **`block_time`** | `None` if `row.block_time_delta == i32::MIN`; else `Some(header.base_block_time + i64::from(row.block_time_delta))`. | O(1). Signed `i32` covers `±68 years` (handles clock skew & halts). |
| **`blockhash_id`** | `row.block_id + u32::from(header.has_boundary_id_zero())` (`block_id + 1` in Canonical V3). | O(1). |
| **`previous_blockhash_id`** | `blockhash_id.saturating_sub(1)` (`block_id` in Canonical V3; `0` on genesis). | O(1). |
| **`[prev_bh, cur_bh]`** | Contiguous 64 B slice in `blockhash_registry.bin` at byte offset `(1 + tail_count + block_id - 1) * 32` (for `BOUNDARY_ID_ZERO`, `tail_count >= 1`). | O(1), 1 single 64 B read. |
| **`shard_id` & `byte_offset`** | When `FLAG_SHARDED_BLOCKS` is set: `byte_offset = compressed_offset & 0xFFFF_FFFF`, `shard_id = (compressed_offset >> 32) as u16` → file `blocks-{shard_id:03}.zstd`. Otherwise `blocks.zstd` at `compressed_offset`. | O(1). |
| **`frames_len`** | `f0_len + f1_len + f2_len + f3_len` | O(1). Exact contiguous 4-frame Zstd stream `[byte_offset .. byte_offset + frames_len)`. |
| **`compressed_len`** | `frames_len + 64 * signature_count` | O(1). Exact block span `[byte_offset .. byte_offset + compressed_len)`. |
| **`raw_sigs` span** | `[byte_offset + frames_len .. byte_offset + compressed_len)` inside `blocks*.zstd`. | O(1). |
| **Single-tx sig slice** | `byte_offset + frames_len + 64 * sum(f0.signature_counts[0..tx_index])`, length `64 * f0.signature_counts[tx_index]`. | O(RLE runs) from byte 9 of Frame 0 v5. |
| **`uncompressed_len`** | Read RFC 8878 `Frame_Content_Size` from each Zstd frame header. | O(1), bounded by `MAX_DECODED_BLOCK_BYTES` (`96 MiB`). |
| **`rewards_kind`** | 2 bits in row: `0` = `None`, `1` = `Some([])` (0 rewards), `2` = `Some(non-empty)` (exact count inside Frame 2). | O(1). |
| **`block_program_ids`** | Frame 0 v5 stores 1-based local IDs `lid`: `epoch_id = block_pubkey_ids[lid - 1]`. | O(1). |
| **`registry_bytes`** | `header.registry_pubkey_count * 32` | O(1). |
| **`blockhash_registry_bytes`** | `32 + (header.blockhash_tail_count + header.block_count) * 32` | O(1). |
| **`vote_hash_registry_bytes`** | `0` if `vote_hash_row_len == 0`; else `64 + header.block_count * header.vote_hash_row_len`. | O(1). |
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
| `24` | `8` | 8 | `u64` | `first_slot` | Explicit first slot of epoch |
| `32` | `4` | 4 | `u32` | `block_count` | Produced blocks (`1..=slot_count`) |
| `36` | `4` | 4 | `u32` | `registry_pubkey_count` | Exact count of 32 B keys in `registry.bin` |
| `40` | `8` | 8 | `u64` | `blocks_bytes` | Exact sum of byte lengths of `blocks*.zstd` (`1..=2^42 - 1`, up to `4 TiB`) |
| `48` | `4` | 4 | `u32` | `prev_last_slot_delta` | `0` for `epoch == 0`; **strictly `> 0`** for `epoch > 0` |
| `52` | `4` | 4 | `u32` | `first_block_height_block_id` | `u32::MAX` if all `None`; else `< block_count` |
| `56` | `8` | 8 | `u64` | `first_block_height` | `0` if `first_block_height_block_id == u32::MAX` |
| *—* | *—* | *—* | *—* | *Cacheline 1 (`byte 64`)* | *Time anchor, mirrored aux geometry, and `I4` cross-file binding* |
| `64` | `8` | 8 | `i64` | `base_block_time` | Anchor Unix seconds for `row.block_time_delta` (`0` if all `None`) |
| `72` | `2` | 2 | `u16` | `blockhash_tail_count` | `0..=300` (mirrors `BZBHR001`) |
| `74` | `1` | 1 | `u8` | `vote_hash_row_len` | `0` (omitted), `32` (`bank_hash`), `64` (dual), or `65` (legacy) |
| `75` | `1` | 1 | `i8` | `zstd_level` | Non-zero in `-7..=22` (canonical archival default `6`) |
| `76` | `2` | 2 | `u16` | `shard_count` | `0` (monolithic `blocks.zstd`) or `1..=1024` (`SHARDED_BLOCKS`) |
| `78` | `16` | 2 | `[u8; 16]` | `build_id` | `I4` conversion ID mirrored in `BZF003` & `BZVHR002` (all-zero in pre-`I4` epochs) |
| `94` | `8` | 2 | `[u8; 8]` | `registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(registry.bin)` |
| `102` | `8` | 2 | `[u8; 8]` | `blockhash_registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(blockhash_registry.bin)` |
| `110` | `8` | 2 | `[u8; 8]` | `vote_hash_registry_sha256_prefix` | `I4` first 8 bytes of `SHA-256(vote_hash_registry.bin)` (`[0; 8]` when omitted) |
| `118` | `10` | 2 | `[u8; 10]` | `reserved` | Zero bytes (readers reject non-zero unless an advisory bit in `12..15` is set) |

**Header `flags: u16`:**
- `bit 0` (`0x0001`): `CANONICAL_V3`
- `bit 1` (`0x0002`): `COMPACT_HOT_PAYLOAD`
- `bit 2` (`0x0004`): `INLINE_SIGNATURES`
- `bit 3` (`0x0008`): `FRAME0_V4` *(mutually exclusive with bit 8)*
- `bit 4` (`0x0010`): `BOUNDARY_ID_ZERO`
- `bit 5` (`0x0020`): `FIRST_SEEN_REGISTRY`
- `bit 6` (`0x0040`): `HAS_REPLAY_BACKFILLED_METADATA`
- `bit 7` (`0x0080`): `SHARDED_BLOCKS`
- `bit 8` (`0x0100`): `FRAME0_V5` *(mutually exclusive with bit 3; selects `BZV3 v5` across Frames 0–3)*
- `bits 9..11` (`0x0E00`): reserved zero (fail-closed)
- `bits 12..15` (`0xF000`): **advisory flags** (readers MUST ignore unrecognized bits here)

#### Fixed Dense Row (`32 B`, at `128 + (slot - first_slot) * 32`)

2 rows per 64 B CPU cacheline, 128 rows per 4 KiB OS page, 2,048 rows per 64 KiB edge cache page.

| Offset | Size | Alignment | Type | Field | Bit Layout / Rules |
| ---: | ---: | :---: | :--- | :--- | :--- |
| `0` | `8` | 8 | `u64` | `offset_and_id` | `bits 0..42` = `compressed_offset` (if `SHARDED_BLOCKS`: low 32 bits = intra-shard `u32` offset, high 10 bits = `shard_id` `0..1023`); `bits 42..64` = `block_id` (`0..4,194,303`, contiguous `0, 1, ..., block_count - 1`) |
| `8` | `4` | 4 | `i32` | `block_time_delta` | `i32::MIN` = `None`; else `Some(base_block_time + delta)` |
| `12` | `4` | 4 | `u32` | `f0_len` | Zstd Frame 0 byte length (`0` = skipped-slot canary; all 32 bytes MUST be `0x00`) |
| `16` | `4` | 4 | `u32` | `f1_len` | Zstd Frame 1 byte length |
| `20` | `4` | 4 | `u32` | `f2_len` | Zstd Frame 2 byte length |
| `24` | `4` | 4 | `u32` | `f3_len` | Zstd Frame 3 byte length |
| `28` | `4` | 4 | `u32` | `sig_count_and_flags` | `bits 0..24` = `signature_count` (wire max `16,777,215`, reader cap `524,288` = `32 MiB`); `bits 24..26` = `rewards_kind` (`0=None`, `1=Some([])`, `2=Some(rows)`); `bit 26` = `ALPENGLOW_MARKERS`; `bit 27` = `INCOMPLETE_METADATA` (`I6`); `bits 28..31` = zero |

---

### 4.2 `registry.bin` & `registry_counts.bin`
- **`registry.bin`:** Headerless array of `registry_pubkey_count` raw 32-byte Ed25519 pubkeys (`len = count * 32`). IDs are **1-based** (`id = 1` at byte `0`, `id = k` at byte `(k - 1) * 32`; `id = 0` is reserved).
- **Canonical Ordering (`first-seen` + `Top-65,536` seed):**
  - For `epoch > 0`, IDs `1..=K_seed` (`K_seed = min(65_536, prev_key_count)`) are seeded from `epoch - 1`'s `registry.bin` + `registry_counts.bin` by selecting the top keys strictly ordered by **`(count DESC, pubkey_bytes ASC)`** — guaranteeing bit-identical IDs regardless of whether `epoch - 1` was V2 usage-sorted or V3 first-seen.
  - All remaining keys appearing in the epoch are assigned IDs in deterministic chronological first-seen order.
- **`registry_counts.bin` (NAS only):** `registry_pubkey_count` concatenated minimal LEB128 `u32` occurrence counts aligned 1:1 with `registry.bin`.

---

### 4.3 `registry.mphf` — `BZKIDX1!` v3 (`O8`)

Compact O(1) reverse lookup (`[u8; 32] -> Option<u32>`), cutting MPHF size by ~57% (`12.3 → 5.3 B/key`, `~299 → ~129 GiB` across all epochs).

| Offset | Size | Type | Field | Semantics |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZKIDX1!"` |
| `8` | `2` | `u16` | `version` | `3` (1-byte tags; `2` = legacy 8-byte `u64` tags) |
| `10` | `2` | `u16` | `header_len` | `20` |
| `12` | `8` | `u64` | `key_count` | `N` (`== registry_pubkey_count`) |
| `20` | `4 × N` | `[u32; N]` | `values` | 1-based `registry.bin` ID for each MPHF slot `0..N` |
| `20 + 4N` | `1 × N` | `[u8; N]` | `tags` | 1-byte fingerprint: `fnv1a_64(key) & 0xFF` (`offset = 0xcbf29ce484222325`, `prime = 0x00000100000001b3`) |
| `20 + 5N` | var | `GOFunction` | `mphf` | Serialized `ph::fmph::GOFunction` minimal perfect hash (`~0.3 B/key`) |

**Lookup contract:** Evaluate `slot = mphf.get(key)`. If `tags[slot] != (fnv1a_64(key) & 0xFF)`, key is definitely absent (rejects 255/256 absent keys with 0 I/O). Otherwise read `id = values[slot]` and **MUST verify** `registry.bin[(id - 1)*32 .. id*32] == key` (0% false positives/negatives).

---

### 4.4 `blockhash_registry.bin` — `BZBHR001`

Total file size = `32 + (tail_count + block_count) * 32` bytes (32-byte aligned).

| Offset | Size | Type | Field | Semantics |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZBHR001"` |
| `8` | `2` | `u16` | `version` | `1` |
| `10` | `2` | `u16` | `tail_count` | `0..=300` (`1` for `ep0` genesis hash when `BOUNDARY_ID_ZERO`; `>= 1` for `epoch > 0`) |
| `12` | `4` | `u32` | `flags` | `bit 0 = BOUNDARY_ID_ZERO` (all other bits zero) |
| `16` | `8` | `u64` | `epoch` | Epoch number |
| `24` | `8` | `u64` | `prev_last_slot` | `0` for `ep0`; last produced slot of `epoch - 1` |
| `32` | `32 × (tail + blocks)` | `[[u8; 32]]` | `hashes` | Contiguous `[tail_0 .. tail_{tail_count-1}, block_0 .. block_{block_count-1}]` |

**Signed blockhash `id: i32` → file byte offset:**
- If `id < 0`: `body_idx = tail_count + id` (requires `0 <= body_idx < tail_count`, forbidden on `epoch == 0`).
- If `id >= 0` with `BOUNDARY_ID_ZERO`: `body_idx = (tail_count - 1) + id` (`id == 0` aliases `tail[tail_count - 1]`; `id == block_id + 1` indexes `block_{block_id}`).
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
| `64` | `(row_count + 1) × 8` | `[u64]` | `f0_offsets` | Absolute file offsets starting at `64 + (row_count + 1) * 8`; final sentinel `== file_len`. For every block `i`, `f0_offsets[i + 1] - f0_offsets[i]` MUST equal `BZSLOF3!.row[i].f0_len`. |
| `64 + ...` | `data_bytes` | `[u8]` | `frames` | Verbatim Frame 0 v5 Zstd frames copied directly from `blocks*.zstd` |

---

### 4.7 Archival NAS Files (`poh.wincode`, `shredding.wincode`, `generation.json`)

- **`poh.wincode` (`BZPOH001`, 40 B header):**
  `[0..8] b"BZPOH001"`, `[8..10] version=1u16`, `[10..12] header_len=40u16`, `[12..16] flags=1u32` (`EXACT_SIGNATURE_COUNTS`), `[16..24] epoch: u64`, `[24..32] block_count: u64`, `[32..40] entry_count: u64`, followed by `block_count` LEB128-length-prefixed `WincodeArchiveV2PohRecord` frames in strictly ascending `block_id` / `slot` order.
- **`shredding.wincode` (`BZSHR001`, 32 B header):**
  `[0..8] b"BZSHR001"`, `[8..10] version=1u16`, `[10..12] header_len=32u16`, `[12..16] flags=0u32`, `[16..24] epoch: u64`, `[24..32] block_count: u64`, followed by `block_count` LEB128-length-prefixed `WincodeArchiveV2ShreddingRecord` frames.
- **`generation.json` (`schema_version = 3`, `format_version = 3`, unknown fields rejected):**
  ```json
  {
    "schema_version": 3,
    "format_version": 3,
    "cluster_id": "mainnet-beta",
    "epoch": 800,
    "generation_id": "...",
    "generation_digest": "<sha256 over canonical fields + sorted file digests>",
    "slots_per_epoch": 432000,
    "complete": true,
    "zstd_level": 6,
    "registry_order": "first-seen",
    "tower_sync_canonical": true,
    "replay_metadata_provenance": null,
    "source_v2_digest": "<sha256 of source V2 epoch>",
    "seed": { "prev_epoch": 799, "top_n": 65536, "key_count": 65536, "sha256": "<sha256 of seed keys>" },
    "converter_version": "0.3.0+<git_rev>",
    "verify_stride": 1,
    "files": [{ "name": "blocks-000.zstd", "bytes": 4294901234, "sha256": "<lowercase hex>" }]
  }
  ```

---

## 5. Block Store (`blocks-NNN.zstd` / `blocks.zstd`) & `BZV3 v5` Frames

### 5.1 Physical Block Span & Sharding

Produced blocks are concatenated with **zero padding and zero per-block wrappers**. When `FLAG_SHARDED_BLOCKS` is set, shards (`blocks-000.zstd`, `blocks-001.zstd`, …) roll over strictly on block boundaries whenever `cur_offset > 0 && cur_offset + block_span > 4,294,967,295`.

Each block span `[byte_offset .. byte_offset + compressed_len)` consists of:

```text
├── Frame 0 v5  (f0_len B, Zstd w/ content_size)  ← Directory, slot check, RLE sig counts, local IDs, filters
├── Frame 1 v5  (f1_len B, Zstd w/ content_size)  ← Ledger (tx_flags, compact messages, Alpenglow markers)
├── Frame 2 v5  (f2_len B, Zstd w/ content_size)  ← State (block_rewards, ALT cache, SOL/token deltas, fee/CU/cost)
├── Frame 3 v5  (f3_len B, Zstd w/ content_size)  ← Execution Trace (key-patched CPI + predicted logs)
└── raw_sigs    (signature_count × 64 B, raw)     ← Uncompressed Ed25519 signatures in exact tx/signer order
```

**Selective decompression levels:**
- **Filter / signature-count / tx-count:** Frame 0 only (`~3 KiB`)
- **Ledger-only (txs + signatures, no metadata):** Frame 0 + Frame 1 (+ `raw_sigs`)
- **State-only (balances/tokens/rewards, skip CPI & logs):** Frame 0 + Frame 1 + Frame 2
- **Full `getBlock`:** All 4 frames + `raw_sigs` in **1 single range read**

---

### 5.2 Frame 0 v5 — Directory, Local Pubkey Table & Exact Filters

**Block-local pubkey ID space (1-based):**
- `1 ..= K_tx` (where `K_tx = block_pubkey_ids.len()`) maps to epoch `registry.bin` ID `block_pubkey_ids[lid - 1]`.
- `K_tx + 1 ..= K_tx + K_rew` (where `K_rew = reward_only_pubkey_ids.len()`) maps to epoch `registry.bin` ID `reward_only_pubkey_ids[lid - 1 - K_tx]`.
- `BZV3 v5` forbids inline raw pubkeys (`block_pubkey_raws`, `block_program_raws`, `reward_only_pubkey_raws` are always empty).

| # | Field | Wire Encoding | Validation / Purpose |
| :-: | :--- | :--- | :--- |
| 1 | `magic` | `[u8; 4] = b"BZV3"` | Fixed |
| 2 | `version` | `u8 = 5` | Fixed (`4` retained for backward read compat) |
| 3 | `slot` | `varint u64` | **MUST equal** `slot` derived from `BZSLOF3!` (prevents cross-block swaps at 0% decode cost) |
| 4 | `tx_count` | `u32` LE (4 B) | Fixed 4-byte LE (`<= 131,072`) |
| 5 | `signature_counts` | `run_count: varint u32`, then `run_count × (run_len: varint u32 (>=1), sig_count: u8)` | RLE per-tx signature counts placed **first** so single-tx signature slicing stops in ~30–150 B. `sum(run_len) == tx_count`; `sum(run_len * sig_count) == row.signature_count`. |
| 6a | `block_pubkey_ids` | `count: varint u32`, then `count` strictly positive `gap: varint u32` (`id[0]=gap[0]`, `id[i]=id[i-1]+gap[i]`) | Sorted ascending 1-based `registry.bin` IDs for **all transaction accounts, programs, mints, loaded ALTs, logs, and return data**. Exact account filter for transactions. |
| 6b | `reward_only_pubkey_ids` | `count: varint u32`, then `count` strictly positive `gap: varint u32` | Sorted ascending 1-based `registry.bin` IDs referenced **only by block rewards**; strictly disjoint from `6a`. Lets `rewards=false` skip resolving 1M+ reward keys on epoch-boundary blocks. |
| 7 | `block_program_lids` | `count: varint u32`, then `count` strictly positive `lid_gap: varint u32` | Sorted 1-based **local IDs into `6a`** (`1..=K_tx`) for every invoked outer & CPI program. Exact program filter (unless row bit `27` `INCOMPLETE_METADATA` is set). |
| 8 | `block_blockhash_ids` | `count: varint u32`, then `count` `delta: zigzag i64` (`id[0]=delta[0]`, `id[i]=id[i-1]+delta[i]`) | Strictly ascending signed epoch blockhash IDs referenced by txs in this block. |
| 9 | `block_vote_refs` | `count: varint u32`, then `count` `packed: varint u32 = (gap << 2) \| presence_mask` | `block_id[0]=gap[0]`, `block_id[i]=block_id[i-1]+gap[i]`; `presence_mask ∈ {1: bank, 2: block_id, 3: both}`. |
| 10 | `block_mints` | `count: varint u32`, then `count × (mint_lid: varint u32, token_program_lid: varint u32, decimals: u8)` | 100%-complete mint table (including `Override` & `RawFallback` token balances). `mint_lid ∈ 1..=K_tx`; `token_program_lid == 0` means `None`, else `1..=K_tx`. |

---

### 5.3 Frame 1 v5 — Ledger (`O3`: Restarts Removed)

Frame 1 v5 removes the unused 32-tx `row_restarts` array present in v2–v4. Exact wire layout:

| # | Field | Wire Encoding | Notes |
| :-: | :--- | :--- | :--- |
| 1 | `tx_flags` | `tx_count: varint u32`, then `tx_count × (flags: varint u32)` | Must equal Frame 0 `tx_count`. Bitfield per tx: `0=HAS_METADATA`, `1=HAS_ERROR`, `2=HAS_INNER_IX`, `3=HAS_LOGS`, `4=HAS_TOKEN_BALANCES`, `5=TX_RAW_FALLBACK`, `6=METADATA_RAW_FALLBACK` (forbidden in Canonical V3), `7..10=reserved`, `11..14=replay provenance` (`REPLAY_BACKFILLED`, etc.). |
| 2 | `message_bytes` | `byte_len: varint u32`, followed by `byte_len` raw bytes | `tx_count` concatenated self-delimiting Wincode `ArchiveV2HotMessagePayload` records (Legacy / V0 / V1). Every `CompactPubkey` inside messages is a 1-based Frame 0 local ID (`1..=K_tx`). |
| 3 | `consensus_block_id` | `Option<[u8; 32]>` (`0x00` or `0x01 + 32 B`) | Alpenglow consensus block ID when present. |
| 4 | `block_markers` | `count: varint u32`, then `count × (len: varint u32, raw_bytes)` | Alpenglow block markers (`HeaderV1`, `FooterV1`, `UpdateParentV1`, etc.); empty when row `ALPENGLOW_MARKERS` bit is 0. |

**Frame 1 Deterministic Prediction State (`V5TxFrame1Predict`, computed per tx during Frame 1 parse):**
For each transaction (with `sig_count = msg.header.num_required_signatures`, `static_key_count = msg.account_keys.len()`):
1. Scan top-level instructions for:
   - `ComputeBudget::SetComputeUnitLimit(u)` → `explicit_cu_limit = Some(u)`
   - `ComputeBudget::SetComputeUnitPrice(p)` → `cu_price = Some(p)`
   - Counts: `cb_ix_count` (ComputeBudget ixs), `non_cb_ix_count` (all non-ComputeBudget ixs), `vote_ix_count` (compact Vote ixs), `system_ix_count` (compact System ixs).
2. Derive baselines (used by Frame 2 v5 & Frame 3 v5):
   - `cu_limit = explicit_cu_limit.map(|u| min(u, 1_400_000)).unwrap_or(min(non_cb_ix_count * 200_000, 1_400_000))`
   - `priority_fee = cu_price.map_or(0, |p| ceil(u128(cu_limit) * u128(p) / 1_000_000) as u64)`
   - `predicted_fee = sig_count * 5_000 + priority_fee`
   - `predicted_cu =`
     - `2_100` if `cb_ix_count == 0 && non_cb_ix_count == 1 && vote_ix_count == 1`
     - `150 * (1 + cb_ix_count)` if `non_cb_ix_count == 1 && system_ix_count == 1`
     - `0` otherwise *(no baseline; Frame 2 encodes unsigned `u64` directly)*
   - `writable_static = static_key_count - (num_readonly_signed + num_readonly_unsigned)`

---

### 5.4 Frame 2 v5 — State & Balances (`O1` + `I3` + `I8`)

Exact top-level Frame 2 layout:

1. **`block_rewards: Option<ArchiveV2HotRewards>`:**
   - `0x00` if `None` (`rewards_kind == 0`).
   - `0x01`, followed by `num_partitions: Option<u64>`, followed by `reward_count: varint u32` and `reward_count` `CompactReward` records (`rewards_kind ∈ {1, 2}`):
     - `pubkey: CompactPubkey` (1-based Frame 0 local ID in `1..=K_tx + K_rew`)
     - `lamports: zigzag i64`
     - `post_balance: varint u64`
     - `reward_type: zigzag i32`
     - **Commission union tag (`I3`, SIMD-0291 basis-points support):**
       - `0x00`: `commission = None, commission_bps = None`
       - `0x01, c: u8`: `commission = Some(c), commission_bps = None` *(epochs `0..=1002`)*
       - `0x02, bps: varint u16`: `commission = None, commission_bps = Some(bps)` *(epochs `1003+`)*
       - `0x03, c: u8, bps: varint u16`: `commission = Some(c), commission_bps = Some(bps)`
   - *Streaming note (`I8`):* Readers can stream `CompactReward` records directly out of `frame2_bytes` without allocating a `Vec<CompactReward>` (critical for 1.3M-reward epoch-boundary blocks like epoch 650).
2. **`state_arena`:** `byte_len: varint u32`, followed by `byte_len` bytes containing one `CompactMetaStateV3` record for every transaction with `tx_flags & HAS_METADATA != 0` (in ascending `tx_index` order, maintaining block-scoped ALT, SOL, and Token caches across transactions).

#### Per-Transaction `CompactMetaStateV3` Record (Exact Field Order)

- **Byte 0 — `mask: u8`:**
  - `bit 0`: `ERR` — `CompactTransactionError` present
  - `bit 1`: `CUSTOM_FEE` — `fee != predicted_fee`
  - `bit 2`: `LOADED_ADDRS` — `loaded_writable` or `loaded_readonly` non-empty
  - `bit 3`: `TOKEN_OPS` — token balance delta ops present
  - `bit 4`: `REWARDS` — per-tx rewards `Vec<CompactReward>` present
  - `bit 5`: `RETURN_DATA` — `CompactReturnData` (`program_id: CompactPubkey`, `data: Vec<u8>`) present
  - `bit 6`: `COMPUTE_UNITS` — `compute_units_consumed: Some(u64)` present
  - `bit 7`: `COST_UNITS` — `cost_units: Some(u64)` present

- **Fields emitted in strict order:**
  1. **`err`** *(if `bit 0`)*: Wincode `CompactTransactionError`.
  2. **`fee_delta`** *(if `bit 1`)*: `zigzag i64` = `fee.wrapping_sub(predicted_fee) as i64`. *(If `bit 1 == 0`, `fee = predicted_fee`.)*
  3. **`loaded_addresses`** *(if `bit 2`)*:
     - `0x01` (`AltCachePredicted`): Walks V0 `address_table_lookups` `(alt_table_pk, table_idx)` for writable then readonly indices. On cache hit in block-scoped `alt_cache[(alt_table_pk, table_idx)]`, uses cached `CompactPubkey` (0 bytes emitted); on cache miss, reads `actual: CompactPubkey` and inserts into `alt_cache`.
     - `0x02` (`RawFallback`): `loaded_writable: Vec<CompactPubkey>`, `loaded_readonly: Vec<CompactPubkey>`.
     - Concatenate `all_keys = [static_account_keys, loaded_writable, loaded_readonly]`.
  4. **`sol_balances`** *(always present; starts with 1-byte `hdr: u8`)*:
     - `hdr == 0x01` (`RawFallback`): `pre_balances: Vec<u64>`, `post_balances: Vec<u64>`.
     - Otherwise (`(hdr & 1) == 0`, predicted mode using block-scoped `sol_state[pk] = last_post_balance`):
       - `has_pre_overrides = (hdr & (1 << 1)) != 0`
       - `sol_zero_sum = (hdr & (1 << 2)) != 0` *(v5)*
       - `ch_len_code = hdr >> 3` (`0..30` = exact count; `31` followed by `ch_len: varint u32`)
       - **First-seen `pre` values:** For each `i` in `0..all_keys.len()` whose `all_keys[i]` is not yet in `sol_state`, read `pre[i]: varint u64` (otherwise `pre[i] = sol_state[all_keys[i]]`).
       - **Pre overrides** *(if `has_pre_overrides`)*: `ov_count: varint u32`, then `ov_count × (idx_gap: varint u32, delta: zigzag i64)` → `pre[idx] = pre[idx].wrapping_add(delta as u64)`.
       - **Post changes:** Initialize `post = pre`. Read `ch_len × (idx_gap: varint u32, delta: zigzag i64)` → `post[idx] = pre[idx].wrapping_add(delta as u64)`.
       - **v5 Zero-Sum Reconstruction** *(if `sol_zero_sum`)*: Account `0` (fee payer) was omitted from `ch_len` because $\sum_{i=0}^{K-1}(\text{post}_i - \text{pre}_i) + \text{fee} = 0$. Reconstruct `delta_0 = -(fee + sum(emitted_deltas))` and `post[0] = pre[0].wrapping_add(delta_0)`.
       - Update `sol_state[all_keys[i]] = post[i]` for all `i`.
  5. **`token_balances`** *(if `bit 3`)*:
     - Read `op_count: varint u32`.
     - If `op_count == u32::MAX` (`RawFallback`): `pre_token_balances: Vec<CompactTokenBalance>`, `post_token_balances: Vec<CompactTokenBalance>`.
     - Otherwise, read `op_count` operations in ascending `account_index` order (`idx_0 = gap_0`, `idx_k = idx_{k-1} + gap_k`), maintaining block-scoped `tok_state[pk] = (mint, owner, program_id, decimals, amount)` (unchanged accounts already in `tok_state` emit **0 ops** and copy `pre = post = tok_state[pk]`):
       - `op == 0` (`Delta`): `gap: varint u32`, `delta: zigzag i64` → `post.amount = pre.amount.wrapping_add(delta)`.
       - `(op & 0x07) == 1` (`FirstSeen`): `kind = op >> 3` (`0=unchanged`, `1=changed`, `2=closed`, `3=created`), `gap: varint u32`, `mint_idx: varint u32` (index into Frame 0 `block_mints`), `owner: CompactPubkey`, `amount: varint u64`, plus `delta: zigzag i64` iff `kind == 1`.
       - `op == 2` (`Closed`): `gap: varint u32` (`pre` present from `tok_state`, `post` absent; removed from `tok_state`).
       - `op == 3` (`Absent`): `gap: varint u32` (account in `tok_state`, but neither `pre` nor `post` reported in this tx).
       - `op == 4` (`Override`): `gap: varint u32`, explicit `pre: Option<CompactTokenBalance>`, `post: Option<CompactTokenBalance>`.
       - `op == 5` *(v5, `ZeroSumDelta`)*: `gap: varint u32` only (0 delta bytes).
       - `op == 6` *(v5, `ZeroSumFirstSeen`)*: `gap: varint u32`, `mint_idx: varint u32`, `owner: CompactPubkey`, `pre_amount: varint u64` (0 delta bytes; `kind = 1` implied).
       - **v5 Token Zero-Sum Reconstruction:** For each mint that had an elided op (`op == 5` or `op == 6`), exactly one changed account of that mint was elided when $\sum \Delta\text{amount}_{\text{mint}} == 0$; reconstruct `elided_delta = -sum(other_deltas_for_mint)` and `post.amount = pre.amount.wrapping_add(elided_delta)`.
       - Update `tok_state` from reconstructed `post` (remove if closed).
  6. **`tx_rewards`** *(if `bit 4`)*: `Vec<CompactReward>` (pubkeys as local IDs).
  7. **`return_data`** *(if `bit 5`)*: `program_id: CompactPubkey`, `data: Vec<u8>`.
  8. **`compute_units_consumed`** *(if `bit 6`)*:
     - In v5 when `tx_pred.predicted_cu != 0`: `delta: zigzag i64` → `cu = tx_pred.predicted_cu.wrapping_add(delta as u64)`.
     - Otherwise: `cu: varint u64`.
  9. **`cost_units`** *(if `bit 7`)*:
     - In v5: `pred_cost = cu_opt.unwrap_or(0) + sig_count * 720 + (writable_static + loaded_writable.len()) * 300`; read `delta: zigzag i64` → `cost_units = pred_cost.wrapping_add(delta as u64)`.

---

### 5.5 Frame 3 v5 — Execution Trace (`O1`: Key Patching & Log Prediction)

Frame 3 concatenates `(inner_instructions, logs)` for every transaction with `tx_flags & HAS_METADATA != 0`. Frame 3 v5 requires the transaction's resolved `all_keys` (32-byte keys from Frame 0 + `registry.bin`, already in RAM for JSON/RPC rendering).

#### 5.5.1 `v5_patched_bytes` Primitive (Used in CPI `ix.data` and `CompactLogStream.data.bytes`)
Replaces any 32-byte slice matching one of the **same transaction's** account keys (`all_keys[acct_idx]`) with a 2-byte patch:
- Read `hdr: varint u32`:
  - `total_len = hdr >> 1`
  - `has_patches = (hdr & 1) != 0`
- If `!has_patches`: read `total_len` literal bytes directly.
- If `has_patches`:
  - `patch_count: varint u32` (`>= 1`, `patch_count * 32 <= total_len`)
  - `patch_count` pairs of `(gap: varint u32, acct_idx: varint u32)` (where `gap` = literal bytes copied from `residual` before inserting 32-byte `all_keys[acct_idx]`)
  - `residual`: `total_len - patch_count * 32` remaining literal bytes.
  - Reconstruction: walk patches copying `gap` bytes from `residual` then 32 bytes from `all_keys[acct_idx]`, then copy any trailing `residual` bytes. Output length is always `total_len`.

#### 5.5.2 `inner_instructions` (`Option<Vec<CompactInnerInstructions>>`)
- `0x00` = `None` (sets row bit `27` `INCOMPLETE_METADATA`).
- `0x01`, followed by `group_count: varint u32`, and for each group:
  - `index: varint u32` (top-level instruction index)
  - `ix_count: varint u32`, and for each CPI instruction:
    - `program_id_index: varint u32` (index into `all_keys`)
    - `accounts: Vec<u8>` (`len: varint u32` + raw account index bytes)
    - `data: v5_patched_bytes`
    - `stack_height: Option<u32>` (`0x00` or `0x01 + varint u32`)
  - Append `(group_index = index, prog_local_id = all_keys[program_id_index], stack_height)` to `cpi_trace` (used immediately by `V5LogState`).

#### 5.5.3 `logs` (`Option<CompactLogStream>`) & `V5LogState` State Machine
- `0x00` = `None`.
- `0x01`, followed by:
  1. `ev_count: varint u32`, then `ev_count` log events (`ev_tag: varint u32` + payload).
  2. `strings: StringTable` (`lengths: Vec<u32>`, `bytes: Vec<u8>` — UTF-8 strings concatenated tightly).
  3. `data: DataArray` (`lengths: Vec<u32>`, `bytes: v5_patched_bytes` — base64-decoded `Program data:` / `Program return:` payloads with in-tx 32 B key patching).

**`V5LogState` reset at start of each tx:** `top_idx = 0`, `cpi_idx = 0`, `call_stack = []`, `meter_remaining = tx_pred.cu_limit`, `sub_remaining = tx_pred.cu_limit`, `depth1_consumed = 0`, `tx_cu = meta.compute_units_consumed`.
- **Predicted `Invoke` (`depth`, `prog_lid`):** `exp_depth = min(call_stack.len() + 1, 255)`. If `exp_depth == 1`, `exp_lid = top_prog_lids[top_idx]`; else `exp_lid = cpi_trace[cpi_idx].prog_local_id` (matching `cur_group` and `stack_height`). On any `Invoke`, push `prog_lid` onto `call_stack` (at depth 1: clear stack, advance `top_idx`, set `cur_group`, `sub_remaining = meter_remaining`; at depth > 1: advance `cpi_idx` on match).
- **Predicted `Consumed` (`prog_lid`, `limit`, `used`):** `exp_prog = call_stack.last()`; `exp_limit = meter_remaining` (depth $\le 1$) or `sub_remaining` (depth $> 1$); `exp_used = Some(tx_cu - depth1_consumed)` on the final depth-1 instruction (`top_idx == top_ix_count`). On any `Consumed(used, limit)`, update `meter_remaining = limit - used` and `depth1_consumed += used` (depth $\le 1$) or `sub_remaining = limit - used` (depth $> 1$).
- **Pop:** On `Success` (18/65), `Failure` (20/70), or `FailureCustomProgramError` (22/71), pop `call_stack` if `top == prog_lid`.

**v5 Predicted Log Tags (`64..=72`, emitted whenever predictions hit; standard tags `0..=45` remain valid fallbacks):**

| Tag | Reconstructs Standard Tag | Wire Payload | Predicted Fields |
| :-: | :--- | :--- | :--- |
| **`64`** | `14` (`Invoke`) | *(0 bytes)* | `program = exp_lid`, `depth = exp_depth` |
| **`65`** | `18` (`Success`) | *(0 bytes)* | `program = call_stack.top()` |
| **`66`** | `16` (`Consumed`) | `used: varint u32` | `program = exp_prog`, `limit = exp_limit` |
| **`67`** | `16` (`Consumed`) | *(0 bytes)* | `program = exp_prog`, `limit = exp_limit`, `used = exp_used` |
| **`68`** | `16` (`Consumed`) | `used: varint u32`, `limit_delta: zigzag i64` | `program = exp_prog`, `limit = exp_limit + limit_delta` |
| **`69`** | `16` (`Consumed`) | `limit_delta: zigzag i64` | `program = exp_prog`, `used = exp_used`, `limit = exp_limit + limit_delta` |
| **`70`** | `20` (`Failure`) | `reason: varint u32` | `program = call_stack.top()` |
| **`71`** | `22` (`FailureCustomProgramError`) | `code: varint u32` | `program = call_stack.top()` |
| **`72`** | `30` (`Return`) | `data_id: varint u32` | `program = call_stack.top()` |

*(Standard tags `42..=45` verified across all readers (`I7`): `42 = RuntimeAccountOwnerBalanceVerificationFailed { account: CompactPubkey }`, `43 = CloseContextState` [unit], `44 = Plain { text: StrId }`, `45 = Unparsed { text: StrId }`.)*

---

### 5.6 End-to-End Block Reconstruction Algorithm (Third-Party Reader Checklist)

To decode block `slot` from an epoch directory:
1. Read `slot_offsets.bin[0..128]` (`BZSLOF3!`) and validate magic/version/flags.
2. Read the 32-byte row at `128 + (slot - first_slot) * 32`. If all zero, the slot was skipped.
3. Derive `parent_slot`, `block_height`, `block_time`, `blockhash_id`, `previous_blockhash_id`, `shard_id`, `byte_offset`, `frames_len`, and `compressed_len` using Section 3.
4. Read `[byte_offset .. byte_offset + compressed_len)` from `blocks-{shard_id:03}.zstd` (or `blocks.zstd`), split at `frames_len` into `frames_zstd` and `raw_sigs` (`signature_count * 64 B`).
5. Decompress Frame 0 (`frames_zstd[0..f0_len]`), decode `BZV3 v5`, and verify `f0.slot == slot` and `sum(f0.signature_counts) == row.signature_count`.
6. Resolve 32-byte pubkeys from `registry.bin` at `(id - 1) * 32` for `f0.block_pubkey_ids` (and `f0.reward_only_pubkey_ids` if rewards are requested); resolve `[prev_bh, cur_bh]` + `f0.block_blockhash_ids` from `blockhash_registry.bin`; resolve `f0.block_vote_refs` from `vote_hash_registry.bin` (if `vote_hash_row_len != 0`).
7. Decompress Frame 1 (`tx_flags`, messages, consensus/markers), computing `V5TxFrame1Predict` per tx.
8. Decompress Frame 2 (`block_rewards` + `state_arena`), reconstructing `fee`, ALT loaded addresses, SOL balances (with v5 zero-sum), token balances (with v5 zero-sum), `compute_units_consumed`, and `cost_units`.
9. Decompress Frame 3 (`inner_instructions` + `logs`), expanding `v5_patched_bytes` using resolved transaction `all_keys` and replaying `V5LogState` to decode tags `64..=72`.
10. Slice `raw_sigs` into per-tx signature vectors using `f0.signature_counts` and resolve all 1-based local pubkey IDs via Frame 0's resolved key array.

---

# Part II — Ephemeral Serving Wire Formats (Never Stored on Disk)

## 6. `.bin` HTTP & Live-Stream Formats (`BZV3FRM1`, `BZV3RSV1`, `BZV3TX01`)

> **Important:** None of the formats in Section 6 are stored on disk in archive epochs. They are constructed on-the-fly in memory by the Worker / Resolver when serving HTTP `.bin` clients or live streams that do **not** have `slot_offsets.bin` or `registry.bin` locally.

### 6.1 `BlockzillaGetBlockBundleV1` Envelope (`GET /block/:slot.bin`)
Top-level Wincode bundle fields: `version`, `slot`, `hot_block_encoding`, `hot_block: Vec<u8>`, `block_access_encoding`, `block_access: Option<Vec<u8>>`.
Encoding discriminant (`u8`):
- `0` = `Wincode` (uncompressed legacy V2 hot block or `ArchiveV2BlockAccessBlob`)
- `1` = `ZstdWincode` (Zstd-compressed legacy V2 hot block)
- `2` = **`V3StoredFrames` (`BZV3FRM1`)** (`O4`, used for `hot_block`)
- `3` = **`V3ResolveInfo` (`BZV3RSV1`)** (flat ID-free resolve table, used for `block_access`)

### 6.2 `BZV3FRM1` — Stored-Frames Block Payload (`72 B` Header + Verbatim `[F0..F3]`)

Prepended in RAM by the Worker so the client receives verbatim compressed `[F0..F3]` frames (2.3–2.5× smaller on wire than uncompressed Wincode; Worker decodes only Frame 0):

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3FRM1"` |
| `8` | `8` | `u64` | `slot` | Derived from `BZSLOF3!` |
| `16` | `8` | `u64` | `parent_slot` | Derived from `BZSLOF3!` (sent on wire because client lacks `slot_offsets.bin`) |
| `24` | `4` | `u32` | `blockhash_id` | Derived from `BZSLOF3!` |
| `28` | `4` | `u32` | `previous_blockhash_id` | Derived from `BZSLOF3!` |
| `32` | `8` | `i64` | `block_time` | `i64::MIN` = `None` |
| `40` | `8` | `u64` | `block_height` | `u64::MAX` = `None` |
| `48` | `4` | `u32` | `reward_count` | Reward count |
| `52` | `16` | `[u32; 4]` | `frame_zlens` | `[f0_zlen, f1_zlen, f2_zlen, f3_zlen]` |
| `68` | `4` | `u32` | `flags` | `bit 0 = HAS_REWARDS_ENVELOPE` |
| `72` | `sum(frame_zlens)` | `[u8]` | `frames` | Verbatim compressed `[F0][F1][F2][F3]` bytes |

### 6.3 `BZV3RSV1` — Flat ID-Free Block Resolve Info (`92 B` Header + Contiguous Arrays)

Replaces `(id, [u8; 32])` mapping pairs with pure flat `[u8; 32]` arrays aligned 1:1 with Frame 0's sorted ID lists:

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3RSV1"` |
| `8` | `4` | `u32` | `flags` | `bit 0 = HAS_REWARD_PUBKEYS` (`pubkeys` aligns with `all_pubkey_ids_sorted()` vs `block_pubkey_ids` only); `bit 1 = HAS_SIGNATURE_COUNTS` (legacy v2 F0 only) |
| `12` | `32` | `[u8; 32]` | `blockhash` | Resolved blockhash |
| `44` | `32` | `[u8; 32]` | `previous_blockhash` | Resolved previous blockhash |
| `76` | `4` | `u32` | `pubkey_count` | Count of `[u8; 32]` entries in `pubkeys` |
| `80` | `4` | `u32` | `blockhash_count` | Count of `[u8; 32]` entries in `blockhashes` |
| `84` | `4` | `u32` | `vote_hash_count` | Count of `[u8; 32]` entries in `vote_hashes` |
| `88` | `4` | `u32` | `sig_bytes_len` | Byte length of raw `signatures` (`total_sigs * 64`) |
| `92` | var | arrays | payload | Flat `pubkeys`, `blockhashes`, `vote_hashes`, `signatures`, optional `(tx_count: u32, signature_counts: [u8; tx_count])` |

### 6.4 `BZV3TX01` — Single-Transaction Bundle (`40 B` Header + Flat Tx Resolve Info)

Used by `GET /v1/block/:slot/:txIndex.bin` and live transaction streams:

| Offset | Size | Type | Field | Notes |
| ---: | ---: | :--- | :--- | :--- |
| `0` | `8` | `[u8; 8]` | `magic` | `b"BZV3TX01"` |
| `8` | `1` | `u8` | `flags` | `0=MSG_V0`, `1=MSG_V1`, `2=HAS_METADATA`, `3=HAS_ERROR`, `4=HAS_RESOLVE_INFO`, `5=HAS_BLOCK_TIME`, `6=HAS_RECENT_BLOCKHASH` |
| `9` | `1` | `u8` | `signature_count` | Number of 64 B signatures |
| `10` | `2` | `u16` | `static_account_count` | Leading entries in `resolve_info.pubkeys` that are `static_account_keys` in tx order |
| `12` | `8` | `u64` | `slot` | Block slot |
| `20` | `8` | `i64` | `block_time` | `i64::MIN` if `HAS_BLOCK_TIME == 0` |
| `28` | `4` | `u32` | `tx_index` | 0-based transaction index in block |
| `32` | `4` | `u32` | `message_len` | Byte length of compact `ArchiveV2HotMessagePayload` |
| `36` | `4` | `u32` | `metadata_len` | Byte length of compact `CompactMetaV1` (`0` if `HAS_METADATA == 0`) |
| `40` | var | payload | body | `signatures` (`sig_count × 64 B`), `message_bytes`, `metadata_bytes`, optional `resolve_info`: `pubkey_count: u32`, `vote_hash_count: u16`, `pubkeys: [[u8; 32]]`, optional `recent_blockhash: [u8; 32]`, `vote_hashes: [(mask: u8, optional bank_hash, optional block_id_hash)]` |

### 6.5 Documented `getBlock` REST / JSON-RPC Differences vs Vanilla Solana RPC
To preserve zero-copy cache streaming and single cache variants per `(slot, rewards)`:
1. Omitting `encoding` defaults to `"base64"` (JSON-RPC `getBlock` currently supports `encoding: "base64"` only).
2. `maxSupportedTransactionVersion` is validated (`0 | 1 | 2`), while the cached `/v1/block/:slot.json` payload serves all versions in one cache entry.
3. Skipped slots return `{"jsonrpc":"2.0","result":null,"id":...}` rather than Solana error `-32007`/`-32009`.
4. `numRewardPartitions: null` is always emitted when reward partitions are absent.

---

# Part III — Integrity, Historical Repairs & Empirical Summary

## 7. Integrity Model, Validation Invariants & Historical Repairs

1. **Epoch Sealing & Cross-File Binding (`I1` + `I4`):**
   - Full epoch integrity is verified via PoH validation + stride-1 inline decode parity + sampled/exhaustive parallel Ed25519 verification, then sealed with per-file SHA-256 digests + `generation_digest` in `generation.json` (`fsync` before every atomic rename).
   - Every conversion generates a 16-byte `build_id` mirrored in `slot_offsets.bin`, `frame0.zstd`, and `vote_hash_registry.bin`, plus 8-byte SHA-256 prefixes of `registry.bin`, `blockhash_registry.bin`, and `vote_hash_registry.bin` in `slot_offsets.bin`.
   - Frame 0 v5 embeds `slot` (`f0.slot == row.slot`) and `signature_counts` (`sum == row.signature_count`), checked on both full and partial reads.
   - `ruzstd` in Worker & WASM enforces `get_checksum_from_data() == get_calculated_checksum()` whenever a frame carries a Zstd checksum.
2. **Converter Fail-Closed Rules (`I2`, `I5`, `I6`):**
   - Built-in mainnet message grammar table (`0..=2` → `May24PreUnknownFallbacks`; `3+` → `Current`); no marker files.
   - Refuses missing `vote_hash_registry.bin` when referenced, missing seed for `epoch > 0`, and missing TowerSync historical-position file for `749..=1064` (empty file = "checked, none found").
   - `verify` reconstructs Frame 0 `pubkey`/`program`/`mint` sets and `INCOMPLETE_METADATA` row bits from decoded blocks and compares all fields (logs, token balances, return data, rewards incl. `commission_bps`).
3. **Historical Data Repairs (`I3`):**
   - **Commission basis points (epochs `1003..=1030`):** Run `blockzilla-canonical-v3 extract-car-repairs --mode rewards-bps` on the CAR files (first ~300–380 reward blocks per epoch) and pass `--car-repair-overlay` during conversion.
   - **Logs & 7 missing-log epochs (`150, 151, 152, 154, 155, 157, 289`):** Skip full CAR log re-reading during bulk conversion (pre-replay epochs keep V2's `0.017%` trailing-whitespace loss until replay is ready). Un-replayed incomplete blocks carry row bit `27` (`INCOMPLETE_METADATA`); when replay overlays (`BZRMO001`) are merged, empty log lists on the 7 epochs (and empty CPI lists on `157`) are treated as absent so replay populates them cleanly.
4. **Serving Limits & Cutover (`I8`):**
   - Account limits are `2,097,152` across codec/resolver/Worker (`80 MiB` resolution / `96 MiB` block cap) to serve 1.3M-reward epoch-boundary blocks (pre-bulk smoke gate: `epoch-650`, slot `280800004` on `.json` and `.bin`).
   - Keep Definitive V3 in a separate epoch folder until every consumer (including `tx-resolver` / `getTransaction`, which fails closed on V3 directories) natively reads V3.

---

## 8. Measured Storage & Latency Summary

### 8.1 Full-Archive Projection (`1,114` Epochs: `0..=1113`, Zstd L6)

| Component | Compact V2 | Definitive V3 (`v4`) | **Definitive V3 (`v5` + `O8`)** | Win vs V2 |
| :--- | ---: | ---: | ---: | ---: |
| **Compressed block frames (`F0..F3`)** | `52.46 TiB` | `37.91 TiB` (`-27.7%`) | **`~33.0 TiB`** (`~36.3 TB`) | **`-19.5 TiB` (`-37.1%`)** |
| **Raw Ed25519 signatures** *(incompressible)* | `~35.3 TiB` | `~35.3 TiB` *(inlined)* | **`~35.3 TiB`** *(inlined)* | `0%` *(2 → 1 R2 GET)* |
| **Registries + serving indexes** | `~0.89 TiB` | `~0.79 TiB` | **`~0.79 TiB`** | **`-0.10 TiB` (`-11%`)** |
| **Total R2 Serving Set** | **`88.65 TiB`** | `74.0 TiB` | **`~69.1 TiB`** (`~76.0 TB`) | **`-19.6 TiB` (`-22.1%`)** |
| **`bz-2` Mirror (`registry` + `frame0` + `mphf` v3 + idx)** | `~2.1 TB` | `~2.0 TB` | **`~1.85–1.90 TB`** (`mphf` `299 → 129 GiB`) | **`-170 GiB`** (fits `1.9 TB` NVMe) |
| **NAS Master (R2 set + `poh` + `shred` + `mphf` + `counts`)** | `~106 TB` | `~90 TB` | **`~84.5 TB`** *(+ `13 TB` legacy cleanup)* | **`~21.5 TB` (`~34.5 TB` net)** |

### 8.2 Live Cold R2 Sharding & Serving Benchmarks (`v3.blockzilla.dev` + `bz-2`)
- **0-part `< 4 GiB` sharding (`FLAG_SHARDED_BLOCKS`):** Cuts R2 range-GET latency from `661–944 ms` (3,186-part monolithic `ep800`) to **`46–105 ms`**, doubling cold RPS (`+79%` to `+120%`) and cutting cold `p50` by `-32%` to `-46%`.
- **Single-GET `getBlock` & `SURGICAL_TX`:** Inlining `raw_sigs` drops cold `getBlock` from 2 R2 GETs to **1 single R2 GET**; `BZV3FRM1` + `BZV3RSV1` cut `.bin` wire payloads **`2.3×–2.5×`**.
- **Measured `v3.blockzilla.dev` cold latency (328,570 requests, 0 errors):** `/v3/frame0/{slot}` sustained **`10,836 RPS`** (`p50 21.2 ms`, `p99 56.9 ms`); `bz-2` `resolve_us` on `ep800` **`0.30 ms` p50 / `0.54 ms` max**.
