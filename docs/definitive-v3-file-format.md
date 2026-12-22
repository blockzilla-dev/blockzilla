# Definitive Blockzilla V3 Binary File Format & Optimization Rationale

> **Status:** Definitive V3 Architecture & Byte-Level Audit Specification (`blockzilla/docs/definitive-v3-file-format.md`)
> **Scope:** Complete epoch layout for **R2 Cold Serving**, **`bz-2` Resolver Mirror**, and **NAS Archival Master**, including every format optimization rationale, every recomputation formula for eliminated fields, and a full byte-by-byte redundancy/alignment audit across all files and frames.

---

## 1. Design First Principles

Every byte in Definitive V3 is governed by six physical laws measured on live Cloudflare Workers + R2 + `bz-2` (`111.6k` peak RPS mmap) + real Solana mainnet epochs (`100, 500, 800, 1100`, plus live Alpenglow epoch `1121`):

1. **Minimize R2 Range-Read RTTs Above Everything Else:** R2 TTFB is `40–274 ms` while Zstd decode is `0.05–6 ms`. Cold `getBlock` must require **1 single R2 GET** (not 2: inline raw signatures inside `blocks.zstd`), cold `slot_offsets.bin` lookup must be **O(1) with 0 forward scans and 0 page-boundary 2nd RTTs**, and `slot_offsets.bin`'s header must carry enough geometry to avoid extra header-probe RTTs on `blockhash_registry.bin` and `vote_hash_registry.bin`.
2. **Never Store What Can Be Recomputed in < 5 ns:** If a value is derivable from a slot coordinate, a dense table index, a Zstd frame header, or an epoch header constant (`slot`, `parent_slot`, `block_height`, `blockhash`, `previous_blockhash`, `blockhash_id`, `previous_blockhash_id`, `compressed_len`, `uncompressed_len`, `skipped_slots`, `registry_bytes`, `blockhash_registry_bytes`, `vote_hash_registry_bytes`, `vote presence_flags`), **eliminate it** and enforce the invariant at archive seal time.
3. **Strict Fixed-Header → Fixed-Table → Variable-Payload Ordering:** Fixed-size metadata always sits at the top of every file and frame; variable-length arrays sit at the end, priority-ordered so hot paths (`signature_counts` for `/v3/signatures` and single-tx signature slicing) can early-stop without parsing unrelated tables.
4. **Power-of-Two Cacheline & Page Alignment (`32 B` / `64 B` / `4 KiB` / `64 KiB`):** Every dense table header is a multiple of `64 B` (1 CPU cacheline) and every row is a power of two (`32 B` or `64 B`, or `8 B` for `f0_offsets`). Zero rows ever straddle a `64 B` CPU cacheline, a `4 KiB` OS page, or a `64 KiB` Cloudflare Edge Cache page. Every integer field is naturally aligned (`u64`/`i64` at `8n`, `u32`/`i32` at `4n`, `u16` at `2n`).
5. **Zero-Cost Selective Decoding & Single-Source-of-Truth Separation:** R2 holds the 4–5 serving files (`blocks.zstd` + dense indexes). `bz-2` mirrors the exact same `slot_offsets.bin` and registries, replacing multi-GB `blocks.zstd` with its Frame-0-only projection `frame0.zstd` (`BZF003`). Archival-only proof data (`poh.wincode`, `shredding.wincode`, `registry_counts.bin`, `genesis.bin`) stays off R2.
6. **Alpenglow-Proof Geometry:** Verified on live mainnet epoch `1121` (`101–281 ms` consecutive slots, `SLOTS_PER_EPOCH = 432,000` today, `FooterV1.block_producer_time_nanos` in Frame 1 `block_markers`). Definitive V3 supports up to **`4,194,303` slots/epoch** (`22-bit` `block_id`), **`4 TiB`** per epoch `blocks.zstd` (`42-bit` offset), **`16.7M` signatures/block** (`24-bit` count), explicit `first_slot: u64` (immune to future `slots_per_epoch` changes), and a `has_alpenglow_markers` fast-path bit.

---

## 2. Definitive Epoch File Inventory (R2 vs `bz-2` vs NAS)

Legacy V3 required **14–15 files** per epoch. Definitive V3 collapses R2 serving to **4–5 files** (+ `generation.json`), `bz-2` to **5–6 small files**, and NAS archival to **8–10 files**:

| File | Format / Magic | Typical Size (`ep100`–`ep1100`) | R2 | `bz-2` | NAS | Role |
| :--- | :--- | ---: | :-: | :-: | :-: | :--- |
| **`blocks-000.zstd ..`** *(or `blocks.zstd`)* | `[F0 v5][F1 v5][F2 v5][F3 v5][raw_sigs]` | ~7.5–107 GiB (`≤ 4 GiB` single-part shards; inline sigs avg ~32.6 GiB) | ✅ | ❌ | ✅ | Single-GET block store (produced blocks only, 0 skipped slots, trailing uncompressed Ed25519 sigs). Default **4 GiB (`2^32 - 1`) sharding** eliminates R2 multipart overhead (`< 5 GiB` single-PUT ceiling). |
| **`slot_offsets.bin`** | `BZSLOF3!` (`128 B` + `slots × 32 B`) | **13.18 MiB** | ✅ | ✅ | ✅ | Universal O(1) dense slot index + epoch metadata header + `I4` `build_id` & registry SHA-256 prefixes (replaces 5 legacy files!). |
| **`registry.bin`** | Raw `N × 32 B` (`first-seen + Top-65k`) | ~150 MiB – **1.14 GiB** (`1,137 MiB` on `ep800`) | ✅ | ✅ | ✅ | Epoch pubkey dictionary (`id` → byte `(id - 1) << 5`; 2 MiB prefix hits ~75% of lookups). |
| **`blockhash_registry.bin`** | `BZBHR001` (`32 B` + `(tail + blocks) × 32 B`) | ~13.8 MiB | ✅ | ✅ | ✅ | Merged predecessor tail + epoch blockhashes (1-GET contiguous `[-151..=0]` lookback window). |
| **`vote_hash_registry.bin`** | `BZVHR002` (`64 B` + `blocks × {32,64} B`) | **0 B** (`ep100`/`1100`) · 12.9 MiB (`ep500`) · 26.3 MiB (`ep800`) | Cond.¹ | Cond.¹ | Cond.¹ | Cacheline-aligned vote bank/block-id hashes (+ `I4` `build_id`). **Omitted completely** when `vote_hash_row_len == 0`! |
| **`generation.json`** | `schema_version = 3` JSON manifest | ~2 KiB | ✅ | ❌ | ✅ | Full-epoch SHA-256 seal binding every file + `generation_digest` + `I5` provenance (`source_v2_digest`, `seed_source`, `converter_version`, `verify_stride`). |
| **`frame0.zstd`** | `BZF003` (`64 B` + `(blocks+1)×8 B` + F0 v5 Zstd) | ~150 MiB – 1.0 GiB | Opt. | ✅ | Opt. | Frame-0-only projection of `blocks*.zstd` (+ `I4` `build_id`; powers 1-RTT resolution & 0%-FP filters). |
| **`registry.mphf`** | Compact MPHF **v3** (`1 B` tag, `5.3 B/key`, `O8`) | ~15–**185 MiB** (`185 MiB` on `ep800`, `-57%` vs v2 `436 MiB`; ~129 GiB all epochs) | Opt. | ✅ | ✅ | Reverse `pubkey → epoch_id` O(1) lookup, always verified against full 32-byte key in `registry.bin`. |
| **`poh.wincode`** | `BZPOH001` (`40 B` + framed records) | ~5–10 GiB | ❌ | ❌ | ✅ | Archival PoH chain verification (not served by Solana RPC). |
| **`shredding.wincode`** | `BZSHR001` (`32 B` + framed records) | ~100–500 MiB | ❌ | ❌ | ✅ | Archival shred boundaries (not served by Solana RPC). |
| **`registry_counts.bin`** | `N` minimal LEB128 `u32` counts | ~5–50 MiB | ❌ | ❌ | ✅ | Seeds next epoch's `Top-65,536` hot pubkey prefix. |
| **`genesis.bin`** | Raw `genesis.bin` (`epoch == 0` only) | ~1 MiB | ❌ | ❌ | `ep0` | Epoch-0 runtime replay bootstrap. |

¹ *Conditional (`vote_hash_registry.bin`):* On epochs with zero vote-hash entries (empirically verified: **100% of `ep100`** and **100% of `ep1100`**!), `slot_offsets.bin` sets `vote_hash_row_len = 0` and the file is omitted entirely (saving `25–27 MiB/epoch` of pure zeros).

### Eliminated Legacy Files & Exact Replacement

| Deleted Legacy File | Former Size | Why Eliminated / How Recomputed |
| :--- | ---: | :--- |
| `signatures.bin` | ~32.6 GiB avg *(up to ~55 GiB)* | Inlined uncompressed at the tail of each block in `blocks*.zstd` → cuts cold `getBlock` from **2 R2 GETs → 1 R2 GET**. |
| `archive-v2-blocks.index` | ~22 MiB | 100% superseded by `BZSLOF3!` `slot_offsets.bin` (`13.18 MiB`, O(1) instead of binary search). |
| `archive-v2-meta.wincode` | ~120 B | Flags (`FIRST_SEEN`, `REPLAY_BACKFILLED`, `COMPACT_HOT_PAYLOAD`), `zstd_level`, `epoch`, `first_slot` moved into `BZSLOF3!` header. |
| `prev_blockhash_tail.bin` | ~12 KiB | Merged into `BZBHR001` `blockhash_registry.bin` (0 duplicate boundary hash, 1 contiguous Wave-2 prefetch). |
| `blockhash_index_v3.bin` | ~20.6 MiB | 100% recomputable from `slot_offsets.bin` (`slot`, `block_time`) + `blockhash_registry.bin` (`blockhash`). Saves `~23 GiB` across 1,114 epochs. |
| `skipped_slots.bin` | ~54 KiB | 100% recomputable from `slot_offsets.bin` (`f0_len == 0` all-zero canary). |
| `block-time-gaps.bin` | ~200 B | 100% recomputable in `< 5 ms` by scanning `slot_offsets.bin` `block_time_delta`. |
| `frame0.index` | ~6.9 MiB | Replaced by compact `f0_offsets: [u64; block_count + 1]` embedded inside `BZF003` `frame0.zstd` (halves index size to `8 B/blk`). |

---

## 3. Master Recomputation Reference (Every Eliminated Field)

Every single field removed from headers, rows, or Frame 0 has an **exact, deterministic, O(1) (or O(skip-run)) recomputation formula**:

| Eliminated Field | Where It Used To Live | Exact Recomputation Formula | Complexity / Notes |
| :--- | :--- | :--- | :--- |
| **`slot`** | Frame 0, dense row | $\text{slot} = \text{header.first\_slot} + \text{row\_idx}$ | O(1), 1 add. |
| **`is_skipped`** | `skipped_slots.bin` | $\text{row.f0\_len} == 0$ (all 32 bytes MUST be `0x00`) | O(1), 1 branch. |
| **`parent_slot`** | Frame 0, dense row | Walk backward `idx - 1, idx - 2, …` in `slot_offsets.bin` until first row with `f0_len != 0`; if `block_id == 0`, $\text{parent\_slot} = \text{epoch} == 0 ? 0 : \text{header.first\_slot} - \text{header.prev\_last\_slot\_delta}$ | 96%+ hit `-32 B` in same cacheline / same 64 KiB page! |
| **`block_height`** | Frame 0 | `None` if `first_block_height_block_id == u32::MAX` or `block_id < first_block_height_block_id`; else `Some(first_block_height + (block_id - first_block_height_block_id))` | O(1). Verified **0 mismatches** across `49,393` real mainnet blocks (`ep100/500/800/1100`). |
| **`block_time`** | Frame 0 (`Option<i64>`), row (`i64`) | `None` if `row.block_time_delta == i32::MIN`; else `Some(header.base_block_time + i64::from(row.block_time_delta))` | O(1). `i32` covers **±68 years** around `base_block_time` (handles negative median clock skew & outages). |
| **`blockhash_id`** | Frame 0 | $\text{blockhash\_id} = \text{block\_id} + \text{u32::from}(\text{FLAG\_BOUNDARY\_ID\_ZERO})$ | O(1). (`block_id + 1` in Canonical V3). |
| **`previous_blockhash_id`** | Frame 0 | $\text{previous\_blockhash\_id} = \text{blockhash\_id.saturating\_sub}(1)$ | O(1). (`block_id` in Canonical V3; `0` on genesis). |
| **`blockhash` & `previous_blockhash`** | `BZSLOF1!` row (`64 B`) | Read 64 contiguous bytes at `BZBHR001` offset `(1 + tail_count + block_id - 1) * 32` (`[prev_bh, cur_bh]`) | O(1), 1 single 64 B slice (0 extra header RTT because `tail_count` is in `BZSLOF3!` header!). |
| **`compressed_len`** | `BZSLOF1/2!` row | $\text{f0\_len} + \text{f1\_len} + \text{f2\_len} + \text{f3\_len} + 64 \times \text{signature\_count}$ | O(1), 0 forward scan! Also checked against `next_row.offset - row.offset` at seal. |
| **`frames_len`** | — | $\text{f0\_len} + \text{f1\_len} + \text{f2\_len} + \text{f3\_len}$ | O(1). Exact contiguous RFC 8878 multi-frame Zstd slice `[0..frames_len)`. |
| **`raw_sigs` byte span** | `signatures.bin` + `first_sig_ordinal` | Inside `blocks.zstd`: `[offset + frames_len .. offset + compressed_len)` | O(1), 0 `signatures.bin` GETs! |
| **Single-tx signature offset** | `signatures.bin` | $\text{offset} + \text{frames\_len} + 64 \times \sum_{j=0}^{\text{tx\_idx}-1} \text{sig\_count}_j$, length $64 \times \text{sig\_count}_{\text{tx\_idx}}$ | O(RLE runs) from byte 9 of Frame 0 v4 (`< 1 µs`), fetches 64 B instead of 150 KB! |
| **`uncompressed_len`** | `BZSLOF1/2!`, `BZF002` | Mandatory RFC 8878 Zstd `Frame_Content_Size` header inside each frame (bounded fail-closed by `MAX_FRAME_UNCOMPRESSED_BYTES`) | O(1) (`zstd::get_frame_content_size`). |
| **`has_rewards_envelope` & `reward_count`** | Frame 0 (`5 B`) | `rewards_kind` (`2 bits` in row): `0` → `None`; `1` → `Some([])` (`reward_count = 0`); `2` → `Some(non-empty)` (exact count in Frame 2 `block_rewards`) | O(1), 100% RPC parity (handles `ep100`'s `Some([])`!). |
| **`block_program_ids`** | Frame 0 (epoch ID gaps) | Frame 0 v4 stores 1-based local IDs `lid` into `block_pubkey_ids`: $\text{epoch\_id} = \text{block\_pubkey\_ids}[\text{lid} - 1]$ | O(1) array lookup; saves `-24%` raw & doubles Zstd savings on `ep800/1100`. |
| **`registry_bytes`** | `BZSLOF1/2!` header | $\text{registry\_pubkey\_count} \times 32$ | O(1), guaranteed 32-byte aligned. |
| **`blockhash_registry_bytes`** | `BZSLOF1/2!` header | $32 + (\text{blockhash\_tail\_count} + \text{block\_count}) \times 32$ | O(1), eliminates `BZBHR001` header probe RTT on cold Workers! |
| **`vote_hash_registry_bytes`** | — | `0` if `vote_hash_row_len == 0`; else $64 + \text{block\_count} \times \text{vote\_hash\_row\_len}$ | O(1), eliminates `BZVHR002` header probe RTT! |
| **`vote_hash` presence flags** | `vote_hash_registry.bin` (`+1 B`/row) | `Some(h)` iff `h != [0u8; 32]`, else `None` (and `block_id_hash = None` when `row_len == 32`) | Verified `0` zero-valued present hashes across `1,685,556` mainnet blocks! |
| **`f0_len` in `frame0.zstd`** | `BZF001/2` (`16 B`/row) | `f0_offsets[block_id + 1] - f0_offsets[block_id]` (cross-checked `== slot_offsets.f0_len`) | O(1), 16 B read at `64 + block_id * 8`. |
| **`first_tx_ordinal` / `first_sig_ordinal`** | `BZSLOF1/2!` (`16 B`/row) | **Unused** by RPC serving once signatures are inline; deleted completely. | Saves `16 B/slot` (`6.9 MiB/epoch`). |

---

## 4. Exact Binary Layouts (Byte-by-Byte)

All multi-byte integers are **little-endian**. Every reserved byte MUST be `0x00` and rejected if non-zero on parse (fail-closed).

### 4.1 `slot_offsets.bin` — `BZSLOF3!` (`128 B` Header + `slot_count × 32 B` Rows)

Total size at `432,000` slots: **`13,824,128 B` (`13.18 MiB`)** (down from `52.73 MiB` in V1 and `19.78 MiB` in V2).

#### Fixed Header (`128 B` = 2 CPU Cachelines, Matches V1/V2 `bytes=0-127` Probe)

| Offset | Size | Alignment | Field | Semantics / Validation |
| ---: | ---: | :---: | :--- | :--- |
| `0` | `8` | 8 | `magic` | `b"BZSLOF3!"` |
| `8` | `2` | 2 | `version` | `3u16` |
| `10` | `2` | 2 | `header_len` | `128u16` (universal V1/V2/V3 header length) |
| `12` | `2` | 2 | `row_len` | `32u16` |
| `14` | `2` | 2 | `flags` | Bitfield: `0=CANONICAL_V3`, `1=COMPACT_HOT_PAYLOAD`, `2=INLINE_SIGNATURES`, `3=FRAME0_V4`, `4=BOUNDARY_ID_ZERO`, `5=FIRST_SEEN_REGISTRY`, `6=REPLAY_BACKFILLED`, `7=SHARDED_BLOCKS`, **`8=FRAME0_V5`** (mutually exclusive with bit 3); bits `9..11` zero; **bits `12..15` advisory** (readers ignore unknown bits, `I11`) |
| `16` | `4` | 4 | `epoch` | `u32` (up to `4.29B` epochs) |
| `20` | `4` | 4 | `slot_count` | `u32` (`1..=4,194,303`, Alpenglow-safe) |
| `24` | `8` | 8 | `first_slot` | `u64` (explicit start slot; immune to future `slots_per_epoch` transitions) |
| `32` | `4` | 4 | `block_count` | `u32` (`1..=slot_count`) |
| `36` | `4` | 4 | `registry_pubkey_count` | `u32` (`registry.bin` bytes `= count * 32`) |
| `40` | `8` | 8 | `blocks_bytes` | `u64` (exact total byte size of `blocks.zstd` or sum of all `blocks-NNN.zstd` shards; `1..=(1<<42)-1`, up to `4 TiB`) |
| `48` | `4` | 4 | `prev_last_slot_delta` | `u32` (`0` for epoch `0`; **strictly `> 0`** for `epoch > 0`, `I11`; `prev_last_slot = first_slot - prev_last_slot_delta`) |
| `52` | `4` | 4 | `first_block_height_block_id` | `u32` (`u32::MAX` if all `None`; `0` on modern epochs; else `< block_count`) |
| `56` | `8` | 8 | `first_block_height` | `u64` (`0` if `first_block_height_block_id == u32::MAX`) |
| *—* | *—* | *—* | *Cacheline 1 boundary (`byte 64`)* | *Hot lookup state fits in Cacheline 0; Cacheline 1 carries time/aux geometry + `I4` cross-file binding* |
| `64` | `8` | 8 | `base_block_time` | `i64` (Unix seconds anchor for `row.block_time_delta`; `0` if all `None`) |
| `72` | `2` | 2 | `blockhash_tail_count` | `u16` (`0..=300`; mirrors `BZBHR001` so cold Workers skip the 32 B header RTT!) |
| `74` | `1` | 1 | `vote_hash_row_len` | `u8` (`0` = omitted, `32` = bank-only `BZVHR002`, `64` = dual `BZVHR002`, `65` = legacy compat) |
| `75` | `1` | 1 | `zstd_level` | `i8` (non-zero in `-7..=22`; archival canonical default `6`, `I11`) |
| `76` | `2` | 2 | `shard_count` | `u16` (`0` = monolithic `blocks.zstd`; `1..=1024` = sharded `blocks-000.zstd .. blocks-{shard_count-1:03}.zstd` when `FLAG_SHARDED_BLOCKS` is set) |
| `78` | `16` | 2 | `build_id` | `[u8; 16]` (`I4` content-addressed conversion ID mirrored in `BZF003` & `BZVHR002`; all-zero in legacy pre-`I4` epochs) |
| `94` | `8` | 2 | `registry_sha256_prefix` | `[u8; 8]` (`I4` first 8 B of SHA-256(`registry.bin`)) |
| `102` | `8` | 2 | `blockhash_registry_sha256_prefix` | `[u8; 8]` (`I4` first 8 B of SHA-256(`blockhash_registry.bin`)) |
| `110` | `8` | 2 | `vote_hash_registry_sha256_prefix` | `[u8; 8]` (`I4` first 8 B of SHA-256(`vote_hash_registry.bin`); zero if omitted) |
| `118` | `10` | 2 | `reserved` | `[0u8; 10]` (reserved zero headroom; readers tolerate non-zero only if guarded by advisory flags) |

#### Fixed Row (`32 B/slot` — 2 Rows/Cacheline, 128 Rows/4 KiB Page, 2,048 Rows/64 KiB Edge Page)

Row for `slot` sits at byte offset `128 + (slot - first_slot) * 32`.

| Offset | Size | Alignment | Field | Semantics / Bit Packing |
| ---: | ---: | :---: | :--- | :--- |
| `0` | `8` | 8 | `offset_and_id` | `u64`: bits `0..42` = `compressed_offset` (monolithic `0..4 TiB`, OR when `FLAG_SHARDED_BLOCKS` is set: bits `0..32` = intra-shard `u32` byte offset `0..=4,294,967,295`, bits `32..42` = 10-bit `shard_id` `0..1023`); bits `42..64` = `block_id` (`0..4,194,303`) |
| `8` | `4` | 4 | `block_time_delta` | `i32`: `i32::MIN` = `None`; else `Some(header.base_block_time + delta)` (±68 years, signed for clock skew!) |
| `12` | `4` | 4 | `f0_len` | `u32`: exact Zstd Frame 0 byte length (`0` = **all-zero skipped-slot canary**; all 32 B MUST be zero!) |
| `16` | `4` | 4 | `f1_len` | `u32`: exact Zstd Frame 1 byte length |
| `20` | `4` | 4 | `f2_len` | `u32`: exact Zstd Frame 2 byte length |
| `24` | `4` | 4 | `f3_len` | `u32`: exact Zstd Frame 3 byte length (**eliminates forward scan & page-boundary 2nd R2 RTT!**) |
| `28` | `4` | 4 | `sig_count_and_flags` | `u32`: bits `0..24` = `signature_count` (`0..524,288` reader limit, `0..16.7M` wire width); bits `24..26` = `rewards_kind` (`0=None`, `1=Some([])`, `2=Some(rows in F2)`); bit `26` = `has_alpenglow_markers`; **bit `27` = `INCOMPLETE_METADATA`** (`I6`: set when any tx lacks metadata/CPI or on incomplete epochs such as 157; Frame-0 filters MUST NOT skip this row); bits `28..31` = zero |

> **Why `block_time_delta: i32` + explicit `f3_len: u32` beats `block_time: i64` + derived `f3_len`:**
> Storing raw `block_time: i64` wastes 4 bytes of identical high zeros on all 432,000 rows (`1.73 MiB/ep`) AND forces every R2 lookup to peek forward to the next non-zero row for `next_offset` — causing a **2nd sequential R2 RTT** on row `2,047` of every `64 KiB` Edge page and across multi-thousand-slot network halts. Using signed `i32` delta from `header.base_block_time` covers `±68 years` (vs `~2 day` epoch span, `>11,400×` margin, handles negative clock skew), frees 4 bytes inside the exact same `32 B` power-of-2 row, and makes **every single row 100% self-contained in 1 single O(1) read**!

---

### 4.2 `blocks.zstd` / `blocks-NNN.zstd` — Single-GET Block Store (R2 & NAS)

Tightly concatenated produced blocks only (0 skipped slots, 0 per-block wrappers). By default, epochs shard into **`< 4 GiB` (`<= 4,294,967,295 B = u32::MAX`) single-part objects** (`blocks-000.zstd`, `blocks-001.zstd`, …) with `FLAG_SHARDED_BLOCKS` (`1 << 7`) set in `BZSLOF3!`:
- Every shard is strictly `< 5 GiB` (Cloudflare R2's single-part PUT limit → **0 multipart parts** and faster R2 range reads).
- Inside each row's 42-bit `compressed_offset`, low 32 bits (`bytes[0..4]`) are the intra-shard `u32` offset and high 10 bits (`>> 32`) are `shard_id` (`0..1023`, covering `1,024 × 4 GiB = 4 TiB`/epoch with **zero row-size growth**).
- Shards roll over strictly on block boundaries (`cur_offset > 0 && cur_offset + block_span > shard_max_bytes`), are contiguous (`0, 1, …, shard_count - 1`), non-empty, mutually exclusive with monolithic `blocks.zstd`, and exact per-shard byte lengths are derived directly from `slot_offsets.bin` (0 extra header fields or R2 HEAD requests).
- Monolithic `blocks.zstd` (`FLAG_SHARDED_BLOCKS == 0`, `shard_count == 0`) remains supported via `--shard-max-bytes 0`.

```text
blocks.zstd / blocks-{shard_id:03}.zstd [row.byte_offset .. row.byte_offset + compressed_len]:
  ├── Frame 0 v4 (f0_len B, Zstd w/ content_size)  ← Directory, RLE sig counts, local-ID filters, mints
  ├── Frame 1    (f1_len B, Zstd w/ content_size)  ← Ledger (32-tx restarts, tx_flags, messages, Alpenglow consensus/markers)
  ├── Frame 2    (f2_len B, Zstd w/ content_size)  ← State (block_rewards, 1-B mask, ALT cache, SOL deltas, T3 token prediction)
  ├── Frame 3    (f3_len B, Zstd w/ content_size)  ← Execution Trace (inner_instructions + CompactLogStream)
  └── raw_sigs   (signature_count * 64 B, raw)     ← Uncompressed Ed25519 signatures in exact tx/signer order
```

**Why this exact ordering is optimal:**
- `[F0..F3]` (`frames_len = f0 + f1 + f2 + f3`) is a **valid contiguous RFC 8878 multi-frame Zstd stream** decodable in one call.
- Full `getBlock` = **1 single R2 Range GET** `[offset .. offset + compressed_len)`, zero-copy split at `frames_len`.
- `/block-lite` (`transactionDetails: "none"`) = **1 single R2 Range GET** `[offset .. offset + f0 + f1 (+ f2))`, downloading 0 signature bytes and 0 trace bytes.
- `/block-lite` (`full`/`signatures`) = **1 single R2 GET** when `f3_len <= 128 KiB`, or 2 parallel tiny ranges (`[F0..F2]` + `[raw_sigs]`) when Frame 3 is large.
- `SURGICAL_TX` (`getTransaction`) = O(1) `64 B` signature slice at `offset + frames_len + sig_start * 64` (or 1 single GET when whole block `<= 256 KiB`).
- No 64-byte padding between blocks: R2 Range GETs are byte-granular and compressed Zstd bytes are copied into Zstd's sliding window anyway; omitting padding saves `~13.8 MiB/ep` (`~15 GiB` across 1,114 epochs) and preserves strict contiguity (`row[i].end == row[i+1].offset`).

---

### 4.3 Frame 0 v5 (`BZV3 v5`, Current Default; v4 Retained for Read Compat)

Frame 0 v5 (`SLOT_INDEX_FLAG_FRAME0_V5 = 1 << 8`) extends v4 with three zero-overhead upgrades decided before bulk conversion:
1. **Self-verifying `slot: u64` LEB128 (`I1-lite`):** Immediately after `b"BZV3" + 5u8`, Frame 0 embeds its own `slot` and decoders verify `f0.slot == ctx.slot` (`BZSLOF3!` row slot), preventing silent cross-block swaps at 0% decode cost. *(Per-frame zstd checksums and `sig_hash_8b` are intentionally omitted to avoid the 10–20% permanent decode slowdown; archival integrity is sealed via PoH verification + full-epoch SHA-256 in `generation.json` + `I4` cross-file `build_id`/digests. `ruzstd` in Worker & WASM still verifies frame checksums whenever a frame carries one.)*
2. **Disjoint `reward_only_pubkey_ids` (`I8`):** Transaction-referenced pubkeys (`block_pubkey_ids`) stay separate from pubkeys referenced *only* by block rewards (`reward_only_pubkey_ids`), making account filters exact for transactions and allowing `rewards=false` requests on 1.3M-reward epoch-boundary blocks (epochs 500–700) to skip resolving >1M reward keys. Local IDs map deterministically as `1..=K_tx_id` (`block_pubkey_ids`), `..+K_tx_raw` (`block_pubkey_raws`), `..+K_rew_id` (`reward_only_pubkey_ids`), `..+K_rew_raw` (`reward_only_pubkey_raws`).
3. **100%-complete `block_mints` (`I6`):** Every token mint (including `Override` and `RawFallback` token-balance paths) is recorded in `block_mints` and independently cross-checked by `verify`.

```text
Fixed Prefix (v5):
  [0..4]  magic: [u8; 4] = b"BZV3"
  [4]     version: u8    = 5                    # (v4 omits `slot` and `reward_only_pubkey_ids`)
  [...]   slot: varint u64                      # LEB128; MUST equal BZSLOF3! row slot (`I1-lite`)
  [...]   tx_count: u32 LE                      # Fixed 4 B LE so /v3/header & RLE prealloc are O(1)

Variable Tables (Priority-Ordered, Strict Minimal LEB128):
  1. signature_counts RLE (FIRST — early-stop /v3/signatures & single-tx sig offset in ~30-150 B!):
       run_count: varint u32
       runs: [(run_len: varint u32 (>=1), sig_count: u8); run_count]   # sum(run_len) == tx_count

  2a. block_pubkey_ids (0%-FP tx account filter & 1-based local pubkey table 1..=K_tx):
       count: varint u32
       gaps: [varint u32; count]                # strictly ascending epoch registry.bin IDs

  2b. reward_only_pubkey_ids (v5 only; disjoint epoch registry IDs referenced ONLY by block rewards):
       count: varint u32
       gaps: [varint u32; count]                # strictly ascending, strictly disjoint from 2a

  3. block_program_lids (0%-FP invoked program filter — 1-based LOCAL IDs into block_pubkey_ids!):
       count: varint u32
       lid_gaps: [varint u32; count]            # strictly ascending 1..=K_tx local IDs

  4. block_blockhash_ids (O(1) tx recent_blockhash resolver set):
       count: varint u32
       deltas: [zigzag varint i64; count]       # strictly ascending epoch blockhash IDs

  5. block_vote_refs (bit-packed gap + 2-bit presence_mask — 1 B per consecutive vote ref!):
       count: varint u32
       packed: [varint u32; count]              # (gap << 2) | presence_mask (mask in {1,2,3})

  6. block_mints (100%-complete 0%-FP token mint filter & Frame 2 shared mint table):
       count: varint u32
       mints: [(mint_lid: varint u32, token_program_lid: varint u32, decimals: u8); count]
```

#### Measured Mainnet Frame 0 v3 → v4 Gains (4,006 Sampled Blocks Across `ep100, 500, 800, 1100`)

| Epoch | `block_program` Raw (Epoch → Local IDs) | `block_mints` Raw (v3 → v4) | Total Frame 0 Raw | Total Frame 0 Zstd-3 |
| :---: | :---: | :---: | :---: | :---: |
| **`ep100`** | `-0.2%` | `0.0%` (no SPL tokens) | **`-5.69%`** | **`-16.15%`** |
| **`ep500`** | **`-12.2%`** | **`-21.5%`** | **`-1.25%`** | **`-4.46%`** |
| **`ep800`** | **`-24.3%`** | **`-20.5%`** | **`-2.70%`** | **`-1.97%`** *(2× vs epoch-ID v4!)* |
| **`ep1100`** | **`-24.1%`** | **`-20.4%`** | **`-4.74%`** | **`-3.52%`** *(2.2× vs epoch-ID v4!)* |

*(Bit-packing `block_vote_refs` as `(gap << 2) | mask` cuts vote_ref bytes an additional `-50%` raw on `ep500`/`ep800`.)*

---

### 4.4 `frame0.zstd` — `BZF003` (`bz-2` Resolver-Only Projection of `blocks.zstd`)

Replaces both `frame0.index` (`BZF001`) and `BZF002` (`16 B/row`) with a **cacheline-aligned `64 B` header + `8 B/block` offset array + verbatim Frame 0 v4 Zstd frames**:

| Region | Offset | Size | Alignment | Contents |
| :--- | ---: | ---: | :---: | :--- |
| **Fixed Header** | `0` | `64 B` | 64 | `[0..8] b"BZF003\0\0"`, `[8..10] ver=3u16`, `[10..12] hdr_len=64u16`, `[12..14] flags=0u16`, `[14..16] res=0u16`, `[16..20] epoch: u32`, `[20..24] row_count: u32`, `[24..32] data_bytes: u64`, **`[32..48] build_id: [u8; 16]` (`I4`)**, `[48..64] reserved zero` |
| **Fixed Offset Table** | `64` | `(row_count + 1) × 8 B` | 64 / 8 | `f0_offsets: [u64; row_count + 1]` (~`3.3 MiB/ep`; absolute file offsets starting at `64 + (row_count + 1) * 8`, final sentinel `== file_len`). Reading 16 B at `64 + block_id * 8` yields `[off, next_off)` (`next_off - off == slot_offsets.f0_len`)! |
| **Variable Payloads** | `64 + (row_count + 1) × 8` | `data_bytes` | — | Concatenated verbatim Frame 0 v4 Zstd frames (`0` recompression from `blocks.zstd`!). |

**Why `bz-2` shares `slot_offsets.bin` instead of inventing a separate "light" slot_offsets file:**
`bz-2`'s primary job on `GET /v1/block/{slot}` is returning the exact R2 `blocks.zstd` byte coordinates (`compressed_offset`, `f0_len..f3_len`, `signature_count`, `block_time`, `rewards_kind`) inside `BZV3RES1` + `LocatorV1` so the Worker can issue 1 R2 GET. Therefore `bz-2` needs **100% of the fields** in `slot_offsets.bin` (`13.18 MiB/ep`) — sharing the exact same `slot_offsets.bin` guarantees zero schema drift, while `frame0.zstd` (`BZF003`) is the exact lightweight projection of `blocks.zstd`!

---

### 4.5 `vote_hash_registry.bin` — `BZVHR002` (Cacheline-Aligned Adaptive Stride)

Audit of `1,685,556` real mainnet blocks (`ep100, 500, 800, 1100`) uncovered two massive wins over V2's unaligned headerless `65 B/row` file:
1. **`0` present hashes are `[0; 32]` and `0` absent hashes are non-zero** → the `1 B` `presence_flags` that misaligned every row to `65 B` (causing 2 cacheline loads per lookup!) is **100% redundant**.
2. **Three real mainnet regimes exist:**
   - **Empty (`ep100`: `0/402,076`, `ep1100`: `0/431,888`):** `vote_hash_row_len = 0` in `slot_offsets.bin` → **file omitted completely (`0 B`, saves `25–27 MiB/ep` of pure zeros!)**.
   - **Bank-hash only (`ep500`: `421,304` `bank_hash`, `0` `block_id_hash`):** `row_len = 32` → **`12.86 MiB` (`-50.8%`), 2 rows per 64 B cacheline, 2,048 rows per 64 KiB Edge page!**
   - **Dual-hash (`ep800`: `430,280` both):** `row_len = 64` → **`26.26 MiB`, 1 exact 64 B CPU cacheline per block (`offset = 64 + (block_id << 6)`), ZERO cacheline splits!**

| Offset | Size | Alignment | Field | Semantics |
| ---: | ---: | :---: | :--- | :--- |
| `0` | `8` | 8 | `magic` | `b"BZVHR002"` |
| `8` | `2` | 2 | `version` | `2u16` |
| `10` | `2` | 2 | `header_len` | `64u16` |
| `12` | `2` | 2 | `row_len` | `32u16` (`bank_hash` only) or `64u16` (`[bank_hash, block_id_hash]`) |
| `14` | `2` | 2 | `flags` | `0u16` (reserved zero) |
| `16` | `4` | 4 | `epoch` | `u32` |
| `20` | `4` | 4 | `block_count` | `u32` |
| `24` | `16` | 8 | `build_id` | `[u8; 16]` (`I4` conversion ID matching `slot_offsets.bin`; all-zero in pre-`I4` epochs) |
| `40` | `24` | 8 | `reserved` | `[0u8; 24]` |
| `64` | `block_count × row_len` | 64 | `rows` | `[u8; 32]` (`bank_hash`) or `[[u8; 32]; 2]` (`[bank_hash, block_id_hash]`); `[0; 32]` = `None` |

---

### 4.6 `blockhash_registry.bin` (`BZBHR001`) & `registry.bin` — Already Optimal

- **`blockhash_registry.bin` (`BZBHR001`):** `32 B` header (`magic`, `ver=1`, `tail_count`, `flags`, `epoch`, `prev_last_slot`) + `(tail_count + block_count) × 32 B` hashes. Every hash is 32-byte aligned, zero duplicate boundary hash, 1-GET contiguous `[-151..=0]` lookback window across epoch boundaries (empirically verified: **`0 / 148,586`** tx blockhashes fall outside `[0..=150]` across `ep100/500/800/1100`). Mirroring `tail_count` + `BOUNDARY_ID_ZERO` in `BZSLOF3!` eliminates even the initial 32 B header RTT on cold Workers.
- **`registry.bin`:** Raw `N × 32 B` pubkeys (`first-seen` seeded with `Top-65,536` / `2 MiB` from `prev_epoch/registry_counts.bin`). **Deterministic seed rule (`I5`):** sort `prev_epoch` keys strictly by **`(count DESC, pubkey_bytes ASC)`** so V2 and V3 seed sources yield bit-identical IDs. 32-byte aligned (`(id - 1) << 5`), zero header overhead (`registry_pubkey_count` lives in `BZSLOF3!`).
- **`registry.mphf` (Compact v3, `O8`):** `5.3 B/key` (`4 B` epoch ID + `1 B` fingerprint tag + `0.3 B` hash function, `-57%` vs v2 `12.3 B/key`, shrinking all-epoch MPHFs from ~`299 GiB` → ~`129 GiB`). Every lookup verifies the full 32-byte pubkey against `registry.bin` (0% FP/FN).

---

## 5. `BZV3 v5` Frame 1, Frame 2, and Frame 3 Optimizations (`O1` + `O3` + `I3`)

Full mainnet review across 529 random blocks of 18 epochs (`100..1100`) proved that lossless prediction and embedded key patching across Frames 1–3 cut the four compressed frames an **additional `-16%` to `-21%`** from epoch 800 onward (`-13%` / **`~4.9 TiB`** across all 1,114 epochs, on top of v4):

| Frame | `BZV3 v5` Codec Rule | Lossless Invariant / Gain |
| :---: | :--- | :--- |
| **Frame 1 v5** (`Ledger`, `O3`) | Removes unused 32-tx `row_restarts` table (`-0.2%` to `-2%` of Frame 1). | Single-pass sequential decode; `tx_flags` + self-delimiting `message_bytes` + consensus tail unchanged. |
| **Frame 2 v5** (`State`, `O1` + `I3`) | 1. Predicts `fee`, `compute_units_consumed`, and `cost_units` from Frame 1 (`ComputeBudget` + sig count); encodes only non-predicted deltas.<br>2. Elides the last SOL balance change via zero-sum ($\sum \Delta \text{lamports} + \text{fee} = 0$) and zero-sum token balance deltas (`-2.9%` to `-10.1%` of Frame 2).<br>3. `CompactReward` supports `commission_bps: Option<u16>` via Option tag `2` (bps only) / `3` (both) for mainnet epochs `>= 1003` (`I3`).<br>4. Streaming `V3RewardsStream` decodes one `CompactReward` at a time (`0 B` `Vec` peak on 1.3M-reward epoch-boundary blocks, `I8`). | 100% lossless round-trip verified on 529/529 real mainnet blocks + synthetic `commission_bps` fixtures. |
| **Frame 3 v5** (`Trace`, `O1`) | 1. Replaces 32-byte transaction account keys inside CPI `ix.data` and `CompactLogStream.data.bytes` with 2-byte `(gap, acct_idx)` patches using **only** the transaction's own account list (`-8.8%` to `-27.8%` of Frame 3; zero extra key lookups!).<br>2. Predicts `Invoke`, `Consumed`, `Success`, `Failure`, `FailureCustomProgramError`, and `Return` log program IDs & CU budgets from call-stack order (`-8.2%` to `-9.2%` additional on Frame 3). | Exact bit-for-bit reconstruction with explicit lossless fallback flags when a prediction misses. |

### `O4` Wire Format for `GET /block/:slot.bin` (`BlockzillaGetBlockBlobEncoding::V3StoredFrames`)
Instead of decoding Frames 1..3 and re-serializing uncompressed Wincode on the Worker (`2.3–2.5×` wire bloat and Cloudflare 1102 OOM on 600k–1.3M-reward epoch-boundary blocks), Definitive V3 emits **`BlockzillaGetBlockBlobEncoding::V3StoredFrames` (tag `2`)**: a fixed **72-byte `BZV3FRM1` header** (`magic`, `slot`, `parent_slot`, `blockhash_id`, `previous_blockhash_id`, `block_time`, `block_height`, `reward_count`, `[f0..f3]` compressed lengths, `flags`) immediately followed by the verbatim stored compressed `[F0][F1][F2][F3]` zstd frames. The Worker decodes ONLY Frame 0 (`~3 KB`), while `@blockzilla/get-block-client` WASM decodes selective frames directly.

### Historical Data Repairs & Documented V2 Gaps (`I3`)
- **CAR Repair Overlay (`BZCARR01`, `extract-car-repairs`):** Streams Old Faithful CAR files during conversion with three modes (`--mode rewards-bps | logs | all`):
  - **Recommended bulk-conversion plan:** Run `--mode rewards-bps` on **epochs `1003..=1030` only** (scans only the first ~300–380 reward blocks per epoch to recover `commission_bps`). Skip CAR log re-reading for bulk conversion — pre-replay epochs preserve V2's log strings verbatim (accepting the `0.017%` trailing log whitespace lost by the pre-`fa756abec` parser until replay is ready).
- **Seven Missing-Log Epochs (`150, 151, 152, 154, 155, 157, 289`):** When merging a `BZRMO001` replay overlay (`--replay-metadata-overlay`), empty log lists on these 7 epochs (and empty CPI lists on `157`) are treated as absent so replayed data populates them; un-replayed blocks set `BZSLOF3!` row bit `27` (`INCOMPLETE_METADATA`).

### Documented `getBlock` REST / JSON-RPC Behavior Differences (`I11`)
The edge Worker's `getBlock` route intentionally differs from vanilla Solana RPC in four ways to preserve zero-copy cache streaming and compact responses:
1. Omitting `encoding` defaults to `"base64"` (JSON-RPC `getBlock` currently supports `encoding: "base64"` only).
2. `maxSupportedTransactionVersion` is validated (`0 | 1 | 2`) at request parsing, while the cached `/v1/block/:slot.json` payload serves all transaction versions in a single cache variant.
3. Skipped slots return `{"jsonrpc":"2.0","result":null,"id":...}` rather than Solana JSON-RPC error `-32007`/`-32009`.
4. `numRewardPartitions: null` is always emitted when reward partition count is absent.

---

## 6. Summary of End-to-End Wins (V2 → Early V3 → Definitive V3)

| Metric | Compact V2 | Early V3 (`BZSLOF2!`) | **Definitive V3 (`BZSLOF3!`)** |
| :--- | :---: | :---: | :---: |
| **R2 data files per epoch** | 8–10 | 6 | **4–5** (`blocks-000.zstd ..` `≤ 4 GiB` 0-part shards, `slot_offsets.bin`, `registry.bin`, `blockhash_registry.bin`, optional `vote_hash_registry.bin`) |
| **Cold `getBlock` / `SURGICAL_TX` R2 GETs (w/ `bz-2`)** | 2 (`blocks` + `sigs`) | 2 (`blocks` + `sigs`) | **1 single 0-part R2 GET** (`blocks-NNN.zstd` with trailing `raw_sigs`!) |
| **Cold `slot_offsets.bin` size** | `52.73 MiB` (`128 B/slot`) | `19.78 MiB` (`48 B/slot`, split rows) | **`13.18 MiB`** (`32 B/slot`, **0 split rows**, 2/cacheline, 2,048/64 KiB page) |
| **Cold R2 `slot_offsets` forward-scan RTTs** | 0 | 0 | **0** (explicit `f3_len` via signed `i32` `block_time_delta`!) |
| **Cold R2 `BZBHR001`/`BZVHR002` header probe RTTs** | 2 | 2 | **0** (geometry mirrored in `BZSLOF3!` header!) |
| **`vote_hash_registry.bin` alignment & size** | `65 B/row` (2 cachelines/lookup, `26.8 MiB`) | `65 B/row` (`26.8 MiB`) | **0 B** (`ep100/1100`), **`32 B/row`** (`12.9 MiB` `ep500`), **`64 B/row`** (1 cacheline/lookup `ep800`) |
| **`bz-2` `frame0.zstd` index overhead** | `6.9 MiB` (`16 B/row`, 2 files) | `6.9 MiB` (`16 B/row`, 1 file) | **`3.3 MiB`** (`8 B/row`, cacheline-aligned `BZF003`, `-2%` to `-16%` smaller F0 v4 payloads) |
| **Alpenglow readiness** | 432k slots max | 432k slots max | **`4.19M` slots/epoch**, **`4 TiB`/epoch**, explicit `first_slot`, `has_alpenglow_markers` bit |

---

## 7. Production Verification, 0-Part `4 GiB` Sharding Physics & Live Benchmarks

### 7.1 Cloudflare R2 Multipart Part-Count Latency Physics

Live range-read profiling on Cloudflare R2 (`WEUR`, bucket `blockzilla-sample`) revealed that R2 range-read latency scales linearly with the number of multipart upload parts (`~85 ms + 0.18 ms × part_count`):
- Monolithic `ep800` uploaded in `32 MiB` parts (`3,186` parts): **`661–944 ms`** per single range GET.
- `ep1100` repacked to `1.94 GiB` parts (`22` parts): **`85–127 ms`**.
- **0-part single-PUT `≤ 4 GiB` (`u32::MAX = 4,294,967,295 B`) shards** (`FLAG_SHARDED_BLOCKS`, pure 32-char MD5 ETags, strictly below R2's `5 GiB` single-PUT limit): **`46–105 ms`** across all 4 epochs — doubling cold RPS (`+79%` to `+120%`) and cutting cold `p50` by `-32%` to `-46%`, with zero per-row storage overhead (`low 32 bits = shard_offset`, `high 10 bits = shard_id`).

### 7.2 Live Migrated Epochs & Parity Verification (`blockzilla-sample` + `bz-2`)

| Epoch | Total Size | Block Shards (`≤ 4 GiB`, 0-part) | `vote_hash_registry.bin` (`BZVHR002`) | Parity vs V2 (`r2.blockzilla.dev`) |
| :---: | ---: | :---: | :--- | :---: |
| **`100`** | `7.52 GB` | `2` (`blocks-000 .. 001.zstd`) | **Omitted (`0 B`)** | 100% SHA-256 match (incl. shard boundary) |
| **`500`** | `79.35 GB` | `19` (`blocks-000 .. 018.zstd`) | `32 B/row` (`12.9 MiB`) | 100% SHA-256 match (all 18 boundaries) |
| **`800`** | `106.88 GB` | `25` (`blocks-000 .. 024.zstd`) | `64 B/row` (`26.3 MiB`) | 100% SHA-256 match (all 24 boundaries) |
| **`1100`** | `45.45 GB` | `11` (`blocks-000 .. 010.zstd`) | **Omitted (`0 B`)** | 100% SHA-256 match (all 10 boundaries) |

Verified **0 split blocks/frames** across all 53 shard boundaries and **100% byte-for-byte SHA-256 parity** against V2 on `/block/{slot}.json`, `/block-lite/{slot}.json`, `/v1/tx/{slot}/0.json`, `/v3/signatures/{slot}`, and `/block/{slot}.bin`.

### 7.3 Serving-Path & SIMD Optimizations (`v3.blockzilla.dev` + `bz-2`)

- **Contiguous 1-GET `SURGICAL_TX`:** Merges `[frames_only_len]` + optimistic inline signatures (`<= 1,408 B` for `tx_index <= 8`) into **1 single R2 GET** (`-50%` R2 Class B reads, `-41%` `c=1` p50, `-52%` `c=1` p95, `-37%` `c=8` p99).
- **`bz-2` In-Cgroup Page-Cache Pre-Warm (`--prewarm-mmap` + `MemoryLow=8G` + `--max-concurrent 1024`):** Faults all `4.90 GiB` of `mmap`ped registries & `frame0.zstd` via `2 MiB` windowed `MADV_WILLNEED` + 4 KiB page touch inside the long-lived resolver cgroup so Linux never reclaims them under validator I/O. Drops `bz-2` server-side `resolve_us` on `ep800` from `14.55 ms` p50 / `64.45 ms` max → **`0.30 ms` p50 / `0.54 ms` max** (`48×` faster p50, `119×` faster max).
- **Workers WASM Macrotask Event-Loop Yielding:** Yields one `setTimeout(resolve, 0)` turn every `512 KiB` (`4 × 128 KiB` chunks) with `mpsc::channel(2)` so large `2–7 MB` block renders never block co-resident R2/`bz-2` I/O completions (`c=8` `block-lite` `p90` `-50%`, `block.json` `p99` `-23%`).
- **SIMD Acceleration:**
  - `bz-2` (`AMD EPYC 9555P`, `-C target-cpu=native`): 32-byte aligned AVX2 `registry.bin` pubkey gather (`gather_fixed_32_from_slice` + `PREFETCH_DIST = 16`, `11,293` AVX2 YMM ops) + hardware SHA-NI (`1,088` `sha256rnds2` ops).
  - Worker (`wasm32` `+simd128,+relaxed-simd`): 16B `simd128` (and 32B AVX2 / 16B NEON) JSON string escape scanner (`find_next_json_escape`), `simd128` Base64 (`fast_base64`), `five8` Base58, and native `node:zlib` SIMD Zstd.

### 7.4 Live Cold Benchmarks (`https://v3.blockzilla.dev`, 0 Errors / 0 403s across 328,570 Requests)

| Endpoint | Concurrency | Sustained RPS (Peak) | `p50` | `p95` | `p99` | Throughput / Notes |
|---|---:|---:|---:|---:|---:|---|
| `/v3/frame0/{slot}` | `c=256 / 64` | **`10,836`** (`11,456`) | `21.2 ms` | `32.7 ms` | **`56.9 ms`** | Zero-R2 (`bz-2` `BZF003` mmap) |
| `/v3/frame0/{slot}` | `c=512 / 128` | **`22,164`** (`23,725`) | `20.3 ms` | `30.1 ms` | **`65.1 ms`** | Zero-R2 |
| `/v3/frame0/{slot}` | `c=1024 / 256` | **`42,858`** (`47,168`) | `20.4 ms` | `30.1 ms` | **`65.4 ms`** | `max = 299.8 ms` (`100k/100k` 200s) |
| `/v3/signatures/{slot}` | `c=256 / 64` | **`2,296`** (`2,498`) | `103.9 ms` | `175.0 ms` | **`296.8 ms`** | `2.00 Gbps`, 1 R2 GET |
| `/v1/tx/{slot}/0.json` (`SURGICAL_TX`) | `c=1` / `c=8` / `c=256` | `1,817` (`2,032`) @ `c=256` | `77 / 94 / 128 ms` | `116 / 187 / 221 ms` | `199 / 251 / 330 ms` | 1 single contiguous R2 GET |
| `/block/{slot}.bin` | `c=128 / 32` | **`743`** (`833`) | `151.2 ms` | `297.7 ms` | `414.6 ms` | `3.72 Gbps`, 1 R2 GET (`c=1` p99 `287 ms`) |
| `/block-lite/{slot}.json` | `c=8` / `c=128` | `595` (`667`) @ `c=128` | `107 / 182 ms` | `224 / 394 ms` | `426 / 522 ms` | `7.49 Gbps`, 1 R2 GET |
| `/block/{slot}.json` | `c=64 / 32` | **`359.5`** (`419.1`) | `139.8 ms` | `387.5 ms` | `603.4 ms` | **`8.61 Gbps`** (`847 MB/s`), 1 R2 GET |
| `/block/{slot}.json` (CF Edge HIT) | `c=128 / 32` | **`2,811`** (`3,061`) | `36.4 ms` | `97.1 ms` | `233.2 ms` | **`57.80 Gbps`** (`6.31 GB/s`) |
