# Canonical Compact V3 Archive Specification

> **Status:** Executable format & migration runbook (`docs/canonical-archive-v3-spec.md`, updated `2026-12-23`).
> **Authoritative Binary Layout:** Definitive Lean V3 (`BZSLOF3! v4` `40 B` rows + `blocks-NNN.zstd` 4 GiB shards with inline signatures + **`BZV3 v6`** `[F0 v6][F1a SoA][F2 flipped][F1b][F3][main_raw_sigs][C]` with Dedicated Consensus Frame `C` `[C_zstd][raw_vote_sigs]` + `BZF003` + `BZBHR001` + `BZVHR002` + `registry.mphf` v3 + `generation.json` `schema_version = 3`, `encoder_rules = "v6-f1a-soa-f2-order-frame-c"`) is specified byte-for-byte in [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md). Sections 2.2, 2.3, and 2.3.1 below document the superseded **Early V3** transitional layout only; all new conversions emit Definitive V3 (`BZSLOF3! v4` + `BZV3 v6`) into a **separate directory** (never overwriting V2 epoch folders in-place until every consumer, including `tx-resolver`/`getTransaction`, reads Definitive V3 — `I8`).
> **Safety Boundary:** Do **NOT** overwrite live V2 epochs in place; publish Definitive V3 into a separate V3 prefix/directory and keep V2 until all downstream readers migrate.

---

## 1. Purpose: Eliminating All 9 Historical Compact V2 Drifts

Nine distinct wire-format, schema, sidecar, and storage drifts accumulated across the historical Compact V2 epochs over time. Canonical Compact V3 preserves the proven hot-block directory layout and stable filenames while bumping every binary version/magic/header so that V3 generations are **100% self-describing, fail-closed, and unambiguous without probing or Ed25519 signature oracles**.

| # | Historical Compact V2 Drift | Canonical Compact V3 Elimination |
| --- | --- | --- |
| 1 | **`VoteTowerSync` / `VoteTowerSyncSwitch` erased wire form:** Archivers parsed both canonical compact and historical bincode layouts into the same `VoteTowerSync*` enum variants, forcing consumers to run `2^k` Ed25519 signature oracle checks (`epochs 749..=1064`, ~120B txs). | Archivers stop calling `try_parse_historical_tower_sync_instruction_data` and preserve any non-canonical historical bytes as `UnknownVote(raw_bytes)`. V3 `VoteTowerSync*` is **strictly canonical** (`VoteTowerCanonical`), allowing `SignedMessageStreamMode::CanonicalTowerSync` and `get-block` to skip Ed25519 oracle checks entirely. |
| 2 | **Message instruction enum order (`May24PreUnknownFallbacks` vs `Current`/`Post`) + marker name drift:** Adding `UnknownSystem`/`UnknownVote` shifted enum tags without bumping version; two conflicting marker filenames existed (`archive-v2-message-schema-post-unknown-fallbacks-v1.marker` vs `archive-v2-message-schema-current-v1.marker`), and an epoch could have no marker at all. | Single unified `Current`/`Post` instruction-data enum order (`Raw=0`, `UnknownSystem=1`, `UnknownVote=2`, `ComputeBudget=3`, `System=4`, `VoteCompact*=5..6`, `VoteTowerSync*=7..8`), supporting `Legacy=0`, `V0=1`, `V1=2`. Zero `.marker` files are permitted in V3. |
| 3 | **Metadata error grammar (`LegacyRawError` vs `CurrentTypedError`):** `CompactMetaV1.err` changed from `Option<Vec<u8>>` to `Option<CompactTransactionError>` with identical `None` bytes. | Strictly `CurrentTypedError` (`Option<CompactTransactionError>`) everywhere; zero `ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK` records permitted. |
| 4 | **Four unversioned `ArchiveV2HotBlockBlob` outer layouts:** `Current` (with consensus tail), `LegacyPlain`, `LegacyShredding`, and `LegacyRewardsVec`. | Single canonical **`BZV3 v6`** block layout (`[F0 v6][F1a SoA][F2 flipped][F1b][F3][main_raw_sigs][C]`, [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §5) with Dedicated Consensus Frame `C` (`[C_zstd][raw_vote_sigs]`) carrying Alpenglow consensus metadata FIRST and TowerBFT Vote Lane SECOND, plus canonical empty-frame elision (`0 B` whenever a frame is empty). |
| 5 | **Headerless `poh.wincode` (3 profiles) & `shredding.wincode` (missing on `1050..=1091`):** `Current`, `CurrentAllZeroDerived`, and `LegacyNoSignatureCount` had no file header, requiring full-epoch sniffing; 42 epochs lacked PoH & shredding entirely. | Self-describing `BZPOH001` 40-byte header with exact verified `signature_count` per entry, `BZSHR001` 32-byte header, and Old Faithful CAR backfill for `1050..=1091`. |
| 6 | **Non-minimal / padded LEB128 integers:** `HistoricalSourceLeb128` tolerated padded varints in V2 sources. | Strict minimal `Leb128` (`WincodeLeb128Config`) enforced across all V3 hot blocks, `archive-v2-meta.wincode`, `poh.wincode`, `shredding.wincode`, and `BZRMO001` overlays. |
| 7 | **Ambiguous headerless `prev_blockhash_tail.bin` (`40 B` vs `32 B`) & dual `blockhash_registry.bin` convention (`blocks` vs `blocks + 1`):** Multiples of 160 B collided; most epochs used `diff=0` and a few used `diff=1`; duplicate boundary hash required two files. | Unified self-describing 32-byte-aligned **`BZBHR001`** `blockhash_registry.bin` (`32 B` header + `tail_count` previous-epoch hashes + `block_count` current-epoch hashes; **eliminates `prev_blockhash_tail.bin` completely** and zero duplicate boundary hash). `FLAG_BOUNDARY_ID_ZERO` maps `id < 0` to `tail[tail_count + id]`, `id = 0` to `tail[tail_count - 1]` (`genesis_hash` for `epoch == 0`, final hash of `epoch - 1` for `epoch >= 1`), and `id = 1..=block_count` to current-epoch blocks. |
| 8 | **Epoch-0 Genesis discriminant `4` hack & missing `epoch-0/genesis.bin`:** A historical `epoch-0/archive-v2-meta.wincode` used Genesis tag `4`, and its directory omitted `genesis.bin`. | Canonical Genesis enum tag `1` (`ArchiveV2HotMetaRecord::Genesis`) and mandatory `genesis.bin` in `epoch-0` (forbidden in `epoch >= 1`). |
| 9 | **Storage, registry, compression & metadata completeness fragmentation:** `first-seen` vs `usage-sorted` registry order, zstd level `1` (`0..=1091`) vs `3` (`1092..=1113`), different file sets per epoch, no manifests, missing `blockhash_index_v3.bin`/`block-time-gaps.bin`/`skipped_slots.bin`, and early-epoch missing tx metadata/CPI/logs. | Self-describing `first-seen` (canonical default, seeded with `Top-65,536` / `2 MiB` hot prefix from `prev_epoch/registry_counts.bin` sorted by `(count DESC, pubkey_bytes ASC)`) or `usage-sorted` registry, verified `registry.mphf` v3, uniform zstd level **`6`** (canonical default; `3` and `-1` also valid), Definitive V3 epoch layout (§2.1, `generation.json` `schema_version = 3` or deferred via `--defer-manifest` + `seal`), `0444`/`0555` perms when sealed, and optional `zilla-runtime` replay metadata overlay (`BZRMO001`) with explicit tx provenance flags (`bits 11..=14`). |

---

## 2. Exact Canonical Compact V3 Wire & Directory Contract

Canonical Compact V3 keeps the established directory filenames so deployment routing remains clean, while upgrading binary headers/versions so no V2 reader can accidentally misinterpret V3 data and no V3 reader will accept un-migrated V2 data.

### 2.1 Definitive V3 Directory Entries (`BZSLOF3! v4` + `BZV3 v6` — Authoritative)

Every Definitive V3 epoch directory contains **zero `.marker` files**, **zero lock/temp/backup files**, and **exact POSIX modes** (`0444` on all regular files, `0555` on the epoch directory when sealed). See [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §2 & §4 for exact byte offsets and `I4` cross-file `build_id` bindings.

| File | Required | Format / Header |
| --- | --- | --- |
| `blocks-000.zstd ..` *(or `blocks.zstd`)* | Always | Dictionary-free zstd level **`6`** (archival default; only `-1`, `3`, and `6` permitted), **`BZV3 v6` 1-RTT prefix span** (`[F0 v6][F1a SoA][F2 flipped][F1b][F3][main_raw_sigs][C]`, where `C = [C_zstd][raw_vote_sigs]`, canonical empty-frame elision). Default `≤ 4 GiB` (`u32::MAX`) single-part shards (`shard_count > 0`). |
| `slot_offsets.bin` | Always | `BZSLOF3! v4` (`128 B` header with `version = 4`, `row_len = 40`, `block_version = 6` at byte `118`, `stored_frames_mask = 0x7F` at byte `119`, `I4` `build_id` & 3× 8 B registry SHA-256 prefixes + `slot_count × 40 B` dense rows with per-frame `f0/f1a/f2/f1b/f3/c` lengths, `main_sig_units`, `HAS_VOTE_LANE` bit 26, `HAS_CONSENSUS_META` bit 27, `INCOMPLETE_METADATA` bit 28, and `SLOT_PRODUCED` bit 31). |
| `registry.bin` | Always | `N × 32 B` pubkeys (`~150 MiB – 1.14 GiB`) in `first-seen` order seeded with `Top-65,536` (`2 MiB`) from `prev_epoch/registry_counts.bin`, sorted strictly by **`(count DESC, pubkey_bytes ASC)`** (`I5`). |
| `registry_counts.bin` | NAS archival | `N` minimal LEB128 `u32` eligible reference counts in 1-to-1 order with `registry.bin` (seeds next epoch's Top-65,536 prefix). |
| `registry.mphf` | R2, `bz-2` & NAS | Compact MPHF **v3** (`1 B` fingerprint tag, `~5.3 B/key`, `O8`), always verified against full 32-byte key in `registry.bin`. |
| `blockhash_registry.bin` | Always | Self-describing 32-byte-aligned `BZBHR001` merged registry (`32 B` header + `(tail_count + block_count) × 32 B`, `FLAG_BOUNDARY_ID_ZERO`). |
| `vote_hash_registry.bin` | Conditional | `BZVHR002` (`64 B` header w/ `I4` `build_id` + `block_count × {32,64} B`), populated strictly by **Vote-Lane** consensus votes (`G1`). **Omitted completely** when `vote_hash_row_len == 0` (fail-closed if any block references vote hashes when omitted, `I5`). |
| `frame0.zstd` | `bz-2` mirror (opt. R2/NAS) | `BZF003` (`64 B` header w/ `I4` `build_id` + `(block_count + 1) × 8 B` offsets + verbatim Frame 0 v6 Zstd payloads). |
| `poh.wincode` | NAS archival | 40-byte `BZPOH001` header (`version = 1`, `flags = 1 << 0`) + `block_count` strict-minimal-`Leb128` `WincodeArchiveV2PohRecord` frames. |
| `shredding.wincode` | NAS archival | 32-byte `BZSHR001` header (`version = 1`, `flags = 0`) + `block_count` strict-minimal-`Leb128` `WincodeArchiveV2ShreddingRecord` frames. |
| `genesis.bin` | `epoch == 0` only | Raw `genesis.bin` bytes (`forbidden` for `epoch >= 1`). |
| `car-slot-meta.v1.bin` | Optional | `BZCSM001` v1 exact CAR `SlotMeta` sidecar (preserved if present in source). |
| `generation.json` | Sealed epochs | `schema_version = 3` JSON manifest binding every file by `size` + `sha256`, `generation_digest`, plus optional `I5`/`N4` provenance (`source_v2_digest`, `seed` object, `converter_version` `0.3.0+<git_rev>[-dirty]`, `encoder_rules` `"v6-f1a-soa-f2-order-frame-c"`, `verify_stride`). See [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §4.7. |

*(Legacy Early-V3 transitional directories with `archive-v2-blocks.{zstd,index}`, `archive-v2-meta.wincode`, `signatures.bin`, and `archive-v2-generation.json` remain readable for backward compatibility only.)*

---

### 2.2 *(EARLY V3 ONLY — SUPERSEDED)* `archive-v2-meta.wincode` Version 3 Flags & Rules

> **Historical / Early-V3 Only (`R1`):** Definitive V3 eliminates `archive-v2-meta.wincode` and stores epoch metadata in `slot_offsets.bin` (`BZSLOF3!`). This section applies only to legacy transitional Early-V3 fixtures.

- `WINCODE_ARCHIVE_V3_VERSION: u16 = 3`
- `WINCODE_ARCHIVE_V3_HOT_BLOCK_VERSION: u16 = 3`
- `Header.version` **must equal `3`**.
- `Header.flags` **must** satisfy:
  - `(flags & WINCODE_ARCHIVE_V2_FLAG_LEB128) != 0` (`1 << 0`)
  - `(flags & !WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS) == 0` where `WINCODE_ARCHIVE_V3_KNOWN_META_FLAGS = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 5)`:
    - Bit 0 (`1 << 0`): `WINCODE_ARCHIVE_V2_FLAG_LEB128` (required)
    - Bit 1 (`1 << 1`): `NO_REGISTRY` (forbidden)
    - Bit 2 (`1 << 2`): `WINCODE_ARCHIVE_V2_FLAG_FIRST_SEEN_REGISTRY` (permitted; must match `manifest.registry_order == "first-seen"` in lockstep when `archive-v2-generation.json` is present)
    - Bit 3 (`1 << 3`): `ALL_PUBKEY_REF_COUNTS` (forbidden)
    - Bit 4 (`1 << 4`): `WINCODE_ARCHIVE_V3_FLAG_HAS_REPLAY_BACKFILLED_METADATA` (set iff any transaction carries replay provenance bits `11..=14`, or `replay_metadata_provenance` is present).
    - Bit 5 (`1 << 5`): `WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD` (required for the Canonical V3 re-archive; signals the self-contained 4-frame colocated `V3-LocalIdx v2` hot-block layout inside `archive-v2-blocks.zstd` — `Frame 0` filter/directory/mints + `Frame 1` Ledger + `Frame 2` State/Balances + `Frame 3` CPI+Logs; **zero extra sidecar files** — see §2.3.1).
- Every record in `archive-v2-meta.wincode` is framed and encoded with **strict minimal `Leb128`**.
- Epoch 0 `Genesis` uses canonical enum discriminant `1` (`ArchiveV2HotMetaRecord::Genesis`); the historical discriminant `4` is rejected.

---

### 2.3 *(EARLY V3 ONLY — SUPERSEDED)* `archive-v2-blocks.index` Version 2 & `archive-v2-blocks.zstd`

> **Historical / Early-V3 Only (`R1`):** Definitive V3 eliminates `archive-v2-blocks.index` and `archive-v2-blocks.zstd` in favor of `slot_offsets.bin` (`BZSLOF3!`, byte 75 `zstd_level ∈ {-1, 3, 6}`, default `6`) and `blocks-NNN.zstd`. Only the instruction-data enum tags (`0..=8`) and `tx_flags` bit meanings below carry forward into Definitive V3 (`BZV3 v5`).

- `archive-v2-blocks.index` uses the 36-byte `BZV2HIX1` header with:
  - `version: u16 = 2` (`ARCHIVE_V3_HOT_INDEX_VERSION`)
  - `reserved: u16 = 0`
  - `level: i32 = 3` (`ARCHIVE_V3_ZSTD_LEVEL`; default canonical archival level — see §2.3.1 for optional fast-decode `-1` profile)
  - `flags: u32 = ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD` (`1 << 2`; dictionary-free independent zstd frames carrying compact V3 hot-block payloads; `0` only for pre-§2.3.1 V3 fixtures)
- Index `version == 2` and `meta.wincode` `Header.version == 3` must match in lockstep (`(index_ver == 2) <=> (meta_ver == 3)`), and `ARCHIVE_V3_HOT_INDEX_FLAG_COMPACT_HOT_PAYLOAD` (`1 << 2`) must match `WINCODE_ARCHIVE_V3_FLAG_COMPACT_HOT_PAYLOAD` (`1 << 5`) in lockstep.
- Every block blob is serialized via `serialize_archive_v3_hot_block_blob` (strict minimal `Leb128`, **mandatory consensus tail** `(Option<[u8; 32]>, Vec<Vec<u8>>)` even when `(None, [])`, and §2.3.1 `ArchiveV3CompactHotBlockBlob` + `CompactMetaV3` when `COMPACT_HOT_PAYLOAD` is set), and validated via `deserialize_archive_v3_hot_block_blob*` (never falling back to `LegacyPlain`, `LegacyShredding`, `LegacyRewardsVec`, or `HistoricalSourceLeb128`).
- Every block header satisfies `header.blockhash_id == row.block_id + 1` and `header.previous_blockhash_id == row.block_id`.
- Every message uses `Current`/`Post` instruction-data variants (`Raw=0, UnknownSystem=1, UnknownVote=2, ComputeBudget=3, System=4, VoteCompactUpdateVoteState=5, VoteCompactUpdateVoteStateSwitch=6, VoteTowerSync=7, VoteTowerSyncSwitch=8`). Historical TowerSync payloads are stored verbatim in `UnknownVote(raw_bytes)`.

#### Transaction Row Flags (`ArchiveV2HotTxRow.flags`)

Bits `0..=10` keep their existing V2 meanings (`HAS_METADATA`..`HAS_COMPACT_VOTE_IX`), with `ARCHIVE_V2_TX_FLAG_METADATA_RAW_FALLBACK` (`1 << 3`) **forbidden** in Canonical V3.

Bits `11..=14` record deterministic replay-backfill provenance:

| Bit | Constant | Meaning |
| --- | --- | --- |
| `11` | `ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED` | Whole metadata envelope was absent in source (`HAS_METADATA == 0`) and backfilled by `zilla-runtime`. |
| `12` | `ARCHIVE_V3_TX_FLAG_INNER_IX_REPLAY_BACKFILLED` | `inner_instructions` was absent (`None`, or empty `Some([])` on epoch `157` and partial-gap epochs `148, 156, 158`) in source and backfilled by `zilla-runtime`. |
| `13` | `ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED` | `logs` was absent (`None`, or empty `Some([])` on epochs `150..=152, 154, 155, 157, 289` and partial-gap epochs `148, 156, 158`) in source and backfilled by `zilla-runtime`. |
| `14` | `ARCHIVE_V3_TX_FLAG_TOKEN_BALANCES_REPLAY_BACKFILLED` | `pre_token_balances`/`post_token_balances` were both empty in source and backfilled by `zilla-runtime`. |

**Invariants:**
- Any bit in `11..=14` requires `ARCHIVE_V2_TX_FLAG_HAS_METADATA` (`bit 0`) and the epoch header replay flag (`slot_offsets.bin` bit `6` `HAS_REPLAY_BACKFILLED_METADATA` in Definitive V3; `meta.wincode` bit `4` in Early V3).
- Any flag bit outside `0..=14` (`!ARCHIVE_V3_KNOWN_TX_FLAGS`) or forbidden raw fallback bits `2`/`3` are rejected.
- Source-recorded non-empty metadata fields (`err`, `fee`, `pre_balances`, `post_balances`, `loaded_*_addresses`, `return_data`, `compute_units_consumed`, `cost_units`, and non-empty `inner_instructions`/`logs`/token balances) are **never overwritten** by an overlay merge.

#### 2.3.1 *(EARLY V3 ONLY — SUPERSEDED)* Historical 4-Frame `v2`/`v3` Hot-Block Design Notes

> **Historical / Early-V3 Only (`R1`):** Definitive V3 (`BZV3 v5`) supersedes this transitional `v2`/`v3` layout by moving `alt_cache` + `loaded_addresses` into split Frame 1 (`F1a`/`F1b`), removing `row_restarts`, embedding `slot` + `frame1a_compressed_len` + `reward_only_pubkey_ids` in Frame 0 v5, adding v5 prediction/patching in Frames 2–3, replacing two-file `BZF001` with single-file `BZF003` `frame0.zstd`, and updating `BZV3RES1` (§6.6 of [`definitive-v3-file-format.md`](./definitive-v3-file-format.md)). Always implement readers against [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md).

> **Design Principle — Zero Extra Sidecars:** Live Cloudflare Worker + R2 profiling showed that cold `getBlock` latency is dominated by R2 range-read TTFB (`130–274 ms` per object, vs `1–6 ms` for Zstd decode). Canonical V3 keeps the **exact 15-file epoch directory** from §2.1 and adds **zero extra sidecar files**. Every block's metadata, exact address/program/mint filters, ledger transactions, state/balance changes, and execution traces live inside its **single contiguous byte span** `[row.offset .. row.offset + row.compressed_len]` in `archive-v2-blocks.zstd` as **4 standard RFC 8878 concatenated Zstd frames** (each with `content_size` header enabled, dictionary-free, strict minimal LEB128).

##### Physical 4-Frame Layout (1 Single R2 Range Read)

```text
archive-v2-blocks.zstd [row.offset .. row.offset + row.compressed_len]
  ├── Frame 0 (~3.6 KB,  2.1%): Directory, Exact Filters (Accounts / Programs / Mints) & Resolver IDs
  ├── Frame 1 (~66.9 KB, 38.6%): Slot 1 — Ledger (32-tx Delta Restarts, Flags, Messages, Consensus)
  ├── Frame 2 (~33.7 KB, 19.4%): Slot 2 — State & Balances (Block Rewards, Packed Meta, ALT/SOL/Token Deltas)
  └── Frame 3 (~73.3 KB, 42.3%): Slot 3 — Execution Trace (Inner Instructions + Unchanged CompactLogStream)
```

##### Measured Impact (10 Modern Mainnet Blocks, `epochs 700..=1100`, `18,894` Txs)

| Workload / Profile | Raw | Compressed | `ruzstd` Decode (10-block sum) |
| :--- | ---: | ---: | ---: |
| **V2 baseline (`zstd 3`)** | 9.79 MB | 2.12 MB | 37.87 ms |
| **4-Frame V3 Full `getBlock` (`zstd 3`, default)** | **7.07 MB (`-27.8%`)** | **1.73 MB (`-18.4%`, ~10.5 TB on 57 TB)** | **~27.5 ms (`-27%`)** |
| **4-Frame V3 Full `getBlock` (`zstd 6`, archival density)** | 7.07 MB (`-27.8%`) | **1.70 MB (`-20.0%`, ~11.4 TB on 57 TB)** | **~27.5 ms (`-27%`, same decode speed)** |
| **4-Frame V3 Full `getBlock` (`zstd -1`, fast-decode mirror)** | 7.07 MB (`-27.8%`) | **1.95 MB (`-8.2%` vs V2 L3)** | **~17.0 ms (`-55%`, 2.2×)** |
| **Frame 0 only** (exact account / program / mint filter or cold `.bin` `SlotReferences`) | 57.8 KB | 35.9 KB (`3.6 KB/blk`) | **0.51 ms (`74×` faster than V2)** |
| **Frame 0 + 1** (`Ledger` / tx-only) | 3.44 MB | 0.70 MB (**skips `60.2%` bytes**) | **11.58 ms (`-69.4%` vs V2)** |
| **Frame 0 + 1 + 2** (`Ledger + State`, skip CPI + Logs) | 3.96 MB | 1.04 MB (**skips `41.5%` bytes**) | **~15.5 ms (`-59%` vs V2)** |

---

##### Frame 0 — Directory, Exact Filters, Signature Counts & Block Mints (`ArchiveV3Frame0Header`, `version = 3`, ~3.5 KB zstd)

Frame 0 is strictly bounded in size on every block (block staking rewards are moved to Frame 2 so epoch-boundary blocks never bloat Frame 0). Frame 0 stores the block's exact sorted epoch `registry.bin` IDs (`block_pubkey_ids`, `1..=K_id`) followed by any sorted inline raw pubkeys (`block_pubkey_raws`, `K_id+1..=K_id+K_raw`), plus RLE-encoded per-transaction `signature_counts` (`version = 3`; decoders remain backward-compatible with `version = 2` frames where `signature_counts` are extracted from Frame 1).

**Unified Block-Local Pubkey Indexing (`V3-LocalIdx v2`):**
Inside Frame 0's `block_mints` and across ALL of Frames 1, 2, and 3 (`message_bytes`, `block_rewards`, `loaded_addresses`, token `owner`/overrides/fallbacks, `tx.rewards`, `return_data`, and `CompactLogStream`), every `CompactPubkey` is stored as a **1-based local index `CompactPubkey::Id(local_id)`** into Frame 0:
- `1..=K_id` resolves to `CompactPubkey::Id(block_pubkey_ids[local_id - 1])`
- `K_id+1..=K_id+K_raw` resolves to `CompactPubkey::Raw(block_pubkey_raws[local_id - 1 - K_id])`

This requires **zero extra permutation tables**, stores every raw pubkey (such as partitioned stake-reward accounts) **once** in Frame 0 instead of duplicating 32-byte keys in Frame 2 (`-18.5%` on stake-reward blocks), and completely insulates Frames 1–3 from epoch registry ID magnitude. Across all 9 full mainnet reference epochs (`0, 100, 300, 500, 700, 800, 900, 1000, 1100`, `401.5 GiB` V2), Zstd L6 `first-seen` matches `usage-sorted` within `+0.05%` (`-26.05%` vs `-26.09%`, projecting **`-27.7%` / `-14.55 TiB`** across all `1,114` epochs = `52.46 TiB → 37.91 TiB`), and seeding **`Top-65,536` (`2 MiB`)** from `prev_epoch/registry_counts.bin` actually beats both `seed=127` (`-189` to `-249 MB`/epoch) and `usage-sorted` (`-191 MB` on `epoch-700`) while lifting `2 MiB` resolver prefix cache hit rate to **`74–76%`**.

```text
ArchiveV3Frame0Header (strict minimal LEB128):
  magic: [u8; 4]                        # b"BZV3" (unambiguous V2 vs V3 auto-detection)
  version: u8                           # 3u8 (v2 V3-LocalIdx + RLE signature_counts; v2 accepted on read)
  slot: u64
  parent_slot: u64
  blockhash_id: u32                     # must equal row.block_id + 1
  previous_blockhash_id: u32            # must equal row.block_id
  block_time: Option<i64>
  block_height: Option<u64>
  reward_count: u32                     # exact len of Frame 2 block_rewards.decoded (0 if None)
  has_rewards_envelope: bool            # true iff Frame 2 block_rewards is Some(_)
  tx_count: u32
  slot_stored_lens: [u32; 3]            # exact compressed byte lengths of [Frame 1, Frame 2, Frame 3]

  # 1. Exact block-level account filter & unified 1-based local pubkey table (0% FP)
  block_pubkey_id_gaps: Vec<u32>        # strictly ascending registry.bin IDs (gap[0]=id[0], gap[k]=id[k]-id[k-1]); local IDs 1..=K_id
  block_pubkey_raws: Vec<[u8; 32]>      # strictly ascending inline raw pubkeys; local IDs K_id+1..=K_id+K_raw

  # 2. Exact invoked-program filter: top-level + CPI programs (~139 B zstd, 0% FP)
  block_program_id_gaps: Vec<u32>       # strictly ascending epoch registry.bin IDs invoked as program_id
  block_program_raws: Vec<[u8; 32]>     # strictly ascending inline invoked programs

  # 3. O(1) cold-Worker resolver sets (~40 B zstd total)
  block_blockhash_id_deltas: Vec<i32>   # strictly ascending epoch recent_blockhash IDs (delta[0]=id[0], delta[k]=id[k]-id[k-1])
  block_vote_refs: Vec<CompactVoteRef>  # strictly ascending (block_id_delta: u32, presence_mask: u8)
                                        #   presence_mask: bit 0 = bank_hash, bit 1 = block_id_hash (non-zero)

  # 4. Exact token-mint filter & shared mint metadata table (~300 B zstd, ~103 entries/block)
  block_mints: Vec<CompactBlockMint>    # { mint: CompactPubkey::Id(local_id), program_id: Option<CompactPubkey::Id(local_id)>, decimals: u8 }
                                        #   indexed by 0-based mint_idx in Frame 2 CompactTokenBalanceDeltaV3

  # 5. RLE per-transaction signature_counts (version == 3 only; measured +5.6 to +61.8 B/blk zstd-6 = +0.035–0.045% of blocks.zstd; sum(run_len) == tx_count)
  sig_rle_runs: Vec<(u32, u8)>          # (run_len >= 1 LEB128, sig_count u8)
```

**Frame 0 capabilities:**
- **Exact 3-axis filtering in `~0.05 ms/block` (0% FP):**
  - Account filter (`block_pubkey_id_gaps`): covers static keys, ALT loaded addresses, mints, owners, token programs, rewards, return data, and logs.
  - Program filter (`block_program_id_gaps`): distinguishes *invoked* programs (top-level + CPI) from passive account mentions (`~139 B/block`).
  - Token mint filter (`block_mints`): exact even when a tx changes a token balance without listing the mint in `account_keys`.
- **Self-contained 1-RTT resolver input (`frame0.zstd`, `BZF003`):**
  - Frame 0 stays **colocated at byte 0** of every block in R2 `blocks*.zstd` (keeping R2 single-Range-GET and self-contained).
  - For lightweight external resolver mirrors (`bz-2`) that do not mirror `blocks*.zstd`, Definitive V3 emits a single cacheline-aligned `frame0.zstd` (`BZF003`, replacing legacy two-file `BZF001` `frame0.{index,zstd}` — see [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §4.6).
  - During V3 archiving, `frame0.zstd` is written as a zero-CPU copy of the exact compressed Frame 0 bytes (zero extra decode or recompression).
- **V3-Native Packed Resolution Wire Format (`application/vnd.blockzilla.v3-slot-resolution`, `BZV3RES1`):**
  - Specified byte-for-byte in [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §6.6 (flat `[u8; 32]` pubkeys in `f0.all_pubkey_ids_sorted()` order, `refs_sha256`, `INCOMPLETE_METADATA` bit 6, RLE `signature_counts`, sorted blockhashes and vote hashes).
- **Zero-body-decode cold `GET /block/:slot.bin` on Workers:** Decompressing only Frame 0 yields exact sorted `SlotReferences { pubkeys, blockhashes, votes, signature_counts }` in `~0.05 ms`; the Worker forwards compressed `[Frame 0 | Frame 1 | Frame 2 | Frame 3]` untouched to `@blockzilla/get-block-client` without decompressing Frames 1–3.
- **O(1) frame slicing:** Because Zstd Frame 0 is self-delimiting, decoding Frame 0 yields the exact start offset and `slot_stored_lens[0..3]` of Frames 1, 2, and 3 for selective or parallel decoding.

---

##### Frame 1 — Slot 1: Ledger (`ArchiveV3Frame1Ledger`, ~66.9 KB zstd)

```text
ArchiveV3Frame1Ledger (strict minimal LEB128):
  row_restarts: Vec<CompactRowRestart>  # len == tx_count.div_ceil(32); restart[0] == (0,0,0,0)
    # CompactRowRestart {
    #   msg_offset_delta: u32,          # byte len of previous 32-tx group in message_bytes
    #   state_offset_delta: u32,        # byte len of previous 32-tx group in Frame 2 state_bytes
    #   trace_offset_delta: u32,        # byte len of previous 32-tx group in Frame 3 trace_bytes
    #   sig_delta: u32,                 # sum of signature_count in previous 32-tx group
    # }
  tx_flags: Vec<u32>                    # len == tx_count; bits 0..=14 per §2.3
  message_bytes: Vec<u8>                # tx_count concatenated self-delimiting records:
                                        #   - canonical ArchiveV2HotMessagePayload (normal), or
                                        #   - Vec<u8> raw tx bytes iff TX_RAW_FALLBACK bit is set
  consensus_block_id: Option<[u8; 32]>  # mandatory consensus tail
  block_markers: Vec<Vec<u8>>           # mandatory consensus tail
```

- `tx_index` is implicit (`0..tx_count`).
- `signature_count` has a single canonical owner: `MessageHeader.num_required_signatures` (or the leading compact-u16 for a raw fallback tx; verified `0` mismatches across `18,894` txs).
- Per-tx `message_len` / `state_len` / `trace_len` are omitted because all Wincode records are self-delimiting; `row_restarts` provides bounded random access (jump to `restarts[tx_index / 32]` and advance at most 31 records).

---

##### Frame 2 — Slot 2: State & Balance Changes (`ArchiveV3Frame2State`, ~33.7 KB zstd)

```text
ArchiveV3Frame2State (strict minimal LEB128):
  block_rewards: Option<ArchiveV2HotRewards>  # Some iff Frame 0 has_rewards_envelope == true
  state_bytes: Vec<u8>                        # concatenated CompactMetaStateV3 records,
                                              #   one per tx where (tx_flags[i] & HAS_METADATA) != 0
```

`state_bytes` is decoded in one forward pass with three per-block running tables initialized empty at `tx_index = 0`:
- `alt_cache: Map<(CompactPubkey, u8), CompactPubkey>`
- `sol_state: Map<CompactPubkey, u64>`
- `tok_state: Map<CompactPubkey, TokenAcctState>` (`mint_idx`, `owner`, `amount`, or rare override metadata)

Each `CompactMetaStateV3` begins with a **1-byte `presence_mask`** (`-17.5%` raw / `-2.3%` zstd-3 on Frame 2, and single-bit skip for absent fields):

| Bit | Field | When `0` | When `1` (wire payload in exact order) |
| :-: | :--- | :--- | :--- |
| `0` | `err` | `None` (0 bytes) | `CompactTransactionError` |
| `1` | `fee` | `5_000 * signature_count` (0 bytes; `51.7%` of txs) | `fee_delta: i64` zigzag LEB128 (`fee = (5_000 * sig_count).wrapping_add(fee_delta as u64)`, non-zero) |
| `2` | `loaded_addresses` | Both `loaded_writable` & `loaded_readonly` are empty (0 bytes) | `CompactLoadedAddressesV3` (see below) |
| — | `balances` | *(always present)* | `CompactBalanceDeltaV3` (see below; immediately follows `loaded_addresses` so `all_keys` is ready) |
| `3` | `token_balances` | `op_count == 0` (0 bytes; `87.8%` of txs — still applies `tok_state` prediction!) | `CompactTokenBalanceDeltaV3` (see below) |
| `4` | `rewards` | Empty `vec![]` (0 bytes; `99.9%+` of txs) | `Vec<CompactReward>` (non-empty) |
| `5` | `return_data` | `None` (0 bytes; `99.3%` of txs) | `CompactReturnData` |
| `6` | `compute_units_consumed` | `None` (0 bytes) | `u64` LEB128 |
| `7` | `cost_units` | `None` (0 bytes) | `u64` LEB128 |

**Sub-record wire rules inside `CompactMetaStateV3`:**

1. **`CompactLoadedAddressesV3`** (present iff `presence_mask` bit `2 == 1`):
   - `mode: u8`:
     - `1` (`AltCachePredicted`): for every `(alt_pubkey, idx)` across `V0.address_table_lookups` (`writable_indexes` then `readonly_indexes`), if `(alt_pubkey, idx)` is already in `alt_cache`, emit **0 bytes** and reuse cached `CompactPubkey`; on first appearance in the block, emit one `CompactPubkey` and insert into `alt_cache` (deduplicating repeated slots within the same tx).
     - `2` (`RawFallback`): `loaded_writable_addresses: Vec<CompactPubkey>` + `loaded_readonly_addresses: Vec<CompactPubkey>`. **Required** iff loaded counts differ from lookup index counts, non-V0 tx has loaded addresses, or an `(alt_pubkey, idx)` conflicts with `alt_cache`; **forbidden** otherwise. Does not mutate `alt_cache`.
2. **`CompactBalanceDeltaV3`** (always present; operates over `all_keys = [message.account_keys, loaded_writable, loaded_readonly]`):
   - `header_byte: u8`:
     - **Bit `0 == 1` (`RawFallback`):** `header_byte == 0x01`, followed by `pre_balances: Vec<u64>` + `post_balances: Vec<u64>`. **Required** iff `pre.len() != all_keys.len()`, `post.len() != all_keys.len()`, or `all_keys` has duplicate `CompactPubkey`s; **forbidden** otherwise. Does not mutate `sol_state`.
     - **Bit `0 == 0` (`BlockTracked`):**
       - Bit `1` (`has_pre_overrides`): `1` iff any repeat key in `all_keys` diverges from `sol_state[key]`.
       - Bits `2..=7` (`changed_post_inline`): count of changed post balances if `< 63`; `63` indicates a LEB128 `u32` `changed_post_count` follows immediately.
       - Payload:
         1. `first_seen_balances`: one LEB128 `u64` per `all_keys[i]` not yet in `sol_state` (sets `pre[i] = val` and inserts into `sol_state`; repeat keys set `pre[i] = sol_state[key]`).
         2. If `has_pre_overrides == 1`: non-zero `override_count: u32` + `(position_delta: u32 LEB128, pre_delta: i64 zigzag LEB128)` pairs in strictly ascending index order (`position_delta = idx` for 1st entry, `idx - prev_idx` (`>= 1`) thereafter).
         3. `changed_post_count` pairs `(position_delta: u32 LEB128, post_delta: i64 zigzag LEB128)` in strictly ascending index order (`post[idx] = pre[idx].wrapping_add(post_delta as u64)`, updating `sol_state[all_keys[idx]] = post[idx]`).
3. **`CompactTokenBalanceDeltaV3`** (`T3` zero-byte prediction referencing Frame 0 `block_mints`):
   - **Prediction step (runs on EVERY metadata tx, even when `presence_mask` bit `3 == 0`):** for every `i` in `0..all_keys.len()` where `all_keys[i]` is currently in `tok_state`, initialize both `pre_map[i]` and `post_map[i]` from `tok_state[all_keys[i]]` (**0 bytes emitted** for `90.9%` of repeat token accounts).
   - When `presence_mask` bit `3 == 1`: leading non-zero `op_count: u32` (LEB128; sentinel `0xffff_ffff` = `RawFallback` followed by exact `pre_token_balances: Vec<CompactTokenBalance>` + `post_token_balances: Vec<CompactTokenBalance>`, required iff unsorted, duplicate `account_index`, or `account_index >= all_keys.len()`, and forbidden otherwise), followed by `op_count` operations in strictly ascending `account_index` order, each starting with `(tag: u8, position_delta: u32 LEB128)` (`op_code = tag & 0x07`):
     - `op_code == 0` (`Delta`): `delta: i64` (zigzag LEB128) — updates `post_map[idx].amount` and `tok_state[key].amount`.
     - `op_code == 1` (`New`): `kind = (tag >> 3) & 0x03` (`0 = BothSame`, `1 = BothDelta`, `2 = PreOnly`, `3 = PostOnly`), followed by `mint_idx: u32` (index into Frame 0 `block_mints`), `owner: CompactPubkey`, `amount: u64` (LEB128), and if `kind == 1`, `delta: i64` (zigzag LEB128). Inserts into `pre_map`/`post_map` and updates `tok_state` (or removes on `PreOnly`).
     - `op_code == 2` (`Closed`): removes `idx` from `post_map` and removes `all_keys[idx]` from `tok_state`.
     - `op_code == 3` (`Absent`): removes `idx` from both `pre_map` and `post_map` without altering `tok_state` (handles rare `0.004%` false positives).
     - `op_code == 4` (`Override`): `presence_mask: u8` (`bit 0 = has_pre`, `bit 1 = has_post`) followed by explicit `CompactTokenBalance` fields for present sides, updating or removing `tok_state` from `post`.
   - Final `pre_token_balances` and `post_token_balances` are materialized in strictly ascending `account_index` order.

---

##### Frame 3 — Slot 3: Execution Trace (`ArchiveV3Frame3Trace`, ~73.3 KB zstd)

```text
Early-V3 Frame 3 (strict minimal LEB128; zero outer length prefix — exact concatenation of records):
  repeated per tx where (tx_flags[i] & HAS_METADATA) != 0:
    1. inner_instructions: Option<Vec<CompactInnerInstructions>>
    2. logs: Option<CompactLogStream>
```

- **100% existing V2 codecs** — zero custom CPI or log-string remapping (`CompactLogStream` keeps per-tx `StringTable` and `DataTable` untouched; custom CPI packing only saved `-0.3%` post-zstd).
- Keeping `inner_instructions` and `logs` together in Frame 3 preserves Anchor `emit_cpi!` cross-stream LZ77 compression while letting Ledger / State / DeFi indexers skip the entire `41.5%` Trace frame.

---

##### Cross-Frame Validation Invariants (Fail-Closed)
1. `row.compressed_len == f0_stored_len + slot_stored_lens[0] + slot_stored_lens[1] + slot_stored_lens[2]` with zero trailing bytes in the block span.
2. `row.uncompressed_len == f0_uncomp + f1_uncomp + f2_uncomp + f3_uncomp` (matching each Zstd frame's mandatory `content_size` header).
3. `tx_flags.len() == tx_count`; `row_restarts.len() == tx_count.div_ceil(32)`; `row_restarts[0] == (0, 0, 0, 0)` when `tx_count > 0`; chunk sums match `message_bytes.len()`, `state_bytes.len()`, `trace_bytes.len()`, and `row.signature_count` with zero trailing bytes in any arena.
4. `block_rewards.is_some() == has_rewards_envelope` and `block_rewards.as_ref().map_or(0, |r| r.decoded.len() as u32) == reward_count`.
5. `block_pubkey_id_gaps`/`raws`, `block_program_id_gaps`/`raws`, `block_blockhash_id_deltas`, and `block_vote_refs` are strictly ascending, deduplicated, and match the exact union of references across Frames 0–3; `block_mints` deduplicates on the full `(mint, program_id, decimals)` triple and every `mint_idx` in Frame 2 is `< block_mints.len()`.

##### Single-Transaction Random Access (`getTransaction` / `SingleTxBundleV1`) & Zstd Level Policy
- **Message / signature / trace-only jump:** Jump straight to `row_restarts[tx_index / 32]` in Frame 1 (and `trace_offset` in Frame 3) and advance at most 31 records.
- **Full `getTransaction` with metadata:** Replay only Frame 1 (`account_keys` + `lookups`) and Frame 2 (`CompactMetaStateV3` — **never touches Frame 3 for sibling txs**) up to `tx_index`, jump straight to `row_restarts[tx_index / 32].trace_offset` in Frame 3 for the target tx's CPI+logs, and materialize self-contained `CompactMetaV1` fields into `SingleTxBundleV1`.
- **Zstd Level Policy (Canonical V3 accepts ONLY `-1`, `3`, and `6`):**
  - **High-density archival canonical default (`level = 6`):** recorded in `slot_offsets.bin` byte `75` and `generation.json.zstd_level`.
  - **Fast archival (`level = 3`)** and **fast-decode serving mirror (`level = -1`)** are the other two permitted levels.

##### Explicitly Out of Scope for V3 (Measured Regressions / Low ROI)
- **Block-level log string hoisting (`block_log_strings`):** `-0.46%` whole-block zstd-3 (~`1 KB/block`); not worth encode hashing/remapping or modifying `CompactLogStream`.
- **Custom CPI / `stack_height` packing in Frame 3:** `-0.3%` Frame 3 zstd-3 (`1.8 KB`/10 blocks); not worth a new CPI codec.
- **Block-level reverse account postings (`format/v3` `indexes/accounts.pages` inside blocks):** `+10.16%` zstd-3 bloat as a derived block index (`0.97 B/posting` vs `0.36 B/posting` at epoch scale) and `+6.39%` bloat (`+85%` on keys) when replacing forward `account_keys`. Frame 0's exact `block_pubkey_ids` + `block_program_ids` + `block_mints` provides `0%`-FP 3-axis block filtering for ~`3.6 KB/block` instead.
- **Separate block-local pubkey permutation table:** unnecessary once Frame 0 already carries sorted `block_pubkey_ids` + `block_pubkey_raws`; reusing Frame 0's sorted order directly as unified 1-based local IDs (`V3-LocalIdx v2`) wins **`-2.05%` to `-2.43%`** over epoch IDs with zero extra metadata.
- **Block-local recent blockhash table (`-0.06%` zstd-3)** and **splitting `inner_instructions` from `logs` (`+5.6%` to `+11.9%` zstd-3 regression)**.
- **Vote lockout RLE (`-0.2%` zstd)** and **embedded 32-byte pubkey rewriting inside raw/CPI instruction bytes (`-1.4%` incremental zstd)**.
- **Generic PDA / Account State Updates:** Full account writes (`5–25 MB raw/block`) belong in a separate per-account delta-compressed stream keyed by `(slot, tx_index, write_version)`, never inside the `getBlock` hot block.

---

### 2.4 Self-Describing Sidecar Headers

#### `poh.wincode` — 40-Byte `BZPOH001` Header

| Offset | Size | Field | Value / Constraint |
| --- | ---: | --- | --- |
| `0` | `8` | `magic` | `b"BZPOH001"` |
| `8` | `2` | `version` | `1u16` LE |
| `10` | `2` | `header_len` | `40u16` LE |
| `12` | `4` | `flags` | `1u32` LE (`ARCHIVE_V3_POH_FLAG_EXACT_SIGNATURE_COUNTS`) |
| `16` | `8` | `epoch` | `u64` LE |
| `24` | `8` | `block_count` | `u64` LE (must equal `slot_offsets.bin.block_count`) |
| `32` | `8` | `entry_count` | `u64` LE (exact sum of `record.entries.len()`) |

Followed by `block_count` strict-minimal-`Leb128` length-framed `WincodeArchiveV2PohRecord` payloads in strictly increasing `block_id = 0..block_count` and strictly increasing `slot` order, with exact verified `entry.signature_count` matching the transaction signature slices in `blocks*.zstd`.

#### `shredding.wincode` — 32-Byte `BZSHR001` Header

| Offset | Size | Field | Value / Constraint |
| --- | ---: | --- | --- |
| `0` | `8` | `magic` | `b"BZSHR001"` |
| `8` | `2` | `version` | `1u16` LE |
| `10` | `2` | `header_len` | `32u16` LE |
| `12` | `4` | `flags` | `0u32` LE |
| `16` | `8` | `epoch` | `u64` LE |
| `24` | `8` | `block_count` | `u64` LE (must equal `slot_offsets.bin.block_count`) |

Followed by `block_count` strict-minimal-`Leb128` length-framed `WincodeArchiveV2ShreddingRecord` payloads in strictly increasing `block_id` / `slot` order.

#### `blockhash_registry.bin` — 32-Byte `BZBHR001` Merged Header (Eliminates `prev_blockhash_tail.bin`)

| Offset | Size | Field | Value / Constraint |
| --- | ---: | --- | --- |
| `0` | `8` | `magic` | `b"BZBHR001"` |
| `8` | `2` | `version` | `1u16` LE |
| `10` | `2` | `tail_count` | `u16` LE (`1` for Canonical V3 `epoch == 0` storing `genesis_hash`; `1..=300` for `epoch >= 1`) |
| `12` | `4` | `flags` | `u32` LE (`bit 0 = FLAG_BOUNDARY_ID_ZERO` set in Canonical V3) |
| `16` | `8` | `epoch` | `u64` LE |
| `24` | `8` | `prev_last_slot` | `u64` LE (`0` for `epoch == 0`; final produced slot in `[(epoch - 1) * slots_per_epoch .. epoch * slots_per_epoch)` for `epoch >= 1`) |

Followed by `(tail_count + block_count) × 32 B` contiguous 32-byte hashes: `[tail[0..tail_count], epoch_block[0..block_count]]` (zero duplicate boundary hash, 32-byte-aligned).
- Signed IDs `< 0` (`epoch >= 1` only) map to `tail[tail_count + id]` (physical byte offset `(1 + tail_count + id) * 32`).
- `id == 0` aliases `tail[tail_count - 1]` (`genesis_hash` on `epoch == 0`, or final blockhash of `epoch - 1` on `epoch >= 1`).
- `id == 1..=block_count` maps to `epoch_block[id - 1]` (physical byte offset `(tail_count + id) * 32`).
- Separate `prev_blockhash_tail.bin` files are eliminated and forbidden in Canonical V3 directories (readers retain backward compatibility for legacy V2 / `BZPHT001` archives).

---

### 2.5 Replay Metadata Overlay (`BZRMO001`)

Used by `zilla-runtime` to export deterministic backfilled transaction metadata, inner instructions, logs, and token balances for early epochs:

1. **12-byte prefix:** `b"BZRMO001"` (8 B) + `version: u16 = 1` LE (2 B) + `header_len: u16 = 12` LE (2 B).
2. **Framed provenance header:** `u32` minimal `Leb128` length + wincode minimal-`Leb128` `ReplayOverlayProvenance { replay_git_rev: String, opening_snapshot_blake3: String, closing_snapshot_blake3: String, epoch: u64 }`.
3. **Framed records:** repeated `u32` minimal `Leb128` length + wincode minimal-`Leb128` `ReplayMetadataOverlayRecord { slot: u64, tx_index: u32, field_mask: u32, meta: CompactMetaV1 }`, sorted strictly by `(slot, tx_index)`. `field_mask` must be non-zero and contain only bits `11..=14`. See [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §6.4 for `CompactMetaV1`'s exact field order; inside `BZRMO001`, every `CompactPubkey::Id(id)` is a 1-based ID in the **source epoch's `registry.bin`** (or `CompactPubkey::Raw([u8; 32])`).

---

### 2.6 `generation.json` (`schema_version = 3`, Definitive V3)

See [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §4.7 for the complete JSON schema, `files[].size` format, `seed` object (`{ prev_epoch, top_n, key_count, sha256 }`), `converter_version` (`0.3.0+<git_rev>[-dirty]`), `encoder_rules` (`"v6-f1a-soa-f2-order-frame-c"` for `BZSLOF3! v4`/`BZV3 v6`, or `"v5-f1a-fee-g1-g3-g4"` for `v3`/`v5`), and exact `compute_archive_v3_generation_digest` byte preimage (including `schema_version = 3`, the `ARCHIVE_V3_PROVENANCE_DIGEST_DOMAIN` tail, and the `ARCHIVE_V3_ENCODER_RULES_DIGEST_DOMAIN` tail).

Note: `source_v2_digest`, `seed`, `converter_version`, `encoder_rules`, and `verify_stride` are optional (`upgrade` writes all applicable fields; `seal` writes `converter_version` and `encoder_rules`, omits `source_v2_digest`/`seed`/`verify_stride`, and refuses epochs with replay metadata provenance; `--defer-manifest` is rejected together with `--replay-metadata-overlay`, `N11`). R2 deployments require an R2-scoped `generation.json` listing only files uploaded to R2 (`D1`; not yet generated by a dedicated CLI subcommand — planned for the R2 publish tool).

---

## 3. Upgrade, Verification, and Cutover Rules

### 3.1 Backfill Missing `poh.wincode` & `shredding.wincode` (`1050..=1091`)
1. Fetch Old Faithful CARs for `1050..=1091` (from `https://files.old-faithful.net/<E>/epoch-<E>.car`) and run `blockzilla-canonical-v3 extract-car-poh-shredding --car /path/to/epoch-E.car --output-dir /path/to/poh-shred-E --blocks-index /path/to/v2/epoch-E/archive-v2-blocks.index`.
2. This produces headerless `poh.wincode` and `shredding.wincode` input files (not yet `BZPOH001`/`BZSHR001`) aligned with the V2 block index. Pass them via `--external-poh` and `--external-shredding` into `blockzilla-canonical-v3 upgrade`, which emits canonical `BZPOH001` and `BZSHR001` outputs.

> **No-Ed25519 Serving Invariant & Historical TowerSync Audit Evidence (Completed `2026-12-22`):** Neither `blockzilla-get-block` (Cloudflare Worker) nor `blockzilla/get-block/client/` (`@blockzilla/get-block-client`) includes `ed25519-dalek`. An exhaustive full-history Ed25519 scan (`blockzilla-get-transaction index-nas --epochs 0..=1099 --mode full-msg-index --ed25519-batch-size 4096`, run `2026-12-06`–`2026-12-17` on NAS `/volume1/blockzilla/indexes/tx-message-hash-bztx02/`, `run.log` SHA-256 `17d1e70a8a7bf185d32cd3336d277b13759d2b556fe57486fec4832562ad090b`, `final-summary.json` SHA-256 `0907f117dd7b6e8e1b8ad01d25e2b2510d39c6e63608a356bc0ebe6b4bebef32`) checked `594,332,831,154` transactions and **`120,252,237,656`** ambiguous `VoteTowerSync*` instructions (`0` skipped; epochs `1065..=1099` had `0` ambiguous votes) and found **exactly two** historical non-canonical `TowerSync` votes in mainnet history:
> - `epoch-935`, slot `404249293`, tx `778` (`UnknownVote(98 B)`, 1 lockout, `timestamp = None`)
>   - Patched `archive-v2-blocks.zstd` (`92,946,777,846 B`, NAS == R2): `7e585543adc8294939f77f22e335cd7522408e2c5db45630f67acaf234e4614e`
>   - Patched `archive-v2-blocks.index` (NAS == R2): `a15f3a84a006855d59443f671d12a2be74d05ef2ff5789af4bcb4e915268205c`
> - `epoch-947`, slot `409125152`, tx `14` (`UnknownVote(110 B)`, 2 lockouts, `timestamp = None`)
>   - Patched `archive-v2-blocks.zstd` (`78,881,115,111 B`, NAS == R2): `84dfed7a4dfa3aadf62d88496cb4824c645638180358f121ee1852cbb49874f6`
>   - Patched `archive-v2-blocks.index` (NAS == R2): `0f452e01261fc76433f0f50665befe8b8d787f3514e9fb91d062f8528df61f0f`
>
> Both epochs were surgically patched on `2026-12-22` on both live NAS V2 (`/volume1/blockzilla/archive/epoch-{935,947}`) and production Foundation R2 (`solana-archive-data/compact-v2/blockzilla-20261004/epoch-{935,947}/`), verified for bit-for-bit `SHA-256(NAS) == SHA-256(R2)` parity and post-patch strict canonical Ed25519 verification (`2,669/2,669` signatures on slot `404249293` and `1,249/1,249` signatures on slot `409125152`). Furthermore, `try_compact_hot_instruction_data` in `blockzilla-archive-v2` (shared by both the V3 converter and live V2 writers `ledger-archive` and `blockzilla-finalized-chunks`) proves exact byte-for-byte round-trip via the production renderer before emitting any typed instruction (`G2` point 5 / `N2`). All readers now reconstruct `VoteTowerSync*` strictly canonically with zero Ed25519 disambiguation, and `ed25519-dalek`/`curve25519-dalek` in `blockzilla-compact-v2-reader` are gated behind the optional `ed25519` feature (used only by explicit verification tools).

### 3.2 Implementation Status (`BZSLOF3! v4` + `BZV3 v6`)
Implemented and verified across:
1. **`blockzilla-archive-v2` & `blockzilla-compact`:** Definitive Lean V3 `BZSLOF3! v4` (`40 B` rows, `block_version = 6`, `stored_frames_mask`, PQ `VARIABLE_SIG_BYTES` runway) + `BZV3 v6` (`[F0 v6][F1a SoA][F2 flipped][F1b][F3][main_raw_sigs][C]`) with Dedicated Consensus Frame `C` (`[C_zstd][raw_vote_sigs]`, Alpenglow metadata FIRST, isolated TowerBFT Vote Lane SECOND), exact consensus-vote predicate, canonical empty-frame elision, `F0` Stage-1 filter prefix + `max_main_id`/`max_vote_id` bounds, `F1a` SoA (`accounts_arena` / `exec_meta_arena`) + inline 4-bit counts + single-pass per-LUT `AltCache`, `F2` O(1) reward skip, `V6EncodeScratch` / `V6DecodeScratch` / `V6DirectCursor` (`StateOnly`, `LedgerOnly`, `Full`, `NoVotes`), `BZV3FRM2` / `BZV3RSV2`, plus full backward read compatibility for `BZSLOF3! v3` + `BZV3 v4/v5`.
2. **`blockzilla-compact-v2-reader` & `blockzilla-read-sdk`:** Dual V2/V3 (`v4`/`v5`/`v6`) decoding, selective 1-GET `MainOnlyNoVotes`, `StateOnly`, and `ConsensusOnly` modes, two-stage `find_v6_block_matching_txs` (`F0` -> `F1a` SoA + optional `C`, `include_votes`, `exclude_failed`), `discard_rewards` O(1) reward skip, `read_single_signature_by_row` across both lanes, `N8` cross-reader `INCOMPLETE_METADATA` filter parity, `P3`/`B10` retryable auto-mmap `registry.bin`, and selective frame decompression in `firehose.rs`.
3. **`blockzilla-get-block`, `resolver/`, & `@blockzilla/get-block-client`:** `BZIP` v2 dynamic `row_len` (`32 B` / `40 B` index pages), `BZV3RES2` (`?votes=false&rewards=false` skipping `7b` and `vote_hash_registry.bin`), `BZV3FRM2` + `BZV3RSV2` (`?votes=false` / `?excludeVotes=true` / `?mode=state` / `?mode=consensus` with isolated cache keys and bumped `direct-render-v6-base64` cache generation), `V6DirectCursor` zero-copy JSON streaming, `2,097,152` account/reward limits, and SIMD128 WASM decoder (`openBlock` + `inspectFrame0` + `matchFrame0` + `findV6MatchingTxs`).
4. **`blockzilla-canonical-v3`:** Parallel 1-pass `FirstSeen` converter emitting `BZSLOF3! v4` + `BZV3 v6` (`encoder_rules = "v6-f1a-soa-f2-order-frame-c"`), canonical vote-lane-only `vote_hash_registry.bin` construction (`G1`), decoupled empty-to-`None` gap normalization on partial-gap (`148, 156, 158`, `G3`) and full-gap (`150..=152, 154, 155, 157, 289`, `G4`) epochs, `N2` production-renderer inline instruction proof, `N3` hard-fail on `B11` flag mismatches, `--zstd-level 6|3|-1` (default `6`), `--registry-order first-seen|preserve|usage-sorted`, `--seed-prev-epoch-top 65536`, `--verify-stride N` (default `1`), `--shard-max-bytes` (default `4,294,967,295`), `--emit-frame0` / `--emit-frame0-dir`, `--staging-dir`, `--defer-manifest`, `--car-repair-overlay`, `extract-car-poh-shredding`, `extract-car-repairs`, `verify --threads N --ed25519-sample N`, and `seal`.

### 3.3 Epoch-by-Epoch Upgrade & Parity Gate
For each epoch `E`:
- Pass `--prev-epoch-dir` (`E >= 1`), `--genesis-bin` (`E == 0`), `--external-poh` / `--external-shredding` (`1050..=1091`), and `--replay-metadata-overlay` (when `zilla-runtime` replay overlays are available).
- **Canonical Definitive V3 upgrade (`BZSLOF3! v4` + `BZV3 v6`, Zstd L6, `first-seen + Top-65,536`, 4 GiB shards, stride-1 full inline check, `--mode rewards-bps` CAR repair on `1003..=1030`, separate target directory):**
  ```sh
  # For epochs 1003..=1030 only, extract commission_bps from CAR reward blocks (skip log CAR re-read; logs wait for replay):
  blockzilla-canonical-v3 extract-car-repairs --car /path/to/epoch-E.car --epoch E --mode rewards-bps --output /path/to/car-repairs/epoch-E.car-repair.bin

  blockzilla-canonical-v3 upgrade \
    --source /path/to/v2/epoch-E \
    --target /path/to/v3/epoch-E \
    --prev-epoch-dir /path/to/v3/epoch-$((E-1)) \
    --zstd-level 6 --registry-order first-seen --seed-prev-epoch-top 65536 \
    --verify-stride 1 \
    --car-repair-overlay /path/to/car-repairs/epoch-E.car-repair.bin \
    --emit-frame0-dir /path/to/frame0/epoch-E \
    --threads 8 --staging-dir /path/to/staging
  ```
  Uses deterministic `(count DESC, pubkey_bytes ASC)` seeding (`I5`), fail-closed epoch message-grammar table (`0..=2` -> `May24PreUnknownFallbacks`, `>= 3` -> `Current`), 7-epoch empty-log + 3-epoch partial-gap (`148, 156, 158`, `D2`) replay merge (`I3`), streaming `O(1)`-RAM `BZRMO001` replay overlays, in-memory `BZCARR01` sparse CAR repair overlays (see [`docs/definitive-v3-file-format.md`](./definitive-v3-file-format.md) §7.3), compact `registry.mphf` v3 (`O8`), `fsync` before every atomic rename (`I11`), and `verify_stride = 1` inline round-trip check (`I2`). Omit `--car-repair-overlay` outside epochs `1003..=1030`. (Historical TowerSync patching is already complete in V2 on NAS and Foundation R2, so no coords/auto-detect flags are needed.)
- **Parallel verification + sampled Ed25519:**
  ```sh
  blockzilla-canonical-v3 verify \
    --target /path/to/v3/epoch-E \
    --prev-epoch-dir /path/to/v3/epoch-$((E-1)) \
    --compare-v2-source /path/to/v2/epoch-E \
    --ed25519-sample 32 --threads 16
  ```
  *(Omit `--compare-v2-source` on epochs converted with `--car-repair-overlay` or `--replay-metadata-overlay`, because repaired `commission_bps` or backfilled metadata intentionally differ from the un-repaired V2 source — `R17`.)*
  Verifies `I4` cross-file `build_id` & registry SHA-256 prefixes, `I6`/`B2` exact Frame-0 `pubkey`/`program`/`mint`, `frame1a_compressed_len`, & `INCOMPLETE_METADATA` sets, `I2` full field-by-field source parity (when `--compare-v2-source` is used), cheap PoH last-entry-hash == blockhash check (`I10`), and parallel Ed25519 signature checks (`--verify-ed25519` for exhaustive parallel pass).
- **Separate Directory Cutover (`I8`):** Keep Definitive V3 in its own directory and object prefix until **every** reader (`getBlock`, `getTransaction`/`tx-resolver`, CLI, firehose) supports Definitive V3; never overwrite V2 folders in-place while V2-only consumers are active.
- **Pre-Bulk Smoke Gate (`I8`):** Before a bulk run, convert `epoch-650` (largest known mainnet reward block from the `2026-12-22` V2/CAR audit: `1,318,914` rewards at slot `280800004`) and verify both `/block/280800004.json` and `/block/280800004.bin` return HTTP 200 under Worker memory limits.

### 3.4 Post-Migration Legacy Code Deletion Checklist
Once no V2 epochs remain in production:
- Remove `HistoricalSourceLeb128` (`blockzilla-primitives`).
- Remove `May24PreUnknownFallbacks`, `LegacyRawError`, `ArchiveV2HotBlockBlobLegacy*`, `HISTORICAL_EPOCH0_HOT_META_GENESIS_TAG`, and all `.marker` assets.
- Remove headerless PoH (`LegacyNoSignatureCount`, `CurrentAllZeroDerived`), headerless `shredding.wincode`, and `32 B` `prev_blockhash_tail.bin` fallbacks.
- ~~Remove `VoteTowerHistorical` / Ed25519 oracle fallback from `signed_message_wire.rs`, `signed_message_ed25519.rs`, `signed_message_stream.rs`, `vote_proof.rs`, and `nas_indexer.rs`.~~ *(Completed `2026-12-22` after patching mainnet V2 epochs `935` and `947` on NAS + Foundation R2.)*
