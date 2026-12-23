# `blockzilla-canonical-v3`

Audit, upgrade, verify, seal, and extract CAR sidecars/repairs for **Definitive Lean V3 (`BZSLOF3! v4` + `BZV3 v6`)** epochs (`40 B` dense slot index rows, 4 GiB `blocks-NNN.zstd` shards with inline signatures, 1-RTT prefix span order `[F0 v6][F1a SoA][F2 flipped][F1b][F3][main_raw_sigs][C]`, Dedicated Consensus Frame `C` `[C_zstd][raw_vote_sigs]`, `BZF003`, `BZBHR001`, `BZVHR002`, `registry.mphf` v3, and `generation.json` `schema_version = 3` with `encoder_rules = "v6-f1a-soa-f2-order-frame-c"`).

See [`docs/definitive-v3-file-format.md`](../../docs/definitive-v3-file-format.md) (byte-level format spec) and [`docs/canonical-archive-v3-spec.md`](../../docs/canonical-archive-v3-spec.md) (migration runbook).

## Subcommands

### 1. Audit (read-only)

```sh
blockzilla-canonical-v3 audit \
  --archive-root /volume1/blockzilla/archive \
  --start-epoch 0 --end-epoch 1113 \
  --output /tmp/canonical-v3-audit.json
```

Streams `registry.bin` / `registry_counts.bin` with bounded RAM and reports all 9 historical V2 drifts plus Definitive V3 layout, shard count, `zstd_level`, `registry_order`, and `BZF003` / `BZVHR002` status.

### 2. Upgrade (zero-clobber, 1-pass `FirstSeen` pipeline)

```sh
blockzilla-canonical-v3 upgrade \
  --source /volume1/blockzilla/archive/epoch-800 \
  --target /volume1/blockzilla/v3/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/v3/epoch-799 \
  --zstd-level 6 \
  --registry-order first-seen \
  --seed-prev-epoch-top 65536 \
  --verify-stride 1 \
  --emit-frame0-dir /path/to/frame0/epoch-800 \
  --threads 16 \
  --staging-dir /volume2/canonical-v3-work
```

Key flags:
- `--zstd-level <6|3|-1>` — Canonical V3 Zstd compression level (**`6` default** high-density archival, `3` fast archival, `-1` fast-decode mirror).
- `--registry-order <first-seen|preserve|usage-sorted>` — Target registry order (**`first-seen` default**, seeded from `--prev-epoch-dir` via `--seed-prev-epoch-top 65536` sorted by `(count DESC, pubkey_bytes ASC)`).
- `--verify-stride <N>` — Inline per-block round-trip decode check stride (**`1` default** = every block; `--no-inline-verify` or `0` disables).
- `--shard-max-bytes <BYTES>` — Max bytes per `blocks-NNN.zstd` shard (default `4294967295` < 4 GiB for R2 single-part PUTs; `0` emits monolithic `blocks.zstd`).
- `--threads <N>` — Worker threads (`0` = auto `min(cpus, 8)`).
- `--staging-dir <DIR>` — Write generated files on fast NVMe before atomic promotion (`fsync` before rename).
- `--defer-manifest` — Skip writing `generation.json` until a later `seal` pass (block shards are still hashed inline so `slot_offsets.bin`'s content-addressed `build_id` is identical; rejected together with `--replay-metadata-overlay`).
- `--copy-unchanged` — Copy unchanged files instead of hardlinking (hardlinks are the default).
- `--emit-frame0` / `--emit-frame0-dir <DIR>` — Emit single-file `BZF003` `frame0.zstd` verbatim with zero recompression.
- `--car-repair-overlay <PATH>` — Apply a `BZCARR01` sparse CAR repair overlay (`commission_bps` on epochs `1003..=1030`).
- `--replay-metadata-overlay <PATH>` — Merge a `BZRMO001` `zilla-runtime` replay metadata overlay.
- `--external-poh <PATH>` / `--external-shredding <PATH>` — Supply headerless PoH/shredding inputs extracted via `extract-car-poh-shredding` (epochs `1050..=1091`).
- `--legacy-single-frame` — **Refused** on Definitive V3 (retained only as a CLI guard).

Environment variables:
- `BZ_PROFILE=1` — Prints detailed per-stage timing and allocation breakdown to stderr.
- `BLOCKZILLA_GIT_REV=<rev>` — Build-time override for the git revision embedded in `generation.json`'s `converter_version` (`0.3.0+<rev>`).

### 3. Verify (parallel streaming, dual-reader parity)

```sh
# Verify an unsealed directory produced with --defer-manifest
blockzilla-canonical-v3 verify \
  --target /volume1/blockzilla/v3/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/v3/epoch-799 \
  --allow-unsealed \
  --compare-v2-source /volume1/blockzilla/archive/epoch-800 \
  --ed25519-sample 32 --threads 16

# Verify a sealed directory (manifest SHA-256, 0444/0555 perms, I4 cross-file bindings,
# both blockzilla-compact-v2-reader and blockzilla-read-sdk, B2 F1a lengths, Frame 0 sets,
# MPHF, PoH last-entry == blockhash, and sampled/exhaustive parallel Ed25519)
blockzilla-canonical-v3 verify \
  --target /volume1/blockzilla/v3/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/v3/epoch-799 \
  --ed25519-sample 32 --threads 16
```

*(Omit `--compare-v2-source` when the epoch was upgraded with `--car-repair-overlay` or `--replay-metadata-overlay`, as repaired fields intentionally differ from the un-repaired V2 source.)*

### 4. Seal (deferred manifest generation + immutable permissions)

```sh
blockzilla-canonical-v3 seal \
  --target /volume1/blockzilla/v3/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/v3/epoch-799
```

Validates Definitive V3 structure and lockstep flags, computes SHA-256 of every file in parallel, writes `generation.json` (`schema_version = 3`, populating `converter_version` and `encoder_rules = "v6-f1a-soa-f2-order-frame-c"` for `BZSLOF3! v4`/`BZV3 v6` or `"v5-f1a-fee-g1-g3-g4"` for `v3`/`v5`) atomically, and freezes `0444` / `0555` permissions. *(Note: `seal` omits `source_v2_digest`/`seed`/`verify_stride` and refuses epochs with replay metadata provenance.)*

### 5. CAR Extractors (`extract-car-poh-shredding` & `extract-car-repairs`)

```sh
# Backfill missing PoH & shredding (epochs 1050..=1091)
blockzilla-canonical-v3 extract-car-poh-shredding \
  --car /path/to/epoch-1080.car \
  --output-dir /path/to/poh-shred-1080 \
  --blocks-index /path/to/v2/epoch-1080/archive-v2-blocks.index

# Extract SIMD-0291 commission_bps overlay (epochs 1003..=1030)
blockzilla-canonical-v3 extract-car-repairs \
  --car /path/to/epoch-1015.car \
  --epoch 1015 \
  --mode rewards-bps \
  --output /path/to/car-repairs/epoch-1015.car-repair.bin
```
