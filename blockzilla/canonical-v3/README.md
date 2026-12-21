# `blockzilla-canonical-v3`

Audit, upgrade, verify, and seal Blockzilla Compact V2 epochs into **4-Frame Canonical Compact V3** (`V3-LocalIdx v2`, `COMPACT_HOT_PAYLOAD`, see [`docs/canonical-archive-v3-spec.md`](../../docs/canonical-archive-v3-spec.md)).

## Subcommands

### 1. Audit (read-only)

```sh
blockzilla-canonical-v3 audit \
  --archive-root /volume1/blockzilla/archive \
  --start-epoch 0 --end-epoch 1105 \
  --output /tmp/canonical-v3-audit.json
```

Streams `registry.bin` / `registry_counts.bin` with bounded RAM and reports all 9 historical drifts plus `compact_hot_payload`, `zstd_level`, and `registry_order`.

### 2. Upgrade (zero-clobber, NAS-safe 1-pass fast path)

```sh
blockzilla-canonical-v3 upgrade \
  --source /volume1/blockzilla/archive/epoch-800 \
  --target /volume1/blockzilla/archive/.canonical-v3-staging/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/archive/epoch-799 \
  --zstd-level 6 \
  --threads 8 \
  --staging-dir /volume2/canonical-v3-work \
  --defer-manifest
```

Key flags:
- `--zstd-level <3|6|-1>` — Canonical V3 Zstd compression level (`3` default, `6` high-density archival, `-1` fast-decode mirror).
- `--threads <N>` — Worker threads (`0` = auto `min(cpus, 8)`). Uses bounded 64-block batches (`< 250 MiB` RSS).
- `--staging-dir <DIR>` — Write newly generated files on fast NVMe before moving into target volume and atomically promoting.
- `--defer-manifest` — Skip SHA-256 hashing of all files (including `signatures.bin`) and `archive-v2-generation.json` until `seal`.
- `--copy-unchanged` — Streaming copy unchanged files (`signatures.bin`, `vote_hash_registry.bin`, `registry.*`) instead of O(1) hardlinks.
- `--force-usage-sorted` — Force 2-pass usage-sorted registry rebuild even when the source registry is already valid (`usage-sorted` or `first-seen`).
- `--no-inline-verify` — Disable per-block inline round-trip decode checks inside workers (enabled by default).
- `--legacy-single-frame` — Emit single-frame V3 instead of 4-frame `COMPACT_HOT_PAYLOAD`.

### 3. Verify (streaming, zero full-file RAM loads)

```sh
# Verify an unsealed directory produced with --defer-manifest
blockzilla-canonical-v3 verify \
  --target /volume1/blockzilla/archive/.canonical-v3-staging/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/archive/epoch-799 \
  --allow-unsealed \
  --compare-v2-source /volume1/blockzilla/archive/epoch-800

# Verify a sealed directory (validates manifest SHA-256, 0444/0555 perms,
# both blockzilla-compact-v2-reader and blockzilla-read-sdk, Frame 0, MPHF, PoH)
blockzilla-canonical-v3 verify \
  --target /volume1/blockzilla/archive/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/archive/epoch-799 \
  --verify-poh-hashes
```

### 4. Seal (deferred manifest generation + immutable permissions)

```sh
blockzilla-canonical-v3 seal \
  --target /volume1/blockzilla/archive/.canonical-v3-staging/epoch-800 \
  --prev-epoch-dir /volume1/blockzilla/archive/epoch-799 \
  --verify-poh-hashes
```

Validates V3 structure and lockstep flags, streams SHA-256 of every file (including `signatures.bin`), writes `archive-v2-generation.json` (`schema_version = 2`) atomically, and freezes `0444` / `0555` permissions.
