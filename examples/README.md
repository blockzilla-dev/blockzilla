# Tutorial Archive Readers

`examples/` contains small tutorial programs built directly on `blockzilla-compact-v2-reader`:

- `token-dump.rs`: reads USDC (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`) recorded token balances.
- `program-dump.rs`: reads Pump.fun (`6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P`) outer and recorded inner calls.
- `program-rank.rs`: ranks every program in one epoch by transaction count. Decode workers count each block; the ordered thread merges those counts.
- `wallet-dump.rs`: reads transactions signed by `FpwQQhQQoEaVu3WU2qZMfF1hx48YyfwsLoRgXG83E99Q`.
- `token-dumper/schema.sql`: ClickHouse `ReplacingMergeTree` schema for `blockzilla token-dump` JSON Lines output.

Each tutorial binary reads the public Foundation archive over HTTPS and stores control files in `./.blockzilla-cache`. The dump examples accept optional `<epoch> <max-blocks>` arguments. `program-rank` requires `<epoch> <top>` and reads the whole epoch. Optional trailing arguments are `<decode-workers> <http-requests> <range-mib>`; the defaults are `16 256 64`. The HTTPS buffer is `http-requests * range-mib` MiB:

```sh
cargo run --locked -p blockzilla-dump-examples --bin token-dump -- 1094 20
cargo run --locked -p blockzilla-dump-examples --bin program-dump -- 1095 20
cargo run --locked -p blockzilla-dump-examples --bin program-rank -- 1119 20
cargo run --locked -p blockzilla-dump-examples --bin program-rank -- 1119 20 16 256 64
cargo run --locked -p blockzilla-dump-examples --bin wallet-dump -- 1094 20
```

## Production CLI Commands

Use the `blockzilla` CLI for parallel workers, zero-allocation row encoders, local archive directories, private S3/R2 buckets, HTTPS range tuning, and ClickHouse `RowBinary` ingestion:

```sh
blockzilla token-dump --epoch 1094 --max-blocks 20 --mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v
blockzilla program-dump --epoch 1095 --max-blocks 20 --key 6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P
blockzilla wallet-dump --epoch 1094 --max-blocks 20 --key FpwQQhQQoEaVu3WU2qZMfF1hx48YyfwsLoRgXG83E99Q
blockzilla superbank-ingest --epoch 1094 --max-blocks 100 --benchmark-only
```
