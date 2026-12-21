# Remaining product work

- Complete the shared live plus archive token-dump acceptance path, with exact
  finalized overlap, durable checkpoints, fork handling and restart tests.
- Finish Linux native-worker and matched Agave/plugin integration validation
  after the repository move.
- Publish shared crates and replace local extraction dependency paths with
  pinned package or repository dependencies.
- Keep Archive V3 development on its separate branch. Preserve Compact V2 wire
  compatibility and sample benchmarks on this core line.
- **Canonical V3 re-archive reminder (client-side decoding & Ed25519):** Do NOT add
  `ed25519-dalek` TowerSync disambiguation to the JS/WASM client decoder
  (`blockzilla/get-block/client/`). The client decoder intentionally reconstructs
  canonical `VoteTowerSync*` wire bytes only; full byte-exact signed wire parity on
  historical V2 epochs `749..=1064` depends on rebuilding the archive into Canonical
  Compact V3 (`docs/canonical-archive-v3-spec.md`, Drift #1 + §2.3.1
  `COMPACT_HOT_PAYLOAD`).
