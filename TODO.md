# Remaining product work

- Complete the shared live plus archive token-dump acceptance path, with exact
  finalized overlap, durable checkpoints, fork handling and restart tests.
- Finish Linux native-worker and matched Agave/plugin integration validation
  after the repository move.
- Publish shared crates and replace local extraction dependency paths with
  pinned package or repository dependencies.
- Keep Archive V3 development on its separate branch. Preserve Compact V2 wire
  compatibility and sample benchmarks on this core line.
- **No-Ed25519 serving invariant (completed `2026-12-22`):** Both the Cloudflare
  Worker (`blockzilla/get-block/`) and JS/WASM client decoder
  (`blockzilla/get-block/client/`) omit `ed25519-dalek` and reconstruct
  `VoteTowerSync*` canonically; the two historical mainnet votes in V2 epochs `935`
  and `947` were patched verbatim into `UnknownVote` on NAS and Foundation R2.
