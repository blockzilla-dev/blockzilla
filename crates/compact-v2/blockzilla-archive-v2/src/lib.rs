pub mod car_slot_meta;
pub mod skipped_slots;
pub mod v2;
pub mod v3_compact;
pub mod v3_resolve;
pub mod v3_v5;
pub mod v3_v6;

pub use car_slot_meta::*;
pub use skipped_slots::*;
pub use v2::*;
pub use v3_compact::*;
pub use v3_resolve::*;
pub use v3_v5::V3KeySource;
pub use v3_v6::*;

// The `Known` variant is gated in blockzilla-program-logs while the matches over
// it are gated here. If the two manifests ever disagree, fail with this message
// instead of a non-exhaustive-match error pointing at the wrong crate.
#[cfg(feature = "known-program-logs")]
const _: () = assert!(
    blockzilla_program_logs::KNOWN_PROGRAM_LOGS_ENABLED,
    "known-program-logs must forward to blockzilla-program-logs/known-program-logs"
);
