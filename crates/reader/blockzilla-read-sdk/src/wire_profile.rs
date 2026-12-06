//! Immutable Archive V2 wire-profile selection.
//!
//! Archive V2's outer block version did not change when `UnknownSystem` and
//! `UnknownVote` were inserted into `ArchiveV2HotInstructionData`. Because
//! wincode uses declaration-order enum tags, generations written before that
//! insertion need a different instruction-data tag table. Profile selection
//! belongs to the generation admission boundary, not to individual message
//! decoders: trying both layouts per message can silently accept a mixed or
//! ambiguous generation.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

use blockzilla_archive_v2::ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_BYTES as POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_BYTES;
pub use blockzilla_archive_v2::{
    ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_FILE as POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
    ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_SHA256 as POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256,
};

pub const POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE: u64 =
    POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_BYTES.len() as u64;

use crate::{
    Error, Result,
    manifest::{GenerationFile, GenerationManifest},
};

/// Manifest object binding for the pre-fallback instruction-data tag table.
///
/// The generation digest binds this exact filename, size, and digest. A
/// similarly named object, or this filename with a different binding, never
/// changes the decoder.
pub const PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE: &str =
    "archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker";
pub const PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE: u64 = 87;
pub const PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256: &str =
    "2a3aa5808085bc7b869c7536508227f19e6b9d9e3f5fb34b65ebda9936bf0206";

const PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_BYTES: &[u8] =
    include_bytes!("../assets/archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker");

/// Return the exact object bytes a producer must publish for `profile`.
///
/// Publish these bytes under the name and binding returned by
/// [`wire_profile_marker`].
pub fn wire_profile_marker_bytes(profile: ArchiveV2WireProfile) -> &'static [u8] {
    match profile {
        ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1 => {
            POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_BYTES
        }
        ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1 => {
            PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_BYTES
        }
    }
}

/// Return the exact manifest entry a producer must publish for `profile`.
/// Publish [`wire_profile_marker_bytes`] as the corresponding object.
pub fn wire_profile_marker(profile: ArchiveV2WireProfile) -> GenerationFile {
    let (name, size, sha256) = match profile {
        ArchiveV2WireProfile::PostUnknownInstructionFallbacksV1 => (
            POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
            POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE,
            POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256,
        ),
        ArchiveV2WireProfile::PreUnknownInstructionFallbacksV1 => (
            PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
            PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE,
            PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256,
        ),
    };
    GenerationFile {
        name: name.to_owned(),
        size,
        sha256: sha256.to_owned(),
    }
}

/// One immutable Archive V2 hot-message wire grammar.
///
/// There is deliberately no `Default` implementation. Published generations
/// get a profile from their manifest-bound identity. Trusted-local generations
/// require the caller to state one explicitly. If another enum-order change is
/// made, add a new profile instead of changing either existing profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArchiveV2WireProfile {
    /// Tag order with `Raw`, `UnknownSystem`, and `UnknownVote` at tags 0..=2.
    PostUnknownInstructionFallbacksV1,
    /// Historical tag order with only `Raw` before the semantic variants.
    PreUnknownInstructionFallbacksV1,
}

impl ArchiveV2WireProfile {
    pub const POST_UNKNOWN_NAME: &'static str = "post-unknown-instruction-fallbacks-v1";
    pub const PRE_UNKNOWN_NAME: &'static str = "pre-unknown-instruction-fallbacks-v1";

    /// Resolve a published generation's profile from authenticated manifest
    /// bindings. This is generation-wide and never probes message bytes.
    pub fn for_published_manifest(manifest: &GenerationManifest) -> Result<Self> {
        let pre_marker = manifest.file(PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE);
        let post_marker = manifest.file(POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE);
        if pre_marker.is_some() && post_marker.is_some() {
            return Err(Error::InvalidManifest(
                "generation lists conflicting Archive V2 message wire-profile markers".into(),
            ));
        }

        if let Some(marker) = pre_marker {
            if marker.size != PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE
                || marker.sha256 != PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256
            {
                return Err(Error::InvalidManifest(format!(
                    "malformed historical message wire-profile binding: {} must have size {} and sha256 {}, found size {} and sha256 {}",
                    PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
                    PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE,
                    PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256,
                    marker.size,
                    marker.sha256,
                )));
            }
            return Ok(Self::PreUnknownInstructionFallbacksV1);
        }
        if let Some(marker) = post_marker {
            if marker.size != POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE
                || marker.sha256 != POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256
            {
                return Err(Error::InvalidManifest(format!(
                    "malformed current message wire-profile binding: {} must have size {} and sha256 {}, found size {} and sha256 {}",
                    POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
                    POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SIZE,
                    POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_SHA256,
                    marker.size,
                    marker.sha256,
                )));
            }
            return Ok(Self::PostUnknownInstructionFallbacksV1);
        }

        Err(Error::InvalidManifest(format!(
            "generation has no authenticated Archive V2 message wire-profile binding; publish the exact {} or {} marker",
            PRE_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
            POST_UNKNOWN_INSTRUCTION_FALLBACKS_MARKER_FILE,
        )))
    }
}

impl fmt::Display for ArchiveV2WireProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::PostUnknownInstructionFallbacksV1 => Self::POST_UNKNOWN_NAME,
            Self::PreUnknownInstructionFallbacksV1 => Self::PRE_UNKNOWN_NAME,
        })
    }
}

impl FromStr for ArchiveV2WireProfile {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            Self::POST_UNKNOWN_NAME => Ok(Self::PostUnknownInstructionFallbacksV1),
            Self::PRE_UNKNOWN_NAME => Ok(Self::PreUnknownInstructionFallbacksV1),
            other => Err(format!(
                "unsupported Archive V2 wire profile {other:?}; expected {} or {}",
                Self::POST_UNKNOWN_NAME,
                Self::PRE_UNKNOWN_NAME,
            )),
        }
    }
}
