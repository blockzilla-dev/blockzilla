//! WASM-safe Archive V2 generation identity and message-profile binding.

use std::collections::HashSet;

use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    ARCHIVE_V3_BLOCKS_FILE, ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES,
    ReplayOverlayProvenance, canonical_v3_required_files, is_canonical_v3_allowed_file,
    is_definitive_v3_allowed_file, is_valid_archive_v3_zstd_level,
    parse_archive_v3_blocks_shard_file_name,
};

pub const ARCHIVE_V2_GENERATION_MANIFEST_FILE: &str = "archive-v2-generation.json";
pub const ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE: &str = "generation.json";
pub const ARCHIVE_V2_GENERATION_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const ARCHIVE_V2_GENERATION_DIGEST_DOMAIN: &[u8] = b"blockzilla/archive-v2-generation\0";

pub const ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION: u32 = 2;
pub const ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION: u32 = 3;
pub const ARCHIVE_V3_GENERATION_FORMAT_VERSION: u32 = 3;
pub const ARCHIVE_V3_GENERATION_DIGEST_DOMAIN: &[u8] = b"blockzilla/archive-v3-generation\0";
pub const ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED: &str = "usage-sorted";
pub const ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN: &str = "first-seen";

pub fn is_valid_archive_v3_registry_order(order: &str) -> bool {
    order == ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED || order == ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN
}

pub const ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_FILE: &str =
    "archive-v2-message-schema-may24-pre-unknown-fallbacks-v1.marker";
pub const ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_BYTES: &[u8] =
    b"blockzilla/archive-v2-hot-message-schema/may24-2026-pre-unknown-system-unknown-vote/v1\n";
pub const ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_SHA256: &str =
    "2a3aa5808085bc7b869c7536508227f19e6b9d9e3f5fb34b65ebda9936bf0206";

pub const ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_FILE: &str =
    "archive-v2-message-schema-post-unknown-fallbacks-v1.marker";
pub const ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_BYTES: &[u8] =
    b"blockzilla/archive-v2-hot-message-schema/post-unknown-system-unknown-vote/v1\n";
pub const ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_SHA256: &str =
    "c870c4b0940b05b7bd18a134fba496c5c376f539ef7668f137112526d5c61edd";

/// Stable, generation-wide instruction-data tag table.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    wincode::SchemaRead,
    wincode::SchemaWrite,
)]
#[serde(rename_all = "kebab-case")]
#[wincode(tag_encoding = "u8")]
pub enum ArchiveV2MessageWireProfile {
    #[wincode(tag = 0)]
    PreUnknownInstructionFallbacksV1,
    #[wincode(tag = 1)]
    PostUnknownInstructionFallbacksV1,
}

impl ArchiveV2MessageWireProfile {
    pub const PRE_UNKNOWN_NAME: &'static str = "pre-unknown-instruction-fallbacks-v1";
    pub const POST_UNKNOWN_NAME: &'static str = "post-unknown-instruction-fallbacks-v1";

    pub const fn stable_name(self) -> &'static str {
        match self {
            Self::PreUnknownInstructionFallbacksV1 => Self::PRE_UNKNOWN_NAME,
            Self::PostUnknownInstructionFallbacksV1 => Self::POST_UNKNOWN_NAME,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveV2GenerationManifest {
    pub schema_version: u32,
    pub cluster_id: String,
    pub epoch: u64,
    pub generation_id: String,
    pub generation_digest: String,
    pub slots_per_epoch: u64,
    pub complete: bool,
    pub files: Vec<ArchiveV2GenerationFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveV2GenerationFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveV2MessageWireProfileMarker {
    pub name: &'static str,
    pub bytes: &'static [u8],
    pub sha256: &'static str,
}

impl ArchiveV2GenerationManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == ARCHIVE_V2_GENERATION_MANIFEST_SCHEMA_VERSION,
            "unsupported Archive V2 generation manifest schema version {}",
            self.schema_version
        );
        validate_identity("cluster_id", &self.cluster_id)?;
        validate_identity("generation_id", &self.generation_id)?;
        ensure!(self.slots_per_epoch > 0, "slots_per_epoch must be positive");
        self.epoch
            .checked_mul(self.slots_per_epoch)
            .and_then(|start| start.checked_add(self.slots_per_epoch - 1))
            .ok_or_else(|| anyhow::anyhow!("epoch slot range overflows u64"))?;

        let mut names = HashSet::with_capacity(self.files.len());
        for file in &self.files {
            validate_object_name(&file.name)?;
            ensure!(
                file.name != ARCHIVE_V2_GENERATION_MANIFEST_FILE,
                "generation manifest cannot list itself"
            );
            ensure!(
                names.insert(file.name.as_str()),
                "duplicate generation file {}",
                file.name
            );
            decode_archive_v2_sha256(&file.sha256)?;
        }
        decode_archive_v2_sha256(&self.generation_digest)?;
        let expected = compute_archive_v2_generation_digest(self)?;
        ensure!(
            self.generation_digest == expected,
            "generation digest is {}, expected {expected}",
            self.generation_digest
        );
        Ok(())
    }

    pub fn file(&self, name: &str) -> Option<&ArchiveV2GenerationFile> {
        self.files.iter().find(|file| file.name == name)
    }

    pub fn required_file(&self, name: &str) -> Result<&ArchiveV2GenerationFile> {
        self.file(name).ok_or_else(|| {
            anyhow::anyhow!("generation manifest does not bind required file {name}")
        })
    }

    pub fn message_wire_profile(&self) -> Result<ArchiveV2MessageWireProfile> {
        let pre = self.file(ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_FILE);
        let post = self.file(ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_FILE);
        let profile = match (pre, post) {
            (Some(_), Some(_)) => bail!("generation binds conflicting message wire profiles"),
            (None, None) => bail!("generation has no message wire-profile marker"),
            (Some(file), None) => {
                validate_marker_binding(
                    file,
                    ArchiveV2MessageWireProfile::PreUnknownInstructionFallbacksV1,
                )?;
                ArchiveV2MessageWireProfile::PreUnknownInstructionFallbacksV1
            }
            (None, Some(file)) => {
                validate_marker_binding(
                    file,
                    ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1,
                )?;
                ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1
            }
        };
        Ok(profile)
    }
}

pub fn archive_v2_message_wire_profile_marker(
    profile: ArchiveV2MessageWireProfile,
) -> ArchiveV2MessageWireProfileMarker {
    match profile {
        ArchiveV2MessageWireProfile::PreUnknownInstructionFallbacksV1 => {
            ArchiveV2MessageWireProfileMarker {
                name: ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_FILE,
                bytes: ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_BYTES,
                sha256: ARCHIVE_V2_PRE_UNKNOWN_FALLBACKS_MARKER_SHA256,
            }
        }
        ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1 => {
            ArchiveV2MessageWireProfileMarker {
                name: ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_FILE,
                bytes: ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_BYTES,
                sha256: ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_SHA256,
            }
        }
    }
}

pub fn compute_archive_v2_generation_digest(
    manifest: &ArchiveV2GenerationManifest,
) -> Result<String> {
    validate_identity("cluster_id", &manifest.cluster_id)?;
    validate_identity("generation_id", &manifest.generation_id)?;
    let file_count = u32::try_from(manifest.files.len())
        .map_err(|_| anyhow::anyhow!("generation has too many files"))?;
    let mut files = manifest.files.iter().collect::<Vec<_>>();
    files.sort_unstable_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));

    let mut hasher = Sha256::new();
    hasher.update(ARCHIVE_V2_GENERATION_DIGEST_DOMAIN);
    hasher.update(manifest.schema_version.to_le_bytes());
    hash_string(&mut hasher, &manifest.cluster_id)?;
    hasher.update(manifest.epoch.to_le_bytes());
    hash_string(&mut hasher, &manifest.generation_id)?;
    hasher.update(manifest.slots_per_epoch.to_le_bytes());
    hasher.update([u8::from(manifest.complete)]);
    hasher.update(file_count.to_le_bytes());
    for file in files {
        validate_object_name(&file.name)?;
        hash_string(&mut hasher, &file.name)?;
        hasher.update(file.size.to_le_bytes());
        hasher.update(decode_archive_v2_sha256(&file.sha256)?);
    }
    Ok(hex_lower(&hasher.finalize()))
}

pub fn decode_archive_v2_sha256(value: &str) -> Result<[u8; 32]> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "SHA-256 must be 64 lowercase hexadecimal characters"
    );
    let mut output = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(output)
}

/// `I5.6` Deterministic previous-epoch hot-prefix seed provenance stored in V3 `generation.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveV3SeedProvenance {
    pub prev_epoch: Option<u64>,
    pub top_n: u32,
    pub key_count: u32,
    pub sha256: String,
}

impl ArchiveV3SeedProvenance {
    pub fn validate(&self) -> Result<()> {
        decode_archive_v2_sha256(&self.sha256)?;
        ensure!(
            self.key_count <= self.top_n,
            "seed key_count {} exceeds top_n {}",
            self.key_count,
            self.top_n
        );
        Ok(())
    }
}

pub const ARCHIVE_V3_PROVENANCE_DIGEST_DOMAIN: &[u8] = b"blockzilla/archive-v3-provenance-v1\0";

/// Canonical `encoder_rules` identifier for Definitive V3 (`BZV3 v5`) archives (`N4`):
/// Frame 1a fee/CU split (`F3`/`P4` + V1 `S3`), typed `ix_compact` (`F2`), canonical `(block,tx,ix)`
/// `vote_hash_registry.bin` (`G1`), and `None`-normalized gap/full-gap empty lists (`G3`/`G4`).
pub const ARCHIVE_V3_ENCODER_RULES_V5_DEFINITIVE: &str = "v5-f1a-fee-g1-g3-g4";
/// Canonical `encoder_rules` identifier for Definitive V3 (`BZSLOF3! v4` + `BZV3 v6`) archives:
/// `40 B` dense slot index with explicit `f1a_len`/`f1b_len`/`c_len`/`main_sig_units`,
/// `[F0][F1a][F2][F1b][F3][main_raw_sigs][C]` span order, SoA Frame 1a, O(1)-reward-skip Frame 2,
/// dedicated Consensus Frame `C` (TowerBFT vote lane + Alpenglow markers), and PQ runway.
pub const ARCHIVE_V3_ENCODER_RULES_V6_DEFINITIVE: &str = "v6-f1a-soa-f2-order-frame-c";
const ARCHIVE_V3_ENCODER_RULES_DIGEST_DOMAIN: &[u8] = b"blockzilla-archive-v3-encoder-rules-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveV3GenerationManifest {
    pub schema_version: u32,
    pub format_version: u32,
    pub cluster_id: String,
    pub epoch: u64,
    pub generation_id: String,
    pub generation_digest: String,
    pub slots_per_epoch: u64,
    pub complete: bool,
    pub zstd_level: i32,
    pub registry_order: String,
    pub tower_sync_canonical: bool,
    pub replay_metadata_provenance: Option<ReplayOverlayProvenance>,
    /// `I5.6` SHA-256 digest of the V2 source epoch inputs (from source manifest or computed over V2 files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_v2_digest: Option<String>,
    /// `I5.6` Deterministic previous-epoch hot-prefix seed provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<ArchiveV3SeedProvenance>,
    /// `I5.6` Converter binary version & git revision (e.g. `0.3.0+abc123def456`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub converter_version: Option<String>,
    /// `I5.6` Inline per-block verification stride (`1` = every block checked, `0` = unchecked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_stride: Option<u64>,
    /// `N4` Canonical encoder rule profile (e.g. `v5-f1a-fee-g1-g3-g4`), bound into `generation_digest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder_rules: Option<String>,
    pub files: Vec<ArchiveV2GenerationFile>,
}

impl ArchiveV3GenerationManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(bytes)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn is_definitive_v3(&self) -> bool {
        self.schema_version == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION
                || self.schema_version == ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
            "unsupported Canonical V3 generation manifest schema_version {}",
            self.schema_version
        );
        let is_definitive = self.is_definitive_v3();
        ensure!(
            self.format_version == ARCHIVE_V3_GENERATION_FORMAT_VERSION,
            "unsupported Canonical V3 format_version {}",
            self.format_version
        );
        ensure!(self.complete, "Canonical V3 generation must be complete");
        ensure!(
            is_valid_archive_v3_zstd_level(self.zstd_level),
            "Canonical V3 zstd_level must be 3, 6, or -1, got {}",
            self.zstd_level
        );
        ensure!(
            is_valid_archive_v3_registry_order(&self.registry_order),
            "Canonical V3 registry_order must be {:?} or {:?}, got {:?}",
            ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED,
            ARCHIVE_V3_REGISTRY_ORDER_FIRST_SEEN,
            self.registry_order
        );
        ensure!(
            self.tower_sync_canonical,
            "Canonical V3 generation must set tower_sync_canonical=true"
        );
        if let Some(prov) = &self.replay_metadata_provenance {
            prov.validate()?;
            ensure!(
                prov.epoch == self.epoch,
                "replay provenance epoch {} != manifest epoch {}",
                prov.epoch,
                self.epoch
            );
        }
        if let Some(src_digest) = &self.source_v2_digest {
            decode_archive_v2_sha256(src_digest)?;
        }
        if let Some(seed) = &self.seed {
            seed.validate()?;
            if let Some(pe) = seed.prev_epoch {
                ensure!(
                    self.epoch > 0 && pe == self.epoch - 1,
                    "seed prev_epoch {pe} inconsistent with manifest epoch {}",
                    self.epoch
                );
            }
        }
        if let Some(ver) = &self.converter_version {
            validate_identity("converter_version", ver)?;
        }
        if let Some(rules) = &self.encoder_rules {
            validate_identity("encoder_rules", rules)?;
        }
        validate_identity("cluster_id", &self.cluster_id)?;
        validate_identity("generation_id", &self.generation_id)?;
        ensure!(self.slots_per_epoch > 0, "slots_per_epoch must be positive");
        self.epoch
            .checked_mul(self.slots_per_epoch)
            .and_then(|start| start.checked_add(self.slots_per_epoch - 1))
            .ok_or_else(|| anyhow::anyhow!("epoch slot range overflows u64"))?;

        let mut names = HashSet::with_capacity(self.files.len());
        for file in &self.files {
            validate_object_name(&file.name)?;
            ensure!(
                file.name != ARCHIVE_V2_GENERATION_MANIFEST_FILE
                    && file.name != ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
                "generation manifest cannot list itself"
            );
            let allowed = if is_definitive {
                is_definitive_v3_allowed_file(self.epoch, &file.name)
            } else {
                is_canonical_v3_allowed_file(self.epoch, &file.name)
            };
            ensure!(
                allowed,
                "Canonical V3 manifest contains disallowed or marker file {}",
                file.name
            );
            ensure!(
                names.insert(file.name.as_str()),
                "duplicate generation file {}",
                file.name
            );
            decode_archive_v2_sha256(&file.sha256)?;
        }
        if is_definitive {
            for req in ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES {
                ensure!(
                    names.contains(req),
                    "Definitive V3 manifest missing required serving file {req}"
                );
            }
            let has_monolithic = names.contains(ARCHIVE_V3_BLOCKS_FILE);
            let mut shard_ids: Vec<u16> = self
                .files
                .iter()
                .filter_map(|f| parse_archive_v3_blocks_shard_file_name(&f.name))
                .collect();
            shard_ids.sort_unstable();
            if has_monolithic {
                ensure!(
                    shard_ids.is_empty(),
                    "Definitive V3 manifest cannot mix monolithic blocks.zstd with sharded blocks-NNN.zstd"
                );
            } else {
                ensure!(
                    !shard_ids.is_empty(),
                    "Definitive V3 manifest missing blocks.zstd or blocks-000.zstd.. shards"
                );
                for (expected, &actual) in shard_ids.iter().enumerate() {
                    ensure!(
                        usize::from(actual) == expected,
                        "Definitive V3 manifest shard sequence gap: expected blocks-{expected:03}.zstd, found blocks-{actual:03}.zstd"
                    );
                }
            }
        } else {
            for req in canonical_v3_required_files(self.epoch) {
                ensure!(
                    names.contains(req),
                    "Canonical V3 manifest missing required file {req}"
                );
            }
        }
        decode_archive_v2_sha256(&self.generation_digest)?;
        let expected = compute_archive_v3_generation_digest(self)?;
        ensure!(
            self.generation_digest == expected,
            "Canonical V3 generation digest is {}, expected {expected}",
            self.generation_digest
        );
        Ok(())
    }

    pub fn file(&self, name: &str) -> Option<&ArchiveV2GenerationFile> {
        self.files.iter().find(|file| file.name == name)
    }

    /// Number of `4 GiB` sharded block files listed in a Definitive V3 manifest (`0` = monolithic `blocks.zstd`).
    pub fn definitive_v3_shard_count(&self) -> u16 {
        self.files
            .iter()
            .filter(|f| parse_archive_v3_blocks_shard_file_name(&f.name).is_some())
            .count() as u16
    }
}

pub fn compute_archive_v3_generation_digest(
    manifest: &ArchiveV3GenerationManifest,
) -> Result<String> {
    validate_identity("cluster_id", &manifest.cluster_id)?;
    validate_identity("generation_id", &manifest.generation_id)?;
    let file_count = u32::try_from(manifest.files.len())
        .map_err(|_| anyhow::anyhow!("generation has too many files"))?;
    let mut files = manifest.files.iter().collect::<Vec<_>>();
    files.sort_unstable_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));

    let mut hasher = Sha256::new();
    hasher.update(ARCHIVE_V3_GENERATION_DIGEST_DOMAIN);
    hasher.update(manifest.schema_version.to_le_bytes());
    hasher.update(manifest.format_version.to_le_bytes());
    hash_string(&mut hasher, &manifest.cluster_id)?;
    hasher.update(manifest.epoch.to_le_bytes());
    hash_string(&mut hasher, &manifest.generation_id)?;
    hasher.update(manifest.slots_per_epoch.to_le_bytes());
    hasher.update([u8::from(manifest.complete)]);
    hasher.update(manifest.zstd_level.to_le_bytes());
    hash_string(&mut hasher, &manifest.registry_order)?;
    hasher.update([u8::from(manifest.tower_sync_canonical)]);
    match &manifest.replay_metadata_provenance {
        None => hasher.update([0u8]),
        Some(prov) => {
            hasher.update([1u8]);
            hash_string(&mut hasher, &prov.replay_git_rev)?;
            hash_string(&mut hasher, &prov.opening_snapshot_blake3)?;
            hash_string(&mut hasher, &prov.closing_snapshot_blake3)?;
            hasher.update(prov.epoch.to_le_bytes());
        }
    }
    hasher.update(file_count.to_le_bytes());
    for file in files {
        validate_object_name(&file.name)?;
        hash_string(&mut hasher, &file.name)?;
        hasher.update(file.size.to_le_bytes());
        hasher.update(decode_archive_v2_sha256(&file.sha256)?);
    }
    if manifest.source_v2_digest.is_some()
        || manifest.seed.is_some()
        || manifest.converter_version.is_some()
        || manifest.verify_stride.is_some()
    {
        hasher.update(ARCHIVE_V3_PROVENANCE_DIGEST_DOMAIN);
        match &manifest.source_v2_digest {
            None => hasher.update([0u8]),
            Some(d) => {
                hasher.update([1u8]);
                hasher.update(decode_archive_v2_sha256(d)?);
            }
        }
        match &manifest.seed {
            None => hasher.update([0u8]),
            Some(seed) => {
                hasher.update([1u8]);
                match seed.prev_epoch {
                    None => hasher.update([0u8]),
                    Some(pe) => {
                        hasher.update([1u8]);
                        hasher.update(pe.to_le_bytes());
                    }
                }
                hasher.update(seed.top_n.to_le_bytes());
                hasher.update(seed.key_count.to_le_bytes());
                hasher.update(decode_archive_v2_sha256(&seed.sha256)?);
            }
        }
        match &manifest.converter_version {
            None => hasher.update([0u8]),
            Some(ver) => {
                validate_identity("converter_version", ver)?;
                hasher.update([1u8]);
                hash_string(&mut hasher, ver)?;
            }
        }
        match manifest.verify_stride {
            None => hasher.update([0u8]),
            Some(stride) => {
                hasher.update([1u8]);
                hasher.update(stride.to_le_bytes());
            }
        }
    }
    if let Some(rules) = &manifest.encoder_rules {
        validate_identity("encoder_rules", rules)?;
        hasher.update(ARCHIVE_V3_ENCODER_RULES_DIGEST_DOMAIN);
        hash_string(&mut hasher, rules)?;
    }
    Ok(hex_lower(&hasher.finalize()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveGenerationManifest {
    V2(ArchiveV2GenerationManifest),
    V3(ArchiveV3GenerationManifest),
}

impl ArchiveGenerationManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        struct SchemaProbe {
            schema_version: u32,
        }
        let probe: SchemaProbe = serde_json::from_slice(bytes)?;
        match probe.schema_version {
            ARCHIVE_V2_GENERATION_MANIFEST_SCHEMA_VERSION => {
                Ok(Self::V2(ArchiveV2GenerationManifest::parse(bytes)?))
            }
            ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION
            | ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION => {
                Ok(Self::V3(ArchiveV3GenerationManifest::parse(bytes)?))
            }
            other => bail!("unsupported generation manifest schema_version {other}"),
        }
    }
}

fn validate_marker_binding(
    file: &ArchiveV2GenerationFile,
    profile: ArchiveV2MessageWireProfile,
) -> Result<()> {
    let marker = archive_v2_message_wire_profile_marker(profile);
    ensure!(
        file.name == marker.name
            && file.size == marker.bytes.len() as u64
            && file.sha256 == marker.sha256,
        "message wire-profile marker binding is not canonical"
    );
    Ok(())
}

fn validate_object_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains('/')
            && !name.contains('\\')
            && !name
                .bytes()
                .any(|byte| byte == 0 || byte.is_ascii_control()),
        "generation file name is not one safe path component"
    );
    Ok(())
}

fn validate_identity(label: &str, value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 4096
            && !value
                .bytes()
                .any(|byte| byte == 0 || byte.is_ascii_control()),
        "{label} is empty, too long, or contains a control character"
    );
    Ok(())
}

fn hash_string(hasher: &mut Sha256, value: &str) -> Result<()> {
    let len = u32::try_from(value.len()).map_err(|_| anyhow::anyhow!("string exceeds u32::MAX"))?;
    hasher.update(len.to_le_bytes());
    hasher.update(value.as_bytes());
    Ok(())
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => unreachable!("hexadecimal input was validated"),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ARCHIVE_V3_ZSTD_LEVEL;

    fn marker_file(profile: ArchiveV2MessageWireProfile) -> ArchiveV2GenerationFile {
        let marker = archive_v2_message_wire_profile_marker(profile);
        ArchiveV2GenerationFile {
            name: marker.name.into(),
            size: marker.bytes.len() as u64,
            sha256: marker.sha256.into(),
        }
    }

    fn manifest(profile: ArchiveV2MessageWireProfile) -> ArchiveV2GenerationManifest {
        let mut manifest = ArchiveV2GenerationManifest {
            schema_version: ARCHIVE_V2_GENERATION_MANIFEST_SCHEMA_VERSION,
            cluster_id: "mainnet-beta".into(),
            epoch: 2,
            generation_id: "generation-a".into(),
            generation_digest: "00".repeat(32),
            slots_per_epoch: 432_000,
            complete: true,
            files: vec![marker_file(profile)],
        };
        manifest.generation_digest = compute_archive_v2_generation_digest(&manifest).unwrap();
        manifest
    }

    #[test]
    fn canonical_markers_select_one_exact_profile() {
        for profile in [
            ArchiveV2MessageWireProfile::PreUnknownInstructionFallbacksV1,
            ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1,
        ] {
            let manifest = manifest(profile);
            assert_eq!(manifest.message_wire_profile().unwrap(), profile);
            let bytes = serde_json::to_vec(&manifest).unwrap();
            assert_eq!(
                ArchiveV2GenerationManifest::parse(&bytes).unwrap(),
                manifest
            );
        }
    }

    #[test]
    fn marker_constants_match_their_bytes() {
        for profile in [
            ArchiveV2MessageWireProfile::PreUnknownInstructionFallbacksV1,
            ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1,
        ] {
            let marker = archive_v2_message_wire_profile_marker(profile);
            assert_eq!(hex_lower(&Sha256::digest(marker.bytes)), marker.sha256);
        }
    }

    #[test]
    fn missing_conflicting_and_malformed_markers_fail_closed() {
        let mut missing = manifest(ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1);
        missing.files.clear();
        missing.generation_digest = compute_archive_v2_generation_digest(&missing).unwrap();
        assert!(missing.message_wire_profile().is_err());

        let mut conflicting =
            manifest(ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1);
        conflicting.files.push(marker_file(
            ArchiveV2MessageWireProfile::PreUnknownInstructionFallbacksV1,
        ));
        conflicting.generation_digest = compute_archive_v2_generation_digest(&conflicting).unwrap();
        assert!(conflicting.message_wire_profile().is_err());

        let mut malformed =
            manifest(ArchiveV2MessageWireProfile::PostUnknownInstructionFallbacksV1);
        malformed.files[0].size += 1;
        malformed.generation_digest = compute_archive_v2_generation_digest(&malformed).unwrap();
        assert!(malformed.message_wire_profile().is_err());
    }

    #[test]
    fn v3_manifest_roundtrip_and_strict_file_rules() {
        let files: Vec<ArchiveV2GenerationFile> = canonical_v3_required_files(5)
            .into_iter()
            .map(|name| ArchiveV2GenerationFile {
                name: name.to_owned(),
                size: 123,
                sha256: "ab".repeat(32),
            })
            .collect();
        let mut v3 = ArchiveV3GenerationManifest {
            schema_version: ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION,
            format_version: ARCHIVE_V3_GENERATION_FORMAT_VERSION,
            cluster_id: "mainnet-beta".into(),
            epoch: 5,
            generation_id: "e5-v3".into(),
            generation_digest: "00".repeat(32),
            slots_per_epoch: 432_000,
            complete: true,
            zstd_level: ARCHIVE_V3_ZSTD_LEVEL,
            registry_order: ARCHIVE_V3_REGISTRY_ORDER_USAGE_SORTED.into(),
            tower_sync_canonical: true,
            replay_metadata_provenance: None,
            source_v2_digest: None,
            seed: None,
            converter_version: None,
            verify_stride: None,
            encoder_rules: None,
            files,
        };
        v3.generation_digest = compute_archive_v3_generation_digest(&v3).unwrap();
        let encoded = serde_json::to_vec(&v3).unwrap();
        assert_eq!(
            ArchiveGenerationManifest::parse(&encoded).unwrap(),
            ArchiveGenerationManifest::V3(v3.clone())
        );

        // Reject missing file
        let mut missing = v3.clone();
        missing.files.pop();
        missing.generation_digest = compute_archive_v3_generation_digest(&missing).unwrap();
        assert!(missing.validate().is_err());

        // Reject marker file
        let mut with_marker = v3;
        with_marker.files.push(ArchiveV2GenerationFile {
            name: ARCHIVE_V2_POST_UNKNOWN_FALLBACKS_MARKER_FILE.into(),
            size: 10,
            sha256: "cd".repeat(32),
        });
        with_marker.generation_digest = compute_archive_v3_generation_digest(&with_marker).unwrap();
        assert!(with_marker.validate().is_err());
    }
}
