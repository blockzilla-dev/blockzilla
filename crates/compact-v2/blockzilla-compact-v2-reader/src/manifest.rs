use std::collections::HashSet;

use blockzilla_archive_v2::{
    ARCHIVE_V3_BLOCKS_FILE, ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE,
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION,
    ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES, ARCHIVE_V3_GENERATION_FORMAT_VERSION,
    ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION, ARCHIVE_V3_SLOT_OFFSETS_FILE,
    ArchiveV2GenerationFile, ArchiveV3GenerationManifest, ArchiveV3SeedProvenance,
    ReplayOverlayProvenance, compute_archive_v3_generation_digest,
    parse_archive_v3_blocks_shard_file_name,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub const GENERATION_MANIFEST_FILE: &str = "archive-v2-generation.json";
pub const DEFINITIVE_V3_GENERATION_MANIFEST_FILE: &str =
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_FILE;
pub const GENERATION_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const CANONICAL_V3_GENERATION_MANIFEST_SCHEMA_VERSION: u32 =
    ARCHIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION;
pub const DEFINITIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION: u32 =
    ARCHIVE_V3_DEFINITIVE_GENERATION_MANIFEST_SCHEMA_VERSION;
pub const GENERATION_DIGEST_DOMAIN: &[u8] = b"blockzilla/archive-v2-generation\0";

pub const BLOCKS_FILE: &str = blockzilla_archive_v2::ARCHIVE_V2_BLOCKS_FILE;
pub const BLOCK_INDEX_FILE: &str = blockzilla_archive_v2::ARCHIVE_V2_BLOCK_INDEX_FILE;
pub const META_FILE: &str = blockzilla_archive_v2::ARCHIVE_V2_META_FILE;
pub const GENESIS_BIN_FILE: &str = blockzilla_archive_v2::ARCHIVE_V2_GENESIS_BIN_FILE;
pub const REGISTRY_FILE: &str = blockzilla_archive_v2::ARCHIVE_V2_PUBKEY_REGISTRY_FILE;
pub const SIGNATURES_FILE: &str = blockzilla_archive_v2::ARCHIVE_V2_SIGNATURES_FILE;
pub const V3_BLOCKS_FILE: &str = ARCHIVE_V3_BLOCKS_FILE;
pub const V3_SLOT_OFFSETS_FILE: &str = ARCHIVE_V3_SLOT_OFFSETS_FILE;

pub const REQUIRED_GENERATION_FILES: [&str; 4] =
    [BLOCKS_FILE, BLOCK_INDEX_FILE, META_FILE, REGISTRY_FILE];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_version: Option<u32>,
    pub cluster_id: String,
    pub epoch: u64,
    pub generation_id: String,
    pub generation_digest: String,
    pub slots_per_epoch: u64,
    pub complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zstd_level: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_order: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tower_sync_canonical: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_metadata_provenance: Option<ReplayOverlayProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_v2_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<ArchiveV3SeedProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub converter_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_stride: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoder_rules: Option<String>,
    pub files: Vec<GenerationFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

impl GenerationManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|error| Error::InvalidManifest(format!("JSON decode failed: {error}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub const fn is_canonical_v3(&self) -> bool {
        self.schema_version == CANONICAL_V3_GENERATION_MANIFEST_SCHEMA_VERSION
            || self.schema_version == DEFINITIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION
    }

    pub const fn is_definitive_v3(&self) -> bool {
        self.schema_version == DEFINITIVE_V3_GENERATION_MANIFEST_SCHEMA_VERSION
    }

    pub const fn has_replay_metadata_provenance(&self) -> bool {
        self.replay_metadata_provenance.is_some()
    }

    pub fn to_v3_manifest(&self) -> Result<ArchiveV3GenerationManifest> {
        if !self.is_canonical_v3() {
            return Err(Error::InvalidManifest(format!(
                "manifest schema_version {} is not Canonical V3 ({})",
                self.schema_version, CANONICAL_V3_GENERATION_MANIFEST_SCHEMA_VERSION
            )));
        }
        let format_version = self.format_version.ok_or_else(|| {
            Error::InvalidManifest("Canonical V3 manifest missing format_version".into())
        })?;
        let zstd_level = self.zstd_level.ok_or_else(|| {
            Error::InvalidManifest("Canonical V3 manifest missing zstd_level".into())
        })?;
        let registry_order = self.registry_order.clone().ok_or_else(|| {
            Error::InvalidManifest("Canonical V3 manifest missing registry_order".into())
        })?;
        let tower_sync_canonical = self.tower_sync_canonical.ok_or_else(|| {
            Error::InvalidManifest("Canonical V3 manifest missing tower_sync_canonical".into())
        })?;
        if format_version != ARCHIVE_V3_GENERATION_FORMAT_VERSION {
            return Err(Error::InvalidManifest(format!(
                "unsupported Canonical V3 format_version {format_version}"
            )));
        }
        Ok(ArchiveV3GenerationManifest {
            schema_version: self.schema_version,
            format_version,
            cluster_id: self.cluster_id.clone(),
            epoch: self.epoch,
            generation_id: self.generation_id.clone(),
            generation_digest: self.generation_digest.clone(),
            slots_per_epoch: self.slots_per_epoch,
            complete: self.complete,
            zstd_level,
            registry_order,
            tower_sync_canonical,
            replay_metadata_provenance: self.replay_metadata_provenance.clone(),
            source_v2_digest: self.source_v2_digest.clone(),
            seed: self.seed.clone(),
            converter_version: self.converter_version.clone(),
            verify_stride: self.verify_stride,
            encoder_rules: self.encoder_rules.clone(),
            files: self
                .files
                .iter()
                .map(|file| ArchiveV2GenerationFile {
                    name: file.name.clone(),
                    size: file.size,
                    sha256: file.sha256.clone(),
                })
                .collect(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.is_canonical_v3() {
            let v3 = self.to_v3_manifest()?;
            return v3
                .validate()
                .map_err(|error| Error::InvalidManifest(error.to_string()));
        }
        if self.schema_version != GENERATION_MANIFEST_SCHEMA_VERSION {
            return Err(Error::InvalidManifest(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.format_version.is_some()
            || self.zstd_level.is_some()
            || self.registry_order.is_some()
            || self.tower_sync_canonical.is_some()
            || self.replay_metadata_provenance.is_some()
            || self.source_v2_digest.is_some()
            || self.seed.is_some()
            || self.converter_version.is_some()
            || self.encoder_rules.is_some()
            || self.verify_stride.is_some()
        {
            return Err(Error::InvalidManifest(
                "schema_version 1 manifest cannot carry Canonical V3 fields".into(),
            ));
        }
        validate_identity("cluster_id", &self.cluster_id)?;
        validate_identity("generation_id", &self.generation_id)?;
        if self.slots_per_epoch == 0 {
            return Err(Error::InvalidManifest(
                "slots_per_epoch must be greater than zero".into(),
            ));
        }
        self.epoch
            .checked_mul(self.slots_per_epoch)
            .and_then(|start| start.checked_add(self.slots_per_epoch - 1))
            .ok_or_else(|| Error::InvalidManifest("epoch slot range overflows u64".into()))?;

        let mut names = HashSet::with_capacity(self.files.len());
        for file in &self.files {
            validate_object_name(&file.name)
                .map_err(|message| Error::InvalidManifest(message.to_string()))?;
            if file.name == GENERATION_MANIFEST_FILE {
                return Err(Error::InvalidManifest(format!(
                    "{} cannot list itself in files[]",
                    GENERATION_MANIFEST_FILE
                )));
            }
            if !names.insert(file.name.as_str()) {
                return Err(Error::InvalidManifest(format!(
                    "duplicate file entry {}",
                    file.name
                )));
            }
            decode_sha256(&file.sha256).map_err(Error::InvalidManifest)?;
        }

        decode_sha256(&self.generation_digest).map_err(Error::InvalidManifest)?;
        let expected = compute_generation_digest(self)?;
        if self.generation_digest != expected {
            return Err(Error::InvalidManifest(format!(
                "generation_digest is {}, expected {}",
                self.generation_digest, expected
            )));
        }
        Ok(())
    }

    pub fn file(&self, name: &str) -> Option<&GenerationFile> {
        self.files.iter().find(|file| file.name == name)
    }

    pub fn required_file(&self, name: &str) -> Result<&GenerationFile> {
        self.file(name)
            .ok_or_else(|| Error::MissingFile(name.to_owned()))
    }

    pub fn epoch_start_slot(&self) -> u64 {
        // validate() proves this multiplication cannot overflow.
        self.epoch * self.slots_per_epoch
    }

    pub fn epoch_end_slot(&self) -> u64 {
        self.epoch_start_slot() + self.slots_per_epoch - 1
    }
}

/// Compute the non-circular generation identity digest.
///
/// The exact preimage is:
///
/// 1. `blockzilla/archive-v2-generation\0`;
/// 2. schema version as little-endian `u32`;
/// 3. cluster id as little-endian `u32` byte length followed by UTF-8 bytes;
/// 4. epoch as little-endian `u64`;
/// 5. generation id in the same length-prefixed UTF-8 form;
/// 6. slots per epoch as little-endian `u64`;
/// 7. complete as one `0` or `1` byte;
/// 8. file count as little-endian `u32`;
/// 9. files sorted by raw UTF-8 name bytes, each encoded as length-prefixed name,
///    little-endian `u64` size, and the 32 decoded SHA-256 bytes.
///
/// `generation_digest` itself is deliberately excluded.
pub fn compute_generation_digest(manifest: &GenerationManifest) -> Result<String> {
    if manifest.is_canonical_v3() {
        let v3 = manifest.to_v3_manifest()?;
        return compute_archive_v3_generation_digest(&v3)
            .map_err(|error| Error::InvalidManifest(error.to_string()));
    }
    validate_identity("cluster_id", &manifest.cluster_id)?;
    validate_identity("generation_id", &manifest.generation_id)?;
    let file_count = u32::try_from(manifest.files.len())
        .map_err(|_| Error::InvalidManifest("too many file entries".into()))?;
    let mut files: Vec<&GenerationFile> = manifest.files.iter().collect();
    files.sort_unstable_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));

    let mut hasher = Sha256::new();
    hasher.update(GENERATION_DIGEST_DOMAIN);
    hasher.update(manifest.schema_version.to_le_bytes());
    hash_string(&mut hasher, &manifest.cluster_id)?;
    hasher.update(manifest.epoch.to_le_bytes());
    hash_string(&mut hasher, &manifest.generation_id)?;
    hasher.update(manifest.slots_per_epoch.to_le_bytes());
    hasher.update([u8::from(manifest.complete)]);
    hasher.update(file_count.to_le_bytes());
    for file in files {
        validate_object_name(&file.name)
            .map_err(|message| Error::InvalidManifest(message.to_string()))?;
        hash_string(&mut hasher, &file.name)?;
        hasher.update(file.size.to_le_bytes());
        hasher.update(decode_sha256(&file.sha256).map_err(Error::InvalidManifest)?);
    }
    Ok(hex_lower(&hasher.finalize()))
}

/// Caller-supplied identity for one operator-trusted local reader set.
///
/// Used only by [`crate::ArchiveReader::open_trusted`], for sources the
/// caller already trusts, such as a local NAS directory. It is not a
/// publication manifest and it does not contain content digests. The caller
/// must change `generation_id` when it replaces the local reader set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedGenerationIdentity {
    pub cluster_id: String,
    pub epoch: u64,
    pub generation_id: String,
    pub slots_per_epoch: u64,
}

/// One exact-size file entry in an operator-trusted local descriptor.
///
/// This type has no digest field by design. It records the file identity that
/// the pinned local source admitted at open time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorTrustedLocalFile {
    pub name: String,
    pub size: u64,
}

/// Runtime descriptor for one operator-trusted local Compact V2 reader set.
///
/// The SDK builds this value from caller-supplied identity and file sizes read
/// through the pinned directory source. It is separate from
/// [`GenerationManifest`]. It is not serialized, published, or used as an
/// epoch seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorTrustedLocalDescriptor {
    pub identity: TrustedGenerationIdentity,
    pub files: Vec<OperatorTrustedLocalFile>,
}

impl OperatorTrustedLocalDescriptor {
    pub(crate) fn new(
        identity: TrustedGenerationIdentity,
        files: Vec<(String, u64)>,
    ) -> Result<Self> {
        let descriptor = Self {
            identity,
            files: files
                .into_iter()
                .map(|(name, size)| OperatorTrustedLocalFile { name, size })
                .collect(),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn validate(&self) -> Result<()> {
        validate_local_identity("cluster_id", &self.identity.cluster_id)?;
        validate_local_identity("generation_id", &self.identity.generation_id)?;
        if self.identity.slots_per_epoch == 0 {
            return Err(Error::InvalidLocalDescriptor(
                "slots_per_epoch must be greater than zero".into(),
            ));
        }
        self.identity
            .epoch
            .checked_mul(self.identity.slots_per_epoch)
            .and_then(|start| start.checked_add(self.identity.slots_per_epoch - 1))
            .ok_or_else(|| {
                Error::InvalidLocalDescriptor("epoch slot range overflows u64".into())
            })?;

        let mut names = HashSet::with_capacity(self.files.len());
        for file in &self.files {
            validate_object_name(&file.name)
                .map_err(|message| Error::InvalidLocalDescriptor(message.to_owned()))?;
            if file.name == GENERATION_MANIFEST_FILE
                || file.name == DEFINITIVE_V3_GENERATION_MANIFEST_FILE
            {
                return Err(Error::InvalidLocalDescriptor(format!(
                    "{} is not a local descriptor input",
                    file.name
                )));
            }
            if !names.insert(file.name.as_str()) {
                return Err(Error::InvalidLocalDescriptor(format!(
                    "duplicate file entry {}",
                    file.name
                )));
            }
        }
        if self.file(V3_SLOT_OFFSETS_FILE).is_some() {
            for required in ARCHIVE_V3_DEFINITIVE_SERVING_NON_BLOCK_REQUIRED_FILES {
                self.required_file(required)?;
            }
            let has_monolithic = self.file(V3_BLOCKS_FILE).is_some();
            let mut shard_ids: Vec<u16> = self
                .files
                .iter()
                .filter_map(|f| parse_archive_v3_blocks_shard_file_name(&f.name))
                .collect();
            shard_ids.sort_unstable();
            if has_monolithic {
                if !shard_ids.is_empty() {
                    return Err(Error::InvalidLocalDescriptor(
                        "Definitive V3 local descriptor cannot mix blocks.zstd with blocks-NNN.zstd shards"
                            .into(),
                    ));
                }
            } else {
                if shard_ids.is_empty() {
                    return Err(Error::MissingLocalFile(V3_BLOCKS_FILE.to_owned()));
                }
                for (expected, &actual) in shard_ids.iter().enumerate() {
                    if usize::from(actual) != expected {
                        return Err(Error::InvalidLocalDescriptor(format!(
                            "Definitive V3 shard sequence gap: expected blocks-{expected:03}.zstd, found blocks-{actual:03}.zstd"
                        )));
                    }
                }
            }
        } else {
            for required in REQUIRED_GENERATION_FILES {
                self.required_file(required)?;
            }
        }
        Ok(())
    }

    pub fn file(&self, name: &str) -> Option<&OperatorTrustedLocalFile> {
        self.files.iter().find(|file| file.name == name)
    }

    pub fn required_file(&self, name: &str) -> Result<&OperatorTrustedLocalFile> {
        self.file(name)
            .ok_or_else(|| Error::MissingLocalFile(name.to_owned()))
    }

    pub fn epoch_start_slot(&self) -> u64 {
        self.identity.epoch * self.identity.slots_per_epoch
    }
}

fn validate_local_identity(field: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidLocalDescriptor(format!("{field} is empty")));
    }
    if value.len() > 4096
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(Error::InvalidLocalDescriptor(format!(
            "{field} is too long or contains a control character"
        )));
    }
    Ok(())
}

pub(crate) use blockzilla_source::validate_object_name;

pub(crate) fn decode_sha256(value: &str) -> std::result::Result<[u8; 32], String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!(
            "SHA-256 must be exactly 64 lowercase hexadecimal characters: {value}"
        ));
    }
    let mut out = [0u8; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        out[index] = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }
    Ok(out)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn validate_identity(field: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidManifest(format!("{field} is empty")));
    }
    if value.len() > 4096
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(Error::InvalidManifest(format!(
            "{field} is too long or contains a control character"
        )));
    }
    Ok(())
}

fn hash_string(hasher: &mut Sha256, value: &str) -> Result<()> {
    let len = u32::try_from(value.len())
        .map_err(|_| Error::InvalidManifest("string exceeds u32::MAX".into()))?;
    hasher.update(len.to_le_bytes());
    hasher.update(value.as_bytes());
    Ok(())
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => unreachable!("decode_sha256 validates lowercase hexadecimal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_digest_is_file_order_independent_and_non_circular() {
        let mut manifest = GenerationManifest {
            schema_version: 1,
            format_version: None,
            cluster_id: "mainnet-beta".into(),
            epoch: 999,
            generation_id: "generation-a".into(),
            generation_digest: "0".repeat(64),
            slots_per_epoch: 432_000,
            complete: true,
            zstd_level: None,
            registry_order: None,
            tower_sync_canonical: None,
            replay_metadata_provenance: None,
            source_v2_digest: None,
            seed: None,
            converter_version: None,
            encoder_rules: None,
            verify_stride: None,
            files: vec![
                GenerationFile {
                    name: "z".into(),
                    size: 3,
                    sha256: "11".repeat(32),
                },
                GenerationFile {
                    name: "a".into(),
                    size: 7,
                    sha256: "22".repeat(32),
                },
            ],
        };
        let first = compute_generation_digest(&manifest).unwrap();
        manifest.generation_digest = "f".repeat(64);
        manifest.files.swap(0, 1);
        assert_eq!(compute_generation_digest(&manifest).unwrap(), first);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn manifest_rejects_path_traversal_and_uppercase_hashes() {
        assert!(validate_object_name("../registry.bin").is_err());
        assert!(decode_sha256(&"AA".repeat(32)).is_err());
    }

    #[test]
    fn manifest_rejects_circular_manifest_file_entry() {
        let mut manifest = GenerationManifest {
            schema_version: 1,
            format_version: None,
            cluster_id: "mainnet-beta".into(),
            epoch: 1,
            generation_id: "generation-a".into(),
            generation_digest: "0".repeat(64),
            slots_per_epoch: 432_000,
            complete: true,
            zstd_level: None,
            registry_order: None,
            tower_sync_canonical: None,
            replay_metadata_provenance: None,
            source_v2_digest: None,
            seed: None,
            converter_version: None,
            encoder_rules: None,
            verify_stride: None,
            files: vec![GenerationFile {
                name: GENERATION_MANIFEST_FILE.into(),
                size: 1,
                sha256: "11".repeat(32),
            }],
        };
        manifest.generation_digest = compute_generation_digest(&manifest).unwrap();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn v3_manifest_roundtrip_and_tamper_rejection() {
        use blockzilla_archive_v2::canonical_v3_required_files;

        let files: Vec<GenerationFile> = canonical_v3_required_files(1)
            .into_iter()
            .map(|name| GenerationFile {
                name: name.to_owned(),
                size: 16,
                sha256: "ab".repeat(32),
            })
            .collect();
        let mut manifest = GenerationManifest {
            schema_version: CANONICAL_V3_GENERATION_MANIFEST_SCHEMA_VERSION,
            format_version: Some(ARCHIVE_V3_GENERATION_FORMAT_VERSION),
            cluster_id: "mainnet-beta".into(),
            epoch: 1,
            generation_id: "v3-epoch-1".into(),
            generation_digest: "0".repeat(64),
            slots_per_epoch: 432_000,
            complete: true,
            zstd_level: Some(3),
            registry_order: Some("usage-sorted".into()),
            tower_sync_canonical: Some(true),
            replay_metadata_provenance: None,
            source_v2_digest: None,
            seed: None,
            converter_version: None,
            encoder_rules: None,
            verify_stride: None,
            files,
        };
        manifest.generation_digest = compute_generation_digest(&manifest).unwrap();
        let json = serde_json::to_vec(&manifest).unwrap();
        let parsed = GenerationManifest::parse(&json).unwrap();
        assert!(parsed.is_canonical_v3());
        assert_eq!(parsed, manifest);

        let mut tampered = parsed;
        tampered.zstd_level = Some(1);
        assert!(tampered.validate().is_err());
    }
}
