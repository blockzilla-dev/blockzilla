//! Small publisher-owned locator catalog. It contains no block payloads.
use crate::recent::RecentMetadata;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use blockzilla_bank_stream_v2::{self as v2, SourceIdentity};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeArchiveObjectV1 {
    pub key: String,
    pub etag: String,
    pub length: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeArchiveV1 {
    pub version: u16,
    pub producer_generation: String,
    pub metadata: RecentMetadata,
    pub root_frame_base64: String,
    pub frame: NativeArchiveObjectV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    version: u16,
    source: SourceIdentity,
    producer_generation: String,
    prefix: String,
}

impl NativeArchiveV1 {
    pub fn validate(&self, source: &SourceIdentity, generation: &str, slot: u64) -> Result<()> {
        let metadata = &self.metadata;
        ensure!(
            self.version == 1
                && self.producer_generation == generation
                && v2::is_digest(generation),
            "native_archive_generation_changed"
        );
        ensure!(
            metadata.version == 1
                && metadata.slot == slot
                && slot <= v2::SAFE
                && metadata.bank_id <= v2::SAFE
                && metadata.parent_slot < slot
                && metadata.commitment == "finalized"
                && &metadata.source == source,
            "native_archive_identity_changed"
        );
        let (session, sequence, sha) = v2::parse_cursor(&metadata.cursor)?;
        ensure!(
            session == source.session_id
                && sequence > 0
                && sha == metadata.frame_sha256
                && v2::is_digest(sha),
            "native_archive_cursor_changed"
        );
        ensure!(
            self.frame.sha256 == metadata.frame_sha256
                && (16..=v2::MAX_FRAME as u64).contains(&self.frame.length),
            "native_archive_frame_changed"
        );
        ensure!(
            self.frame.key
                == format!(
                    "native-stream/bank-v2/{}/frames/{}.bin",
                    source.session_id, self.frame.sha256
                ),
            "native_archive_key_changed"
        );
        let etag = self.frame.etag.as_bytes();
        ensure!(
            (3..=258).contains(&etag.len())
                && etag[0] == b'"'
                && etag[etag.len() - 1] == b'"'
                && etag[1..etag.len() - 1]
                    .iter()
                    .all(|b| b.is_ascii_graphic() && *b != b'"' && *b != b'\\'),
            "native_archive_etag_invalid"
        );
        ensure!(
            self.root_frame_base64.len() <= 5462,
            "native_archive_root_too_large"
        );
        let raw = URL_SAFE_NO_PAD.decode(&self.root_frame_base64)?;
        ensure!(
            raw.len() <= 4096 && URL_SAFE_NO_PAD.encode(&raw) == self.root_frame_base64,
            "native_archive_root_invalid"
        );
        let root = v2::decode(raw.into())?;
        let event = &root.envelope.event;
        ensure!(
            root.source == *source
                && event.kind == "root"
                && event.bank.slot == slot
                && event.bank.bank_id == metadata.bank_id
                && event.bank.parent_slot == metadata.parent_slot
                && event.bank.blockhash == v2::hash(&metadata.blockhash)?
                && event.bank.parent_blockhash == v2::hash(&metadata.parent_blockhash)?
                && event.payload_frame_sha256.as_deref() == Some(metadata.frame_sha256.as_str()),
            "native_archive_root_changed"
        );
        Ok(())
    }
}

pub fn read(
    path: &Path,
    source: &SourceIdentity,
    generation: &str,
    slot: u64,
) -> Result<Option<NativeArchiveV1>> {
    ensure!(
        path.is_absolute()
            && std::fs::symlink_metadata(path)?.is_file()
            && path.canonicalize()? == path,
        "native_archive_catalog_unavailable"
    );
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    // Read the descriptor and selected locator from one read-only snapshot.
    db.execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN;")?;
    let binding: Binding = serde_json::from_str(
        &record(
            &db,
            "SELECT length(CAST(record AS BLOB)),record FROM meta WHERE id=1",
            None,
        )?
        .context("native_archive_binding_unavailable")?,
    )?;
    ensure!(
        binding.version == 1
            && binding.source == *source
            && binding.producer_generation == generation
            && binding.prefix == format!("native-stream/bank-v2/{}", source.session_id),
        "native_archive_binding_changed"
    );
    let Some(raw) = record(
        &db,
        "SELECT length(CAST(record AS BLOB)),record FROM finalized WHERE slot=?1",
        Some(slot),
    )?
    else {
        return Ok(None);
    };
    let value: NativeArchiveV1 = serde_json::from_str(&raw)?;
    value.validate(source, generation, slot)?;
    Ok(Some(value))
}

fn record(db: &Connection, sql: &str, slot: Option<u64>) -> Result<Option<String>> {
    let mut query = db.prepare(sql)?;
    let mut rows = if let Some(slot) = slot {
        query.query([slot])?
    } else {
        query.query([])?
    };
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let length: u64 = row.get(0)?;
    ensure!(length <= 16384, "native_archive_record_too_large");
    let raw: String = row.get(1)?;
    ensure!(rows.next()?.is_none(), "native_archive_record_ambiguous");
    Ok(Some(raw))
}

