//! Replay metadata overlay (`BZRMO001`) for deterministic `zilla-runtime` backfill.
//!
//! An overlay stream records transaction-level metadata, inner instructions,
//! logs, and token balances produced by deterministic replay. The Canonical V3
//! upgrader merges overlay fields only where source records were absent or
//! empty, and stamps provenance bits `11..=14` onto `ArchiveV2HotTxRow.flags`.

use std::io::{Read, Write};

use anyhow::{Context, Result, bail, ensure};
use blockzilla_compact::CompactMetaV1;
use blockzilla_primitives::{WincodeLeb128FramedReader, WincodeLeb128FramedWriter};
use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};

use super::ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS;

pub const REPLAY_METADATA_OVERLAY_MAGIC: [u8; 8] = *b"BZRMO001";
pub const REPLAY_METADATA_OVERLAY_VERSION: u16 = 1;
pub const REPLAY_METADATA_OVERLAY_HEADER_LEN: u16 = 12;

/// Provenance identifying the deterministic replay run that produced an overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, SchemaRead, SchemaWrite)]
#[serde(deny_unknown_fields)]
pub struct ReplayOverlayProvenance {
    pub replay_git_rev: String,
    pub opening_snapshot_blake3: String,
    pub closing_snapshot_blake3: String,
    pub epoch: u64,
}

impl ReplayOverlayProvenance {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.replay_git_rev.trim().is_empty(),
            "replay overlay replay_git_rev must not be empty"
        );
        validate_hex_digest("opening_snapshot_blake3", &self.opening_snapshot_blake3)?;
        validate_hex_digest("closing_snapshot_blake3", &self.closing_snapshot_blake3)?;
        Ok(())
    }
}

fn validate_hex_digest(label: &str, value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "replay overlay {label} must be 64 lowercase hexadecimal characters"
    );
    Ok(())
}

/// One transaction-scoped replay metadata backfill record.
#[derive(Debug, Serialize, Deserialize, SchemaRead, SchemaWrite)]
pub struct ReplayMetadataOverlayRecord {
    pub slot: u64,
    pub tx_index: u32,
    pub field_mask: u32,
    pub meta: CompactMetaV1,
}

impl ReplayMetadataOverlayRecord {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.field_mask != 0 && (self.field_mask & !ARCHIVE_V3_REPLAY_PROVENANCE_TX_FLAGS) == 0,
            "replay overlay record ({}, {}) has invalid field_mask {:#x}",
            self.slot,
            self.tx_index,
            self.field_mask
        );
        Ok(())
    }
}

pub struct ReplayMetadataOverlayWriter<W: Write> {
    framed: WincodeLeb128FramedWriter<W>,
    last_coord: Option<(u64, u32)>,
}

impl<W: Write> ReplayMetadataOverlayWriter<W> {
    pub fn new(mut writer: W, provenance: &ReplayOverlayProvenance) -> Result<Self> {
        provenance.validate()?;
        writer.write_all(&REPLAY_METADATA_OVERLAY_MAGIC)?;
        writer.write_all(&REPLAY_METADATA_OVERLAY_VERSION.to_le_bytes())?;
        writer.write_all(&REPLAY_METADATA_OVERLAY_HEADER_LEN.to_le_bytes())?;
        let mut framed = WincodeLeb128FramedWriter::new(writer);
        framed
            .write(provenance)
            .context("write replay overlay provenance")?;
        Ok(Self {
            framed,
            last_coord: None,
        })
    }

    pub fn write_record(&mut self, record: &ReplayMetadataOverlayRecord) -> Result<()> {
        record.validate()?;
        let coord = (record.slot, record.tx_index);
        if let Some(prev) = self.last_coord {
            ensure!(
                coord > prev,
                "replay overlay coordinates must strictly increase: {:?} after {:?}",
                coord,
                prev
            );
        }
        self.framed
            .write(record)
            .with_context(|| format!("write replay overlay record {:?}", coord))?;
        self.last_coord = Some(coord);
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        self.framed.flush().context("flush replay overlay")?;
        Ok(self.framed.into_inner())
    }
}

pub struct ReplayMetadataOverlayReader<R: Read> {
    framed: WincodeLeb128FramedReader<R>,
    provenance: ReplayOverlayProvenance,
    last_coord: Option<(u64, u32)>,
}

impl<R: Read> ReplayMetadataOverlayReader<R> {
    pub fn open(mut reader: R) -> Result<Self> {
        let mut header = [0u8; REPLAY_METADATA_OVERLAY_HEADER_LEN as usize];
        reader
            .read_exact(&mut header)
            .context("read replay overlay header")?;
        ensure!(
            header[..8] == REPLAY_METADATA_OVERLAY_MAGIC,
            "invalid replay overlay magic"
        );
        let version = u16::from_le_bytes(header[8..10].try_into().unwrap());
        ensure!(
            version == REPLAY_METADATA_OVERLAY_VERSION,
            "unsupported replay overlay version {version}"
        );
        let header_len = u16::from_le_bytes(header[10..12].try_into().unwrap());
        ensure!(
            header_len == REPLAY_METADATA_OVERLAY_HEADER_LEN,
            "invalid replay overlay header length {header_len}"
        );

        let mut framed = WincodeLeb128FramedReader::new(reader);
        let (_, provenance): (usize, ReplayOverlayProvenance) = framed
            .read()?
            .context("replay overlay missing provenance header")?;
        provenance.validate()?;
        Ok(Self {
            framed,
            provenance,
            last_coord: None,
        })
    }

    pub fn provenance(&self) -> &ReplayOverlayProvenance {
        &self.provenance
    }

    pub fn read_record(&mut self) -> Result<Option<ReplayMetadataOverlayRecord>> {
        let Some((_, record)) = self.framed.read::<ReplayMetadataOverlayRecord>()? else {
            return Ok(None);
        };
        record.validate()?;
        let coord = (record.slot, record.tx_index);
        if let Some(prev) = self.last_coord {
            ensure!(
                coord > prev,
                "replay overlay coordinates must strictly increase: {:?} after {:?}",
                coord,
                prev
            );
        }
        self.last_coord = Some(coord);
        Ok(Some(record))
    }

    pub fn read_all(self) -> Result<(ReplayOverlayProvenance, Vec<ReplayMetadataOverlayRecord>)> {
        self.read_all_for_slots_per_epoch(432_000)
    }

    pub fn read_all_for_slots_per_epoch(
        mut self,
        slots_per_epoch: u64,
    ) -> Result<(ReplayOverlayProvenance, Vec<ReplayMetadataOverlayRecord>)> {
        ensure!(slots_per_epoch > 0, "slots_per_epoch must be positive");
        let mut records = Vec::new();
        while let Some(rec) = self.read_record()? {
            if rec.slot / slots_per_epoch != self.provenance.epoch {
                bail!(
                    "replay overlay slot {} does not match provenance epoch {} (slots_per_epoch={})",
                    rec.slot,
                    self.provenance.epoch,
                    slots_per_epoch
                );
            }
            records.push(rec);
        }
        Ok((self.provenance, records))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::{
        ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED, ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
    };

    fn sample_meta() -> CompactMetaV1 {
        CompactMetaV1 {
            err: None,
            fee: 5000,
            pre_balances: vec![10_000, 0],
            post_balances: vec![4_000, 1_000],
            inner_instructions: None,
            logs: None,
            pre_token_balances: Vec::new(),
            post_token_balances: Vec::new(),
            rewards: Vec::new(),
            loaded_writable_addresses: Vec::new(),
            loaded_readonly_addresses: Vec::new(),
            return_data: None,
            compute_units_consumed: Some(150),
            cost_units: None,
        }
    }

    fn sample_provenance() -> ReplayOverlayProvenance {
        ReplayOverlayProvenance {
            replay_git_rev: "a62d85a".into(),
            opening_snapshot_blake3: "11".repeat(32),
            closing_snapshot_blake3: "22".repeat(32),
            epoch: 1,
        }
    }

    #[test]
    fn overlay_roundtrip_and_strict_order() {
        let prov = sample_provenance();
        let mut buf = Vec::new();
        {
            let mut w = ReplayMetadataOverlayWriter::new(Cursor::new(&mut buf), &prov).unwrap();
            w.write_record(&ReplayMetadataOverlayRecord {
                slot: 432_005,
                tx_index: 0,
                field_mask: ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
                meta: sample_meta(),
            })
            .unwrap();
            w.write_record(&ReplayMetadataOverlayRecord {
                slot: 432_005,
                tx_index: 3,
                field_mask: ARCHIVE_V3_TX_FLAG_LOGS_REPLAY_BACKFILLED,
                meta: sample_meta(),
            })
            .unwrap();
            w.finish().unwrap();
        }

        let reader = ReplayMetadataOverlayReader::open(Cursor::new(&buf)).unwrap();
        let (decoded_prov, records) = reader.read_all().unwrap();
        assert_eq!(decoded_prov, prov);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].tx_index, 0);
        assert_eq!(records[1].tx_index, 3);
    }

    #[test]
    fn overlay_supports_custom_slots_per_epoch() {
        let prov = ReplayOverlayProvenance {
            epoch: 2,
            ..sample_provenance()
        };
        let mut buf = Vec::new();
        {
            let mut w = ReplayMetadataOverlayWriter::new(Cursor::new(&mut buf), &prov).unwrap();
            w.write_record(&ReplayMetadataOverlayRecord {
                slot: 35,
                tx_index: 1,
                field_mask: ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
                meta: sample_meta(),
            })
            .unwrap();
            w.finish().unwrap();
        }

        let reader = ReplayMetadataOverlayReader::open(Cursor::new(&buf)).unwrap();
        let (_, records) = reader.read_all_for_slots_per_epoch(16).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].slot, 35);

        let reader = ReplayMetadataOverlayReader::open(Cursor::new(&buf)).unwrap();
        assert!(reader.read_all_for_slots_per_epoch(32).is_err());
    }

    #[test]
    fn overlay_rejects_invalid_mask_and_non_monotonic_coords() {
        let prov = sample_provenance();
        let mut buf = Vec::new();
        let mut w = ReplayMetadataOverlayWriter::new(Cursor::new(&mut buf), &prov).unwrap();
        assert!(
            w.write_record(&ReplayMetadataOverlayRecord {
                slot: 432_000,
                tx_index: 0,
                field_mask: 1 << 0, // non-replay bit
                meta: sample_meta(),
            })
            .is_err()
        );
        w.write_record(&ReplayMetadataOverlayRecord {
            slot: 432_001,
            tx_index: 2,
            field_mask: ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
            meta: sample_meta(),
        })
        .unwrap();
        assert!(
            w.write_record(&ReplayMetadataOverlayRecord {
                slot: 432_001,
                tx_index: 2,
                field_mask: ARCHIVE_V3_TX_FLAG_METADATA_REPLAY_BACKFILLED,
                meta: sample_meta(),
            })
            .is_err()
        );
    }
}
