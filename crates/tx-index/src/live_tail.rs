//! Durable tip-of-chain live `(message_hash <-> signature, location)` WAL store (`BZLV01`).

use crate::format::TempSibling;
use crate::key::{FullTxLocation, MessageHash32, Signature64};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::RwLock,
    time::SystemTime,
};

pub const LIVE_TAIL_MAGIC: &[u8; 8] = b"BZLV01\0\0";
pub const LIVE_TAIL_RECORD_BYTES: usize = 106; // 32B message_hash + 64B signature + 4B slot + 2B tx_index + 4B sig_ordinal

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveSignatureEntry {
    pub message_hash: MessageHash32,
    pub signature: Signature64,
    pub location: FullTxLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSignatureStats {
    pub entries: u64,
    pub unique_message_hashes: u64,
    pub unique_signatures: u64,
    pub file_bytes: u64,
    pub persisted: bool,
}

#[derive(Default)]
struct LiveTailInner {
    by_msg: HashMap<MessageHash32, Vec<(FullTxLocation, Signature64)>>,
    by_sig: HashMap<Signature64, Vec<(FullTxLocation, MessageHash32)>>,
    entries: u64,
    wal: Option<File>,
    wal_path: Option<PathBuf>,
    wal_mtime: Option<SystemTime>,
    file_bytes: u64,
    sync_writes: bool,
}

/// Thread-safe in-memory + optional append-only WAL store for unarchived live tip transactions.
pub struct LiveSignatureStore {
    inner: RwLock<LiveTailInner>,
}

impl Default for LiveSignatureStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl LiveSignatureStore {
    pub fn in_memory() -> Self {
        Self {
            inner: RwLock::new(LiveTailInner::default()),
        }
    }

    pub fn open_or_create(path: impl AsRef<Path>, sync_writes: bool) -> io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(path)?;
        let len = file.metadata()?.len();

        let mut inner = LiveTailInner {
            sync_writes,
            wal_path: Some(path.to_path_buf()),
            wal_mtime: file.metadata().ok().and_then(|m| m.modified().ok()),
            ..Default::default()
        };

        if len == 0 {
            file.write_all(LIVE_TAIL_MAGIC)?;
            file.flush()?;
            if sync_writes {
                file.sync_all()?;
            }
            inner.file_bytes = LIVE_TAIL_MAGIC.len() as u64;
            inner.wal_mtime = file.metadata().ok().and_then(|m| m.modified().ok());
            inner.wal = Some(file);
            return Ok(Self {
                inner: RwLock::new(inner),
            });
        }

        if len < LIVE_TAIL_MAGIC.len() as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "live tail WAL shorter than 8-byte BZLV01 header",
            ));
        }

        let mut magic = [0u8; 8];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut magic)?;
        if &magic != LIVE_TAIL_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid BZLV01 live tail magic",
            ));
        }

        let payload_bytes = len - LIVE_TAIL_MAGIC.len() as u64;
        let complete_recs = payload_bytes / LIVE_TAIL_RECORD_BYTES as u64;
        let valid_len =
            LIVE_TAIL_MAGIC.len() as u64 + complete_recs * LIVE_TAIL_RECORD_BYTES as u64;
        if valid_len != len {
            file.set_len(valid_len)?;
        }

        let mut buf = vec![0u8; (complete_recs as usize).min(4096) * LIVE_TAIL_RECORD_BYTES];
        let mut remaining = complete_recs as usize;
        while remaining > 0 {
            let chunk_recs = remaining.min(4096);
            let byte_len = chunk_recs * LIVE_TAIL_RECORD_BYTES;
            file.read_exact(&mut buf[..byte_len])?;
            for rec in buf[..byte_len].chunks_exact(LIVE_TAIL_RECORD_BYTES) {
                let mh: MessageHash32 = rec[0..32].try_into().unwrap();
                let sig: Signature64 = rec[32..96].try_into().unwrap();
                let loc = FullTxLocation {
                    slot: u32::from_le_bytes(rec[96..100].try_into().unwrap()),
                    tx_index: u16::from_le_bytes(rec[100..102].try_into().unwrap()),
                    sig_ordinal: u32::from_le_bytes(rec[102..106].try_into().unwrap()),
                };
                insert_in_memory(&mut inner, mh, sig, loc);
            }
            remaining -= chunk_recs;
        }
        file.seek(SeekFrom::End(0))?;
        inner.file_bytes = valid_len;
        inner.wal_mtime = file.metadata().ok().and_then(|m| m.modified().ok());
        inner.wal = Some(file);
        Ok(Self {
            inner: RwLock::new(inner),
        })
    }

    /// Prune all entries with `slot <= max_slot_inclusive` and atomically rewrite the WAL file.
    pub fn prune_slots_up_to(&self, max_slot_inclusive: u32) -> io::Result<usize> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| io::Error::other("LiveSignatureStore lock poisoned"))?;
        let before = guard.entries;
        let mut kept: Vec<LiveSignatureEntry> = Vec::new();
        for (&mh, list) in &guard.by_msg {
            for &(loc, sig) in list {
                if loc.slot > max_slot_inclusive {
                    kept.push(LiveSignatureEntry {
                        message_hash: mh,
                        signature: sig,
                        location: loc,
                    });
                }
            }
        }
        kept.sort_unstable_by_key(|e| {
            (e.location.slot, e.location.tx_index, e.location.sig_ordinal)
        });
        let removed = before.saturating_sub(kept.len() as u64) as usize;
        if removed == 0 {
            return Ok(0);
        }
        guard.by_msg.clear();
        guard.by_sig.clear();
        guard.entries = 0;
        let mut raw_buf =
            Vec::with_capacity(LIVE_TAIL_MAGIC.len() + kept.len() * LIVE_TAIL_RECORD_BYTES);
        raw_buf.extend_from_slice(LIVE_TAIL_MAGIC);
        for item in &kept {
            insert_in_memory(&mut guard, item.message_hash, item.signature, item.location);
            raw_buf.extend_from_slice(&item.message_hash);
            raw_buf.extend_from_slice(&item.signature);
            raw_buf.extend_from_slice(&item.location.slot.to_le_bytes());
            raw_buf.extend_from_slice(&item.location.tx_index.to_le_bytes());
            raw_buf.extend_from_slice(&item.location.sig_ordinal.to_le_bytes());
        }
        if let Some(wal_path) = guard.wal_path.clone() {
            let sync_writes = guard.sync_writes;
            let (temp, mut tf) = TempSibling::create(&wal_path)?;
            tf.write_all(&raw_buf)?;
            tf.flush()?;
            if sync_writes {
                tf.sync_all()?;
            }
            drop(tf);
            guard.wal = None;
            fs::rename(&temp.path, &wal_path)?;
            std::mem::forget(temp);
            let mut reopened = OpenOptions::new().read(true).write(true).open(&wal_path)?;
            reopened.seek(SeekFrom::End(0))?;
            guard.file_bytes = raw_buf.len() as u64;
            guard.wal_mtime = reopened.metadata().ok().and_then(|m| m.modified().ok());
            guard.wal = Some(reopened);
        } else {
            guard.file_bytes = 0;
        }
        Ok(removed)
    }

    /// Re-read the backing WAL from disk if another process (e.g. `tail-live`) appended or rotated it.
    pub fn reload_if_changed(&self) -> io::Result<bool> {
        let (wal_path, prev_bytes, prev_mtime, sync_writes) = {
            let guard = self
                .inner
                .read()
                .map_err(|_| io::Error::other("LiveSignatureStore lock poisoned"))?;
            let Some(ref p) = guard.wal_path else {
                return Ok(false);
            };
            (
                p.clone(),
                guard.file_bytes,
                guard.wal_mtime,
                guard.sync_writes,
            )
        };
        let Ok(meta) = fs::metadata(&wal_path) else {
            return Ok(false);
        };
        let cur_len = meta.len();
        let cur_mtime = meta.modified().ok();
        if cur_len == prev_bytes && cur_mtime == prev_mtime {
            return Ok(false);
        }
        let fresh = Self::open_or_create(&wal_path, sync_writes)?;
        let fresh_inner = fresh
            .inner
            .into_inner()
            .map_err(|_| io::Error::other("LiveSignatureStore lock poisoned"))?;
        let mut guard = self
            .inner
            .write()
            .map_err(|_| io::Error::other("LiveSignatureStore lock poisoned"))?;
        *guard = fresh_inner;
        Ok(true)
    }

    pub fn insert_batch(&self, items: &[LiveSignatureEntry]) -> io::Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| io::Error::other("LiveSignatureStore lock poisoned"))?;
        let mut raw_buf = Vec::new();
        let mut inserted = 0usize;
        for &item in items {
            if insert_in_memory(&mut guard, item.message_hash, item.signature, item.location) {
                inserted += 1;
                if guard.wal.is_some() {
                    raw_buf.extend_from_slice(&item.message_hash);
                    raw_buf.extend_from_slice(&item.signature);
                    raw_buf.extend_from_slice(&item.location.slot.to_le_bytes());
                    raw_buf.extend_from_slice(&item.location.tx_index.to_le_bytes());
                    raw_buf.extend_from_slice(&item.location.sig_ordinal.to_le_bytes());
                }
            }
        }
        let sync_writes = guard.sync_writes;
        if !raw_buf.is_empty()
            && let Some(ref mut wal) = guard.wal
        {
            wal.write_all(&raw_buf)?;
            wal.flush()?;
            if sync_writes {
                wal.sync_all()?;
            }
            let new_mtime = wal.metadata().ok().and_then(|m| m.modified().ok());
            guard.file_bytes += raw_buf.len() as u64;
            guard.wal_mtime = new_mtime;
        }
        Ok(inserted)
    }

    pub fn get_signatures(&self, mh: &MessageHash32) -> Vec<(FullTxLocation, Signature64)> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard.by_msg.get(mh).cloned().unwrap_or_default()
    }

    pub fn locate_message_hash(&self, mh: &MessageHash32) -> Vec<FullTxLocation> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard
            .by_msg
            .get(mh)
            .map(|v| v.iter().map(|&(loc, _)| loc).collect())
            .unwrap_or_default()
    }

    pub fn get_message_hashes(&self, sig: &Signature64) -> Vec<(FullTxLocation, MessageHash32)> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard.by_sig.get(sig).cloned().unwrap_or_default()
    }

    pub fn locate_signature(&self, sig: &Signature64) -> Vec<FullTxLocation> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard
            .by_sig
            .get(sig)
            .map(|v| v.iter().map(|&(loc, _)| loc).collect())
            .unwrap_or_default()
    }

    pub fn stats(&self) -> LiveSignatureStats {
        let Ok(guard) = self.inner.read() else {
            return LiveSignatureStats {
                entries: 0,
                unique_message_hashes: 0,
                unique_signatures: 0,
                file_bytes: 0,
                persisted: false,
            };
        };
        LiveSignatureStats {
            entries: guard.entries,
            unique_message_hashes: guard.by_msg.len() as u64,
            unique_signatures: guard.by_sig.len() as u64,
            file_bytes: guard.file_bytes,
            persisted: guard.wal.is_some(),
        }
    }
}

fn insert_in_memory(
    inner: &mut LiveTailInner,
    mh: MessageHash32,
    sig: Signature64,
    loc: FullTxLocation,
) -> bool {
    let msg_list = inner.by_msg.entry(mh).or_default();
    if msg_list.contains(&(loc, sig)) {
        return false;
    }
    msg_list.push((loc, sig));
    msg_list.sort_unstable_by(|a, b| {
        (a.0.slot, a.0.tx_index, a.0.sig_ordinal, a.1).cmp(&(
            b.0.slot,
            b.0.tx_index,
            b.0.sig_ordinal,
            b.1,
        ))
    });

    let sig_list = inner.by_sig.entry(sig).or_default();
    if !sig_list.contains(&(loc, mh)) {
        sig_list.push((loc, mh));
        sig_list.sort_unstable_by(|a, b| {
            (a.0.slot, a.0.tx_index, a.0.sig_ordinal, a.1).cmp(&(
                b.0.slot,
                b.0.tx_index,
                b.0.sig_ordinal,
                b.1,
            ))
        });
    }

    inner.entries += 1;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::solana_message_hash;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static LIVE_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempFile(PathBuf);
    impl TempFile {
        fn new(name: &str) -> Self {
            let n = LIVE_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "bzlv01-test-{}-{}-{name}.wal",
                std::process::id(),
                n
            ));
            Self(p)
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    #[test]
    fn live_signature_store_wal_roundtrip_dedup_and_torn_tail_recovery() {
        let wal = TempFile::new("tail");
        let mh1 = solana_message_hash(b"live-msg-1");
        let mh2 = solana_message_hash(b"live-msg-2");
        let sig1 = [0x11u8; 64];
        let sig1_dup = [0x22u8; 64];
        let sig2 = [0x33u8; 64];

        let e_late = LiveSignatureEntry {
            message_hash: mh1,
            signature: sig1_dup,
            location: FullTxLocation {
                slot: 450_000_010,
                tx_index: 5,
                sig_ordinal: 12,
            },
        };
        let e_early = LiveSignatureEntry {
            message_hash: mh1,
            signature: sig1,
            location: FullTxLocation {
                slot: 450_000_002,
                tx_index: 1,
                sig_ordinal: 3,
            },
        };
        let e2 = LiveSignatureEntry {
            message_hash: mh2,
            signature: sig2,
            location: FullTxLocation {
                slot: 450_000_020,
                tx_index: 0,
                sig_ordinal: 1,
            },
        };

        {
            let store = LiveSignatureStore::open_or_create(&wal.0, false).unwrap();
            assert_eq!(
                store.insert_batch(&[e_late, e_early, e_early, e2]).unwrap(),
                3
            );
            assert_eq!(store.insert_batch(&[e_late]).unwrap(), 0);
            let st = store.stats();
            assert_eq!(st.entries, 3);
            assert_eq!(st.unique_message_hashes, 2);
            assert_eq!(st.unique_signatures, 3);
            assert!(st.persisted);
            assert_eq!(st.file_bytes, 8 + 3 * LIVE_TAIL_RECORD_BYTES as u64);
        }

        // Simulate crash mid-write by appending 17 trailing garbage bytes.
        {
            let mut f = OpenOptions::new().append(true).open(&wal.0).unwrap();
            f.write_all(&[0xABu8; 17]).unwrap();
        }

        let reopened = LiveSignatureStore::open_or_create(&wal.0, false).unwrap();
        let st = reopened.stats();
        assert_eq!(st.entries, 3);
        assert_eq!(st.file_bytes, 8 + 3 * LIVE_TAIL_RECORD_BYTES as u64);
        assert_eq!(fs::metadata(&wal.0).unwrap().len(), st.file_bytes);

        assert_eq!(
            reopened.get_signatures(&mh1),
            vec![(e_early.location, sig1), (e_late.location, sig1_dup)]
        );
        assert_eq!(
            reopened.locate_message_hash(&mh1),
            vec![e_early.location, e_late.location]
        );
        assert_eq!(reopened.get_message_hashes(&sig2), vec![(e2.location, mh2)]);
        assert_eq!(reopened.locate_signature(&sig1), vec![e_early.location]);

        // Prune slots <= 450_000_010 and verify atomic WAL rewrite + reopen + cross-handle reload.
        let observer = LiveSignatureStore::open_or_create(&wal.0, false).unwrap();
        assert_eq!(observer.stats().entries, 3);
        let removed = reopened.prune_slots_up_to(450_000_010).unwrap();
        assert_eq!(removed, 2);
        assert_eq!(reopened.stats().entries, 1);
        assert!(reopened.get_signatures(&mh1).is_empty());
        assert_eq!(reopened.get_signatures(&mh2), vec![(e2.location, sig2)]);
        assert!(observer.reload_if_changed().unwrap());
        assert_eq!(observer.stats().entries, 1);
        assert_eq!(observer.get_signatures(&mh2), vec![(e2.location, sig2)]);
    }
}
