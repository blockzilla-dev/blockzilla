use axum::body::Bytes;
use rustc_hash::FxHashMap;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;

// The owner deferred Foundation RAM caching. Enable only with an explicit budget.
pub const DEFAULT_CACHE_BYTES: usize = 0;
const MAX_CACHE_ENTRIES: usize = 16_384;

#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub generation: String,
    pub request_sha256: [u8; 32],
}

pub struct Payload {
    pub body: Bytes,
    pub sha256: String,
    pub locator: String,
}

impl Payload {
    fn charge(&self, key: &Key) -> usize {
        // Include both map keys, Arc/header allocations and map-node allowance.
        self.body.len() + self.sha256.len() + self.locator.len() + key.generation.len() * 2 + 512
    }
}

struct Entry {
    value: Arc<Payload>,
    tick: u64,
    charge: usize,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub bytes: usize,
    pub entries: usize,
    pub limit_bytes: usize,
}

/// A bounded LRU. No queues grow with cache hits, and no cache entry is written to disk.
pub struct Cache {
    entries: FxHashMap<Key, Entry>,
    age: BTreeMap<u64, Key>,
    tick: u64,
    stats: CacheStats,
}

impl Cache {
    pub fn new(limit_bytes: usize) -> Self {
        Self {
            entries: FxHashMap::default(),
            age: BTreeMap::new(),
            tick: 0,
            stats: CacheStats {
                limit_bytes,
                ..CacheStats::default()
            },
        }
    }

    pub fn get(&mut self, key: &Key) -> Option<Arc<Payload>> {
        let Some(entry) = self.entries.get_mut(key) else {
            self.stats.misses += 1;
            return None;
        };
        self.age.remove(&entry.tick);
        self.tick += 1;
        entry.tick = self.tick;
        self.age.insert(self.tick, key.clone());
        self.stats.hits += 1;
        Some(entry.value.clone())
    }

    pub fn insert(&mut self, key: Key, value: Arc<Payload>) {
        let charge = value.charge(&key);
        if self.stats.limit_bytes == 0 || charge > self.stats.limit_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.age.remove(&old.tick);
            self.stats.bytes -= old.charge;
        }
        while self.stats.bytes + charge > self.stats.limit_bytes
            || self.entries.len() >= MAX_CACHE_ENTRIES
        {
            let Some((_, oldest)) = self.age.pop_first() else {
                break;
            };
            if let Some(old) = self.entries.remove(&oldest) {
                self.stats.bytes -= old.charge;
                self.stats.evictions += 1;
            }
        }
        self.tick += 1;
        self.age.insert(self.tick, key.clone());
        self.entries.insert(
            key,
            Entry {
                value,
                tick: self.tick,
                charge,
            },
        );
        self.stats.bytes += charge;
    }

    pub fn stats(&self) -> CacheStats {
        CacheStats {
            entries: self.entries.len(),
            ..self.stats
        }
    }
}
