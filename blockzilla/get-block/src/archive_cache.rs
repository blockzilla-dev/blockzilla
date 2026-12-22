//! A byte-bounded cache for immutable archive data, never authentication state.

use std::{collections::VecDeque, rc::Rc};

pub(crate) struct ArchiveByteCache {
    entries: VecDeque<(String, Rc<[u8]>)>,
    bytes: usize,
    limit: usize,
    entry_limit: usize,
}

impl ArchiveByteCache {
    pub(crate) fn new(limit: usize, entry_limit: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
            limit,
            entry_limit,
        }
    }

    pub(crate) fn get_shared(&mut self, key: &str) -> Option<Rc<[u8]>> {
        let index = self
            .entries
            .iter()
            .position(|(candidate, _)| candidate == key)?;
        let entry = self.entries.remove(index)?;
        let value = Rc::clone(&entry.1);
        self.entries.push_back(entry);
        Some(value)
    }

    pub(crate) fn insert_shared(&mut self, key: String, bytes: Rc<[u8]>) {
        let cost = key.len().saturating_add(bytes.len());
        if cost > self.limit || self.entry_limit == 0 {
            return;
        }
        if let Some(index) = self
            .entries
            .iter()
            .position(|(candidate, _)| candidate == &key)
        {
            let (key, value) = self.entries.remove(index).expect("found cache entry");
            self.bytes -= key.len() + value.len();
        }
        while self.bytes.saturating_add(cost) > self.limit || self.entries.len() >= self.entry_limit
        {
            let Some((key, value)) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= key.len() + value.len();
        }
        self.bytes += cost;
        self.entries.push_back((key, bytes));
    }

    pub(crate) fn insert(&mut self, key: String, bytes: Vec<u8>) {
        self.insert_shared(key, Rc::from(bytes));
    }
}
