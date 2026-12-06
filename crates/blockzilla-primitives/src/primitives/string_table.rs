//! Length-prefixed string storage shared by log rendering and the record model.

use super::StrId;
use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};

#[derive(Debug, Default, Serialize, Deserialize, SchemaRead, SchemaWrite)]
pub struct StringTable {
    pub lengths: Vec<u32>,
    pub bytes: Vec<u8>,
}

impl StringTable {
    #[inline]
    pub fn push(&mut self, s: &str) -> StrId {
        let id = self.lengths.len() as StrId;
        let len = u32::try_from(s.len()).expect("log string too large");
        self.lengths.push(len);
        self.bytes.extend_from_slice(s.as_bytes());
        id
    }

    #[inline]
    pub fn resolve(&self, id: StrId) -> &str {
        let id = id as usize;
        let start = self
            .lengths
            .iter()
            .take(id)
            .fold(0usize, |offset, len| offset + *len as usize);
        let end = start + self.lengths[id] as usize;
        std::str::from_utf8(&self.bytes[start..end]).expect("StringTable stores valid utf-8")
    }

    #[inline]
    pub fn try_resolve(&self, id: StrId) -> Option<&str> {
        let idx = id as usize;
        let len = *self.lengths.get(idx)? as usize;
        let mut start = 0usize;
        for &prev_len in &self.lengths[..idx] {
            start = start.checked_add(prev_len as usize)?;
        }
        let end = start.checked_add(len)?;
        let slice = self.bytes.get(start..end)?;
        std::str::from_utf8(slice).ok()
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        let mut offset = 0usize;
        for &len in &self.lengths {
            let end = offset
                .checked_add(len as usize)
                .ok_or("string_table_offset_overflow")?;
            let slice = self
                .bytes
                .get(offset..end)
                .ok_or("string_table_outside_bytes")?;
            std::str::from_utf8(slice).map_err(|_| "string_table_invalid_utf8")?;
            offset = end;
        }
        if offset != self.bytes.len() {
            return Err("string_table_unconsumed_bytes");
        }
        Ok(())
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.lengths.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.lengths.is_empty()
    }

    #[inline]
    pub fn iter(&self) -> StringTableIter<'_> {
        StringTableIter {
            table: self,
            next: 0,
            offset: 0,
        }
    }
}

pub struct StringTableIter<'a> {
    table: &'a StringTable,
    next: usize,
    offset: usize,
}

impl<'a> Iterator for StringTableIter<'a> {
    type Item = &'a str;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let len = *self.table.lengths.get(self.next)? as usize;
        let start = self.offset;
        let end = start + len;
        self.next += 1;
        self.offset = end;
        Some(
            std::str::from_utf8(&self.table.bytes[start..end])
                .expect("StringTable stores valid utf-8"),
        )
    }
}
