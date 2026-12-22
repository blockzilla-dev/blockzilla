use crate::{ArchiveReader, DecodedBlock, Error, RangeSource, Result, SourceError};

const SIGNATURE_BYTES: usize = 64;
const SIGNATURE_WINDOW_COUNT: u64 = 1_024;

/// One transaction whose first signature exactly matches the requested ID.
///
/// The block retains the original message, metadata, and execution flags.
/// Lookup does not filter failed transactions or decode their message/metadata.
#[derive(Debug)]
pub struct LocatedArchiveTransaction {
    pub block: DecodedBlock,
    pub tx_index: u32,
    pub first_signature_ordinal: u64,
    pub signatures: Vec<[u8; SIGNATURE_BYTES]>,
}

impl<S: RangeSource> ArchiveReader<S> {
    /// Find an exact transaction ID within one candidate slot.
    ///
    /// The caller selects this archive generation and slot, for example from
    /// a probabilistic signature index. Only the first signature of each
    /// transaction is an ID. Other signers' signatures cannot produce a hit.
    /// Signature reads stay inside this block's range and use at most 64 KiB
    /// per request. The existing block decoder enforces its configured bounds.
    ///
    /// `Ok(None)` means the slot has no row or no matching transaction in this
    /// generation. It proves neither complete archive coverage nor a skipped
    /// slot. Missing signatures, source failures, and corrupt blocks are errors.
    /// This method does not establish chain identity or finality; the caller
    /// must select the correct admitted canonical generation.
    pub fn find_transaction_in_block(
        &self,
        slot: u64,
        signature: &[u8; SIGNATURE_BYTES],
    ) -> Result<Option<LocatedArchiveTransaction>> {
        let Ok(row_number) = self
            .index()
            .rows
            .binary_search_by_key(&slot, |row| row.slot)
        else {
            return Ok(None);
        };
        if !self.signatures_available() {
            return Err(Error::SignaturesUnavailable);
        }
        let block = self.read_block(row_number)?;
        // read_block validates that the row counts sum to the index signature
        // count. Every transaction start below is therefore inside this range.
        let first = block.index_row.first_signature_ordinal;
        let end = first
            .checked_add(u64::from(block.index_row.signature_count))
            .ok_or(Error::Overflow("block signature end"))?;
        let mut ordinal = first;
        let mut window_first = first;
        let mut window = Vec::new();
        for row in &block.block.tx_rows {
            let count = u64::from(row.signature_count);
            let next = ordinal
                .checked_add(count)
                .ok_or(Error::Overflow("transaction signature end"))?;
            if count != 0 {
                let window_end = window_first + (window.len() / SIGNATURE_BYTES) as u64;
                if ordinal >= window_end {
                    window_first = ordinal;
                    window = read_signature_range(
                        self.source(),
                        ordinal,
                        (end - ordinal).min(SIGNATURE_WINDOW_COUNT),
                    )?;
                }
                let offset = (ordinal - window_first) as usize * SIGNATURE_BYTES;
                if window[offset..offset + SIGNATURE_BYTES] == signature[..] {
                    let transaction_bytes = count as usize * SIGNATURE_BYTES;
                    let signatures = if offset + transaction_bytes <= window.len() {
                        window[offset..offset + transaction_bytes].to_vec()
                    } else {
                        read_signature_range(self.source(), ordinal, count)?
                    };
                    let tx_index = row.tx_index;
                    return Ok(Some(LocatedArchiveTransaction {
                        block,
                        tx_index,
                        first_signature_ordinal: ordinal,
                        signatures: signatures
                            .chunks_exact(SIGNATURE_BYTES)
                            .map(|bytes| bytes.try_into().expect("exact signature chunk"))
                            .collect(),
                    }));
                }
            }
            ordinal = next;
        }
        Ok(None)
    }
}

fn read_signature_range<S: RangeSource>(
    source: &S,
    first_ordinal: u64,
    count: u64,
) -> Result<Vec<u8>> {
    let offset = first_ordinal
        .checked_mul(SIGNATURE_BYTES as u64)
        .ok_or(Error::Overflow("signature byte offset"))?;
    let length = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(SIGNATURE_BYTES))
        .ok_or(Error::Overflow("signature byte length"))?;
    let bytes = source.read_range(crate::manifest::SIGNATURES_FILE, offset, length)?;
    if bytes.len() != length {
        return Err(SourceError::ShortRead {
            object: crate::manifest::SIGNATURES_FILE.to_owned(),
            expected: length,
            actual: bytes.len(),
        }
        .into());
    }
    Ok(bytes)
}
