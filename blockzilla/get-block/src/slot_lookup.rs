//! Bound a slot lookup using only the counts of sorted, unique archive rows.
//!
//! Every row occupies one slot in the admitted range. Before slot offset `d`,
//! at most `slot_count - row_count` slots can have no row. Thus a row for `d`
//! can only have an ordinal from `d - missing` through `d`, clipped to the row
//! range. Absence from this window does not establish a skipped chain slot.

use std::ops::Range;

pub(crate) fn ordinal_window(
    first_slot: u64,
    slot_count: u64,
    row_count: u64,
    slot: u64,
) -> Result<Range<u64>, String> {
    if slot_count == 0 {
        return Err("slot lookup range must contain at least one slot".into());
    }
    if row_count > slot_count {
        return Err("slot lookup row count exceeds the slot count".into());
    }
    first_slot
        .checked_add(slot_count - 1)
        .ok_or_else(|| "slot lookup range overflows u64".to_string())?;
    let offset = slot
        .checked_sub(first_slot)
        .filter(|offset| *offset < slot_count)
        .ok_or_else(|| "requested slot is outside the slot lookup range".to_string())?;
    let missing = slot_count - row_count;
    // offset < slot_count <= u64::MAX, so offset + 1 cannot overflow.
    Ok(offset.saturating_sub(missing)..(offset + 1).min(row_count))
}
