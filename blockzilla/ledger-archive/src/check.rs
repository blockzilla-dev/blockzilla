use anyhow::{Context, Result, bail};

use crate::markers::reward_names;
use crate::source::{LedgerView, REWARD_SLOT_DISTANCE};

/// Blocks, proven skips, and abandoned forks for one inclusive slot window.
///
/// The check command and the build command apply the same slot rules. A check
/// that passes on a snapshot will not later stop the build of that same
/// snapshot for a hole, a missing status, or a missing parent.
#[derive(Debug, Clone)]
pub(crate) struct Inspected {
    pub block_slots: Vec<u64>,
    pub skips: Vec<u64>,
    /// Slots that have data, are not root, and are left out of the archive.
    /// The next root jumps over each one. Slot N+8 has a skip certificate, or
    /// it has no `SlotMeta`, or it is not root.
    pub forks: Vec<u64>,
    pub boundary_hash: [u8; 32],
}

/// Where `slot` sits relative to the next rooted slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainRelation {
    /// `next_root`'s parent chain reaches a slot below `slot` without visiting it.
    JumpsOver { next_root: u64 },
    /// `next_root`'s parent chain visits `slot`.
    DescendsFrom { next_root: u64 },
}

/// The previous produced block. The chain check needs its slot and blockhash.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreviousBlock {
    pub slot: u64,
    pub blockhash: [u8; 32],
}

pub(crate) fn inspect(view: &LedgerView) -> Result<Inspected> {
    if view.start_slot > view.end_slot {
        bail!(
            "start slot {} is after end slot {}",
            view.start_slot,
            view.end_slot
        );
    }

    let mut block_slots = Vec::new();
    let mut skips = Vec::new();
    let mut forks = Vec::new();
    let mut previous = None;
    for slot in view.start_slot..=view.end_slot {
        if let Some(data) = view.slots.get(&slot) {
            if data.is_root {
                accept_block_against(data, view.start_slot, view.end_slot, previous.as_ref())?;
                previous = Some(PreviousBlock {
                    slot: data.slot,
                    blockhash: data.blockhash,
                });
                block_slots.push(slot);
            } else {
                let relation = chain_relation_in_view(view, slot)?;
                let markers = match relation {
                    ChainRelation::JumpsOver { .. } => {
                        let carrier = slot.checked_add(REWARD_SLOT_DISTANCE);
                        carrier.and_then(|carrier| {
                            view.slots.get(&carrier).map(|data| data.markers.as_slice())
                        })
                    }
                    ChainRelation::DescendsFrom { .. } => None,
                };
                classify_abandoned_fork(slot, relation, markers, &mut forks)?;
            }
        } else {
            let carrier = slot.checked_add(REWARD_SLOT_DISTANCE);
            let markers = carrier
                .and_then(|carrier| view.slots.get(&carrier).map(|data| data.markers.as_slice()));
            let chain = if hole_uses_parent_chain(slot, markers)? {
                full_root_relation_in_view(view, slot)?
            } else {
                None
            };
            classify_hole(slot, markers, chain, &mut skips)?;
        }
    }

    let Some(first_slot) = block_slots.first().copied() else {
        bail!(
            "slots {} to {} have no block",
            view.start_slot,
            view.end_slot
        );
    };
    let boundary_hash = view.slots[&first_slot]
        .previous_blockhash
        .context("first block is missing parent entries")?;

    Ok(Inspected {
        block_slots,
        skips,
        forks,
        boundary_hash,
    })
}

/// Follow parent links from `next_root` until the walk passes `slot`.
///
/// The walk stops when a parent is below `slot`. A parent equal to `slot`, or
/// a cursor equal to `slot`, means the rooted chain includes that slot.
pub(crate) fn parent_chain_relation<F>(
    slot: u64,
    next_root: u64,
    mut parent_of: F,
) -> Result<ChainRelation>
where
    F: FnMut(u64) -> Result<Option<u64>>,
{
    if next_root <= slot {
        bail!("next root {next_root} is not after slot {slot}");
    }
    let mut cursor = next_root;
    loop {
        if cursor == slot {
            return Ok(ChainRelation::DescendsFrom { next_root });
        }
        let Some(parent) = parent_of(cursor)? else {
            bail!("slot {cursor} has no parent slot");
        };
        if parent == slot {
            return Ok(ChainRelation::DescendsFrom { next_root });
        }
        if parent < slot {
            return Ok(ChainRelation::JumpsOver { next_root });
        }
        if parent >= cursor {
            bail!("slot {cursor} parent {parent} is not before the slot");
        }
        cursor = parent;
    }
}

fn chain_relation_in_view(view: &LedgerView, slot: u64) -> Result<ChainRelation> {
    let start = slot.checked_add(1).context("slot + 1 overflows")?;
    let Some(next_root) = view
        .slots
        .range(start..)
        .find(|(_, data)| data.is_root)
        .map(|(next_root, _)| *next_root)
    else {
        bail!("slot {slot} has data and is not rooted");
    };
    parent_chain_relation(slot, next_root, |cursor| {
        Ok(view.slots.get(&cursor).and_then(|data| data.parent_slot))
    })
}

/// Leave out a non-root slot when the rooted chain jumps over it.
///
/// A skip certificate in slot N+8 is enough. A notarization certificate does
/// not cancel that skip. When slot N+8 has no `SlotMeta` or is not root, the
/// certificate cannot be read, and the parent jump is the proof. A slot the
/// next root descends from stays an error.
pub(crate) fn classify_abandoned_fork(
    slot: u64,
    chain: ChainRelation,
    carrier_markers: Option<&[Vec<u8>]>,
    forks: &mut Vec<u64>,
) -> Result<()> {
    if let ChainRelation::DescendsFrom { next_root } = chain {
        bail!("slot {slot} has data and is not rooted, and slot {next_root} descends from it");
    }
    let carrier = slot
        .checked_add(REWARD_SLOT_DISTANCE)
        .context("slot + 8 overflows")?;
    let Some(markers) = carrier_markers else {
        forks.push(slot);
        return Ok(());
    };
    let names = reward_names(markers)
        .with_context(|| format!("slot {carrier} footer cannot prove slot {slot}"))?;
    if names.skips.contains(&slot) {
        forks.push(slot);
        return Ok(());
    }
    bail!("slot {slot} has data and is not rooted, and slot {carrier} does not prove a skip");
}

pub(crate) fn accept_block_against(
    data: &crate::source::SlotData,
    start_slot: u64,
    end_slot: u64,
    previous: Option<&PreviousBlock>,
) -> Result<()> {
    let slot = data.slot;
    if !data.is_root {
        bail!("slot {slot} has data and is not rooted");
    }
    if !data.is_full {
        bail!("slot {slot} is rooted and is not full");
    }
    let Some(parent_slot) = data.parent_slot else {
        bail!("slot {slot} has no parent slot");
    };
    if parent_slot >= slot {
        bail!("slot {slot} parent {parent_slot} is not before the slot");
    }
    let Some(previous_hash) = data.previous_blockhash else {
        bail!("slot {slot} is missing parent entries");
    };
    if !data.markers.is_empty() && data.consensus_block_id.is_none() {
        bail!("slot {slot} has block markers and no consensus block id");
    }

    if let Some(previous) = previous {
        if parent_slot != previous.slot {
            bail!(
                "slot {slot} parent {parent_slot} is not the previous block {}",
                previous.slot
            );
        }
        if previous_hash != previous.blockhash {
            bail!(
                "slot {slot} previous blockhash does not match slot {}",
                previous.slot
            );
        }
    } else if (start_slot..=end_slot).contains(&parent_slot) {
        bail!("slot {slot} parent {parent_slot} is inside the range and is not a block");
    }

    for (index, tx) in data.transactions.iter().enumerate() {
        if tx.status.is_none() {
            bail!("slot {slot} transaction {index} is missing status");
        }
    }
    Ok(())
}

/// A hole walks parents when slot N+8 has no footer, and when that footer
/// carries both a skip reward and a notarization reward for `slot`.
pub(crate) fn hole_uses_parent_chain(slot: u64, markers: Option<&[Vec<u8>]>) -> Result<bool> {
    let Some(markers) = markers else {
        return Ok(true);
    };
    let carrier = slot
        .checked_add(REWARD_SLOT_DISTANCE)
        .context("slot + 8 overflows")?;
    let names = reward_names(markers)
        .with_context(|| format!("slot {carrier} footer cannot prove slot {slot}"))?;
    Ok(names.skips.contains(&slot) && names.notars.contains(&slot))
}

/// Prove a slot that has no `SlotMeta`.
///
/// The footer of slot N+8 is the first proof. A skip certificate records a
/// skip. A notarization certificate is an error. A footer that names neither
/// is an error. Those three results ignore `chain`.
///
/// A footer that carries both rewards uses `chain`. A jump records a skip. A
/// chain that includes this slot is an error. No later root is an error.
///
/// When slot N+8 has no `SlotMeta` or is not root, `chain` is the parent walk
/// from the next full rooted slot. A jump over this slot records a skip. A
/// chain that includes this slot is an error. `chain == None` keeps the
/// missing-footer error.
pub(crate) fn classify_hole(
    slot: u64,
    carrier_markers: Option<&[Vec<u8>]>,
    chain: Option<ChainRelation>,
    skips: &mut Vec<u64>,
) -> Result<()> {
    let carrier = slot
        .checked_add(REWARD_SLOT_DISTANCE)
        .context("slot + 8 overflows")?;
    let Some(markers) = carrier_markers else {
        return classify_hole_by_parent(slot, carrier, chain, skips);
    };
    let names = reward_names(markers)
        .with_context(|| format!("slot {carrier} footer cannot prove slot {slot}"))?;
    if names.skips.contains(&slot) && names.notars.contains(&slot) {
        return match chain {
            Some(ChainRelation::JumpsOver { .. }) => {
                skips.push(slot);
                Ok(())
            }
            Some(ChainRelation::DescendsFrom { next_root }) => {
                bail!("slot {slot} has no SlotMeta and slot {next_root} descends from it");
            }
            None => bail!("slot {slot} has no SlotMeta and no rooted slot follows it"),
        };
    }
    if names.notars.contains(&slot) {
        bail!("slot {slot} is missing and slot {carrier} has a notarization reward for it");
    }
    if names.skips.contains(&slot) {
        skips.push(slot);
        return Ok(());
    }
    bail!("slot {slot} has no SlotMeta and slot {carrier} does not prove a skip");
}

fn classify_hole_by_parent(
    slot: u64,
    carrier: u64,
    chain: Option<ChainRelation>,
    skips: &mut Vec<u64>,
) -> Result<()> {
    match chain {
        Some(ChainRelation::JumpsOver { .. }) => {
            skips.push(slot);
            Ok(())
        }
        Some(ChainRelation::DescendsFrom { next_root }) => {
            bail!("slot {slot} has no SlotMeta and slot {next_root} descends from it");
        }
        None => bail!("slot {slot} has no SlotMeta and slot {carrier} has no footer proof"),
    }
}

/// Parent walk from the first rooted slot after `slot`.
///
/// A rooted slot that is not full is an error. No later root returns `None`.
fn full_root_relation_in_view(view: &LedgerView, slot: u64) -> Result<Option<ChainRelation>> {
    let start = slot.checked_add(1).context("slot + 1 overflows")?;
    let Some((next_root, data)) = view.slots.range(start..).find(|(_, data)| data.is_root) else {
        return Ok(None);
    };
    if !data.is_full {
        bail!("slot {next_root} is rooted and is not full");
    }
    parent_chain_relation(slot, *next_root, |cursor| {
        Ok(view.slots.get(&cursor).and_then(|data| data.parent_slot))
    })
    .map(Some)
}
