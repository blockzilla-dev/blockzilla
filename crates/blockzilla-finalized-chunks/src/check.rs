//! Alpenglow N+8 skip/notarization certificate and abandoned-fork checks.
//!
//! Mirrors the exact coverage rules of `hivezilla-ledger-archive` so finalized
//! chunks preserve identical skip/fork classification.

use anyhow::{Context, Result, bail};
use blockzilla_account_bridge_protocol::SlotChainRelation;
use blockzilla_solana_wire::blockmarker::{self, Marker};

/// Agave `NUM_SLOTS_FOR_REWARD`: a skip or notarization reward for slot `N` is
/// carried by the footer of slot `N + 8`.
pub const REWARD_SLOT_DISTANCE: u64 = 8;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RewardNames {
    pub skips: Vec<u64>,
    pub notars: Vec<u64>,
}

/// Skip and notarization reward slots named by the footers of one carrier slot.
pub fn reward_names(markers: &[Vec<u8>]) -> Result<RewardNames> {
    let mut names = RewardNames::default();
    for marker in markers {
        let parsed = blockmarker::parse(marker).context("block marker does not parse")?;
        let Marker::Footer(footer) = parsed else {
            continue;
        };
        let certificates = blockmarker::decode_footer_certificates(&footer.certificates)
            .context("footer certificates do not parse")?;
        if let Some(skip) = certificates.skip_reward {
            names.skips.push(skip.slot);
        }
        if let Some(notar) = certificates.notar_reward {
            names.notars.push(notar.slot);
        }
    }
    Ok(names)
}

/// A hole walks parents when slot `N + 8` has no readable footer, and when that
/// footer carries both a skip reward and a notarization reward for `slot`.
pub fn hole_uses_parent_chain(slot: u64, markers: Option<&[Vec<u8>]>) -> Result<bool> {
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

/// Verify a non-root slot may be omitted as an abandoned fork.
pub fn classify_abandoned_fork(
    slot: u64,
    chain: SlotChainRelation,
    carrier_markers: Option<&[Vec<u8>]>,
) -> Result<()> {
    match chain {
        SlotChainRelation::DescendsFrom { next_root } => {
            bail!(
                "slot {slot} has data and is not rooted, and slot {next_root} descends from it"
            );
        }
        SlotChainRelation::NextRootIncomplete { next_root } => {
            bail!("slot {next_root} is rooted and is not full");
        }
        SlotChainRelation::JumpsOver { .. } => {}
    }
    let carrier = slot
        .checked_add(REWARD_SLOT_DISTANCE)
        .context("slot + 8 overflows")?;
    let Some(markers) = carrier_markers else {
        return Ok(());
    };
    let names = reward_names(markers)
        .with_context(|| format!("slot {carrier} footer cannot prove slot {slot}"))?;
    if names.skips.contains(&slot) {
        return Ok(());
    }
    bail!("slot {slot} has data and is not rooted, and slot {carrier} does not prove a skip");
}

/// Verify an absent slot may be omitted as a proven skip.
pub fn classify_hole(
    slot: u64,
    carrier_markers: Option<&[Vec<u8>]>,
    chain: Option<SlotChainRelation>,
) -> Result<()> {
    let carrier = slot
        .checked_add(REWARD_SLOT_DISTANCE)
        .context("slot + 8 overflows")?;
    let Some(markers) = carrier_markers else {
        return classify_hole_by_parent(slot, carrier, chain);
    };
    let names = reward_names(markers)
        .with_context(|| format!("slot {carrier} footer cannot prove slot {slot}"))?;
    if names.skips.contains(&slot) && names.notars.contains(&slot) {
        return match chain {
            Some(SlotChainRelation::JumpsOver { .. }) => Ok(()),
            Some(SlotChainRelation::DescendsFrom { next_root }) => {
                bail!("slot {slot} has no SlotMeta and slot {next_root} descends from it")
            }
            Some(SlotChainRelation::NextRootIncomplete { next_root }) => {
                bail!("slot {next_root} is rooted and is not full")
            }
            None => bail!("slot {slot} has no SlotMeta and no rooted slot follows it"),
        };
    }
    if names.notars.contains(&slot) {
        bail!("slot {slot} is missing and slot {carrier} has a notarization reward for it");
    }
    if names.skips.contains(&slot) {
        return Ok(());
    }
    bail!("slot {slot} has no SlotMeta and slot {carrier} does not prove a skip");
}

fn classify_hole_by_parent(
    slot: u64,
    carrier: u64,
    chain: Option<SlotChainRelation>,
) -> Result<()> {
    match chain {
        Some(SlotChainRelation::JumpsOver { .. }) => Ok(()),
        Some(SlotChainRelation::DescendsFrom { next_root }) => {
            bail!("slot {slot} has no SlotMeta and slot {next_root} descends from it")
        }
        Some(SlotChainRelation::NextRootIncomplete { next_root }) => {
            bail!("slot {next_root} is rooted and is not full")
        }
        None => bail!("slot {slot} has no SlotMeta and slot {carrier} has no footer proof"),
    }
}
