//! Choose and publish the epoch after the newest complete epoch on R2.
//!
//! The published objects are the cursor. There is no local epoch counter.
//! Exit 1 means the next epoch is not rooted yet. Exit 255 means R2 or the
//! ledger cannot be used, or the ledger no longer stores that epoch.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};

use crate::convert::build_archive;
use crate::ledger::{
    EPOCH_ARCHIVE_FILES, EpochStore, epoch_output_dir, epoch_slot_range, epoch_store_state,
    open_read_only,
};
use crate::publish::{self, list_prefix};

pub(crate) const FIRST_EPOCH_ENV: &str = "LEDGER_ARCHIVE_FIRST_EPOCH";
const ALL_FILES: u16 = (1u16 << EPOCH_ARCHIVE_FILES.len()) - 1;
const _: () = assert!(EPOCH_ARCHIVE_FILES.len() <= 16);

#[derive(Debug)]
pub(crate) struct NextStop {
    pub(crate) code: i32,
    message: String,
}

impl std::fmt::Display for NextStop {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for NextStop {}

pub(crate) struct Selection {
    pub(crate) epoch: u64,
    pub(crate) published: Option<u64>,
}

pub(crate) fn archive_next(
    ledger: &Path,
    output: &Path,
    check: bool,
    level: i32,
    read_threads: u8,
) -> Result<()> {
    let outcome = (|| -> Result<()> {
        let settings = publish::resolve_settings(&|name| std::env::var(name).ok())?;
        let keys = list_prefix(&settings, &format!("{}/", settings.prefix))?;
        let selection = select_epoch(&keys, &settings.prefix, first_epoch_from_env()?)?;
        let (start_slot, end_slot) = epoch_slot_range(selection.epoch)?;
        let (lowest_slot, max_root) = {
            let blockstore = open_read_only(ledger)?;
            (blockstore.lowest_slot(), blockstore.max_root())
        };
        match epoch_store_state(start_slot, end_slot, lowest_slot, max_root) {
            EpochStore::NotRooted { end_slot, max_root } => {
                return Err(stop(
                    1,
                    format!(
                        "epoch {} ends at slot {end_slot} and the last root is slot {max_root}",
                        selection.epoch
                    ),
                )
                .into());
            }
            EpochStore::MissingStart {
                start_slot,
                lowest_slot,
            } => {
                return Err(stop(
                    255,
                    format!(
                        "epoch {} starts at slot {start_slot} and the ledger starts at slot {lowest_slot}",
                        selection.epoch
                    ),
                )
                .into());
            }
            EpochStore::Ready => {}
        }
        if check {
            println!("epoch {}", selection.epoch);
            return Ok(());
        }
        if let Some(published) = selection.published {
            remove_epoch_dir(output, published)?;
        }
        let directory = epoch_output_dir(output, selection.epoch);
        if !archive_is_complete(&directory)? {
            remove_epoch_dir(output, selection.epoch)?;
            build_archive(
                ledger,
                &directory,
                start_slot,
                end_slot,
                level,
                read_threads,
                None,
            )?;
        }
        let files = publish::require_epoch_files(&directory)?;
        let coverage = crate::publication::LocalCoverage::read(&directory, selection.epoch)?;
        publish::upload_epoch(&settings, selection.epoch, &files, coverage.as_ref())?;
        remove_epoch_dir(output, selection.epoch)?;
        let folder = publish::epoch_folder(&settings.prefix, selection.epoch);
        println!("Output: s3://{}/{folder}", settings.bucket);
        Ok(())
    })();
    match outcome {
        Err(error) if is_stop(&error) => Err(error),
        Err(error) => Err(stop(255, format!("{error:#}")).into()),
        Ok(()) => Ok(()),
    }
}

pub(crate) fn select_epoch(
    keys: &[String],
    prefix: &str,
    first_epoch: Option<u64>,
) -> Result<Selection> {
    match highest_complete_epoch(keys, prefix) {
        Some(published) => Ok(Selection {
            epoch: published.checked_add(1).context("next epoch overflows")?,
            published: Some(published),
        }),
        None => {
            let epoch = first_epoch.context(format!(
                "{FIRST_EPOCH_ENV} is required when R2 has no complete epoch"
            ))?;
            Ok(Selection {
                epoch,
                published: None,
            })
        }
    }
}

pub(crate) fn highest_complete_epoch(keys: &[String], prefix: &str) -> Option<u64> {
    let mut files = BTreeMap::<u64, u16>::new();
    for key in keys {
        let Some((epoch, name)) = epoch_object(key, prefix) else {
            continue;
        };
        let Some(bit) = file_bit(name) else {
            continue;
        };
        let entry = files.entry(epoch).or_insert(0);
        *entry |= bit;
    }
    files
        .into_iter()
        .rev()
        .find(|(_, bits)| *bits == ALL_FILES)
        .map(|(epoch, _)| epoch)
}

fn epoch_object<'a>(key: &'a str, prefix: &str) -> Option<(u64, &'a str)> {
    let rest = key.strip_prefix(prefix)?.strip_prefix('/')?;
    let (epoch_name, file_name) = rest.split_once('/')?;
    if file_name.is_empty() || file_name.contains('/') {
        return None;
    }
    let epoch = epoch_name.strip_prefix("epoch-")?;
    if epoch.is_empty()
        || !epoch.bytes().all(|byte| byte.is_ascii_digit())
        || (epoch.len() > 1 && epoch.starts_with('0'))
    {
        return None;
    }
    Some((epoch.parse().ok()?, file_name))
}

fn file_bit(name: &str) -> Option<u16> {
    EPOCH_ARCHIVE_FILES
        .iter()
        .position(|file| *file == name)
        .map(|index| 1u16 << index)
}

fn first_epoch_from_env() -> Result<Option<u64>> {
    let value = std::env::var(FIRST_EPOCH_ENV).unwrap_or_default();
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    let epoch = value
        .parse::<u64>()
        .with_context(|| format!("{FIRST_EPOCH_ENV} is not an epoch number"))?;
    Ok(Some(epoch))
}

fn archive_is_complete(directory: &Path) -> Result<bool> {
    if !directory.exists() {
        return Ok(false);
    }
    for name in EPOCH_ARCHIVE_FILES {
        let path = directory.join(name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
        }
    }
    Ok(true)
}

fn remove_epoch_dir(parent: &Path, epoch: u64) -> Result<()> {
    let directory = epoch_output_dir(parent, epoch);
    let expected = format!("epoch-{epoch}");
    ensure!(
        directory.file_name().and_then(|name| name.to_str()) == Some(expected.as_str()),
        "refusing to remove {}",
        directory.display()
    );
    if !directory.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(&directory)
        .with_context(|| format!("stat {}", directory.display()))?;
    ensure!(
        metadata.is_dir(),
        "refusing to remove {}",
        directory.display()
    );
    fs::remove_dir_all(&directory).with_context(|| format!("remove {}", directory.display()))
}

fn stop(code: i32, message: String) -> NextStop {
    NextStop { code, message }
}

fn is_stop(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<NextStop>().is_some())
}

#[cfg(test)]
mod tests {
    use super::{highest_complete_epoch, select_epoch};
    use crate::ledger::EPOCH_ARCHIVE_FILES;

    fn complete(prefix: &str, epoch: u64) -> Vec<String> {
        EPOCH_ARCHIVE_FILES
            .iter()
            .map(|name| format!("{prefix}/epoch-{epoch}/{name}"))
            .collect()
    }

    #[test]
    fn the_next_epoch_follows_the_newest_complete_prefix() {
        let prefix = "compact/blockzilla";
        let mut keys = complete(prefix, 1100);
        keys.extend(complete(prefix, 1116));
        keys.push(format!("{prefix}/epoch-1117/{}", EPOCH_ARCHIVE_FILES[0]));
        keys.extend(complete(prefix, 1102));
        let selection = select_epoch(&keys, prefix, None).unwrap();
        assert_eq!(selection.epoch, 1117);
        assert_eq!(selection.published, Some(1116));
        assert_eq!(highest_complete_epoch(&keys, prefix), Some(1116));
    }

    #[test]
    fn an_empty_bucket_uses_the_configured_first_epoch() {
        let selection = select_epoch(&[], "compact", Some(900)).unwrap();
        assert_eq!(selection.epoch, 900);
        assert_eq!(selection.published, None);
        assert!(select_epoch(&[], "compact", None).is_err());
    }

    #[test]
    fn a_partial_prefix_is_not_complete() {
        let keys = vec![format!("compact/epoch-4/{}", EPOCH_ARCHIVE_FILES[0])];
        assert_eq!(highest_complete_epoch(&keys, "compact"), None);
    }
}
