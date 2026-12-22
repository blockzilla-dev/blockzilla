//! Pure-Rust POSIX disk-space guard (`statvfs`) and stale temp-directory cleanup.
//!
//! Prevents `drain-chunks` and `compact-epoch` / `publish-epoch` from ever
//! writing into `ENOSPC` on hosts co-located with `agave-validator` and
//! FireWatch.

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};

pub const DEFAULT_MIN_FREE_DISK_GIB: u64 = 100;
const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSpaceStatus {
    pub available_bytes: u64,
    pub required_bytes: u64,
}

impl DiskSpaceStatus {
    pub fn is_sufficient(self) -> bool {
        self.available_bytes >= self.required_bytes
    }

    pub fn available_gib(self) -> f64 {
        self.available_bytes as f64 / GIB as f64
    }

    pub fn required_gib(self) -> f64 {
        self.required_bytes as f64 / GIB as f64
    }
}

/// Return available unprivileged bytes (`f_bavail * f_frsize`) on the
/// filesystem containing `path` (or its nearest existing ancestor).
pub fn available_bytes(path: &Path) -> Result<u64> {
    let mut probe = path;
    while !probe.exists() {
        let Some(parent) = probe.parent() else {
            break;
        };
        if parent.as_os_str().is_empty() {
            probe = Path::new(".");
            break;
        }
        probe = parent;
    }
    let c_path = CString::new(probe.as_os_str().as_bytes())
        .with_context(|| format!("path contains interior NUL: {}", probe.display()))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("statvfs({})", probe.display()));
    }
    let bavail = u64::from(stat.f_bavail);
    let frsize = stat.f_frsize as u64;
    Ok(bavail.saturating_mul(frsize))
}

/// Check free space on `path` against `min_free_gib` (`0` disables the floor).
pub fn check_free_space(path: &Path, min_free_gib: u64) -> Result<DiskSpaceStatus> {
    let available = available_bytes(path)?;
    let required = min_free_gib.saturating_mul(GIB);
    Ok(DiskSpaceStatus {
        available_bytes: available,
        required_bytes: required,
    })
}

/// Fail closed if free disk space on `path` is below `min_free_gib`.
pub fn ensure_free_space(path: &Path, min_free_gib: u64) -> Result<DiskSpaceStatus> {
    let status = check_free_space(path, min_free_gib)?;
    ensure!(
        status.is_sufficient(),
        "insufficient free disk space on {}: {:.1} GiB available < {:.1} GiB required",
        path.display(),
        status.available_gib(),
        status.required_gib()
    );
    Ok(status)
}

/// Remove any leftover `.chunk-tmp-*` directories under `output_dir/epoch-*`
/// (and any stale `.graduate-epoch-*` directories directly under `output_dir`)
/// left behind by a previous SIGKILL or OOM crash.
pub fn sweep_stale_chunk_temps(output_dir: &Path) -> Result<usize> {
    if !output_dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in fs::read_dir(output_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".graduate-epoch-") || name_str.starts_with(".chunk-tmp-") {
            if fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
            continue;
        }
        if !name_str.starts_with("epoch-") {
            continue;
        }
        for child in fs::read_dir(&path)? {
            let child = child?;
            let child_path = child.path();
            if child_path.is_dir()
                && child.file_name().to_string_lossy().starts_with(".chunk-tmp-")
            {
                if fs::remove_dir_all(&child_path).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    Ok(removed)
}
