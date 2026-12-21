use anyhow::{Context, Result, ensure};
use blockzilla_registry::registry::KeyIndex;
use std::{path::PathBuf, time::Instant};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let registry_path = PathBuf::from(
        args.next()
            .context("usage: build_mphf <registry.bin> <registry.mphf>")?,
    );
    let output_path = PathBuf::from(
        args.next()
            .context("usage: build_mphf <registry.bin> <registry.mphf>")?,
    );
    ensure!(
        args.next().is_none(),
        "usage: build_mphf <registry.bin> <registry.mphf>"
    );

    let started = Instant::now();
    let index = KeyIndex::build_from_registry_file_low_memory(&registry_path)?;
    let tmp_path = output_path.with_extension("mphf.tmp");
    index.write(&tmp_path)?;
    std::fs::rename(&tmp_path, &output_path)
        .with_context(|| format!("rename {} -> {}", tmp_path.display(), output_path.display()))?;
    let bytes = std::fs::metadata(&output_path)?.len();
    println!(
        "built {} entries -> {} ({} bytes) in {:.2}s",
        index.len(),
        output_path.display(),
        bytes,
        started.elapsed().as_secs_f64()
    );
    Ok(())
}
