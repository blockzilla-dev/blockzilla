use anyhow::{Context, Result, ensure};
use blockzilla_registry::registry::KeyIndex;
use std::{path::PathBuf, time::Instant};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut use_v2 = false;
    let mut positional = Vec::new();
    for arg in &mut args {
        if arg == "--v2" {
            use_v2 = true;
        } else {
            positional.push(PathBuf::from(arg));
        }
    }
    ensure!(
        positional.len() == 2,
        "usage: build_mphf [--v2] <registry.bin> <registry.mphf>"
    );
    let registry_path = &positional[0];
    let output_path = &positional[1];

    let started = Instant::now();
    let index = if use_v2 {
        KeyIndex::build_from_registry_file_low_memory(registry_path)?
    } else {
        KeyIndex::build_from_registry_file_low_memory_v3_with_threads(registry_path, None)?
    };
    let tmp_path = output_path.with_extension("mphf.tmp");
    if use_v2 {
        index.write(&tmp_path)?;
    } else {
        index.write_v3(&tmp_path)?;
    }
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
