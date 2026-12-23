use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=BLOCKZILLA_GIT_REV");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    if let Ok(rev) = std::env::var("BLOCKZILLA_GIT_REV")
        && !rev.trim().is_empty()
    {
        println!("cargo:rustc-env=BLOCKZILLA_GIT_REV={}", rev.trim());
        return;
    }
    let mut rev = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    // `N4`: mark builds from a working tree with uncommitted tracked changes so `generation.json`
    // never gives the same `converter_version` to a dirty tree and a clean commit.
    let is_dirty = Command::new("git")
        .args(["diff", "--quiet", "HEAD"])
        .status()
        .map(|s| !s.success())
        .unwrap_or(false);
    if is_dirty && !rev.ends_with("-dirty") {
        rev.push_str("-dirty");
    }
    println!("cargo:rustc-env=BLOCKZILLA_GIT_REV={rev}");
}
