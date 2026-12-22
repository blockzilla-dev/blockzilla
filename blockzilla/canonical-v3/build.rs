use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=BLOCKZILLA_GIT_REV");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    if let Ok(rev) = std::env::var("BLOCKZILLA_GIT_REV")
        && !rev.trim().is_empty()
    {
        println!("cargo:rustc-env=BLOCKZILLA_GIT_REV={}", rev.trim());
        return;
    }
    let rev = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=BLOCKZILLA_GIT_REV={rev}");
}
