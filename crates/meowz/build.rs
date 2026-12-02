//! Exposes the reported binary version as `MEOWZ_VERSION`.
//!
//! Normally this is just `CARGO_PKG_VERSION`. The rolling alpha prerelease
//! workflow sets `MEOWZ_VERSION_SUFFIX` (e.g. `-alpha+abc1234`) so an alpha
//! binary is identifiable in `meowz -v` / `meowz --version` (issue #565).

fn main() {
    println!("cargo:rerun-if-env-changed=MEOWZ_VERSION_SUFFIX");
    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let suffix = std::env::var("MEOWZ_VERSION_SUFFIX").unwrap_or_default();
    println!("cargo:rustc-env=MEOWZ_VERSION={base}{}", suffix.trim());
}
