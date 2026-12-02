//! Process-wide meowz home directory.
//!
//! `set_home_dir` must be called once at startup (from `-d` CLI flag) before
//! any of the path helpers in `meowz-config` or `meowz-rules` are invoked.
//! After that, all resource-path helpers (`default_geoip_path`,
//! `default_asn_path`, `default_geosite_candidates`, …) resolve under this
//! directory instead of the XDG / `$HOME/.config` fallback.

use std::path::{Path, PathBuf};

static MEOWZ_HOME_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Set the process-wide meowz home directory from the `-d` CLI flag.
///
/// First write wins; subsequent calls are silently ignored (idempotent).
/// Must be called before any path helper that delegates to `meowz_home_dir`.
pub fn set_home_dir(dir: PathBuf) {
    let _ = MEOWZ_HOME_DIR.set(dir);
}

/// Return the stored home directory, or `None` if `set_home_dir` was never
/// called.  Callers should fall back to the XDG / `$HOME/.config` chain when
/// this returns `None`.
pub fn meowz_home_dir() -> Option<PathBuf> {
    MEOWZ_HOME_DIR.get().cloned()
}

/// The XDG fallback chain used when no `-d` home applies:
/// `$XDG_CONFIG_HOME/meowz`, `$HOME/.config/meowz`, `./meowz` last resort.
/// Shared so crates that cannot depend on `meowz-config` (e.g.
/// `meowz-proxy` — dependency cycle) resolve relative resource paths the
/// same way the config loader does.
pub fn xdg_home_dir() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    preferred_home(&base)
}

fn preferred_home(base: &Path) -> PathBuf {
    let current = base.join("meowz");
    let legacy = base.join("meow");
    if !current.exists() && legacy.is_dir() {
        legacy
    } else {
        current
    }
}

/// The effective meowz home directory: the `-d` override when set, else
/// [`xdg_home_dir`].
pub fn resolved_home_dir() -> PathBuf {
    meowz_home_dir().unwrap_or_else(xdg_home_dir)
}

#[cfg(test)]
mod tests {
    // OnceLock is process-global, so we cannot meaningfully test set/get in
    // isolation across parallel test threads.  The compile-time check below is
    // enough to confirm the API surface is correct.
    use super::*;
    use std::path::PathBuf;

    #[allow(dead_code, reason = "compile-time shape check, never executed")]
    fn _shape_check() {
        set_home_dir(PathBuf::from("/tmp/meowz"));
        let _: Option<PathBuf> = meowz_home_dir();
    }

    #[test]
    fn existing_home_is_used_until_the_new_directory_exists() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join("meow");
        let current = root.path().join("meowz");
        assert_eq!(preferred_home(root.path()), current);
        std::fs::create_dir(&legacy).unwrap();
        assert_eq!(preferred_home(root.path()), legacy);
        std::fs::create_dir(&current).unwrap();
        assert_eq!(preferred_home(root.path()), current);
    }
}
