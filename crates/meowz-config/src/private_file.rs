use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use std::time::SystemTime;

const OWNER_READ_WRITE: u32 = 0o600;

/// The bytes last loaded or committed by this running configuration.
#[derive(Debug)]
pub struct ConfigFileRevision {
    path: PathBuf,
    digest: Arc<Mutex<[u8; 32]>>,
}

impl Clone for ConfigFileRevision {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            digest: Arc::new(Mutex::new(
                *self.digest.lock().expect("config revision lock"),
            )),
        }
    }
}

impl ConfigFileRevision {
    /// Only a save of this owner may advance its digest. Transfer that
    /// owner into the blocking writer without sharing it with snapshots.
    pub(crate) fn for_save(&self) -> Self {
        Self {
            path: self.path.clone(),
            digest: Arc::clone(&self.digest),
        }
    }

    pub fn from_bytes(path: &Path, bytes: &[u8]) -> Self {
        Self {
            path: absolute_path(path),
            digest: Arc::new(Mutex::new(crate::sha256_bytes(bytes))),
        }
    }

    /// Adopt the exact bytes of the backing document after a successful reload.
    /// The caller must hold the runtime's configuration mutation lane.
    pub fn admit(&self, bytes: &[u8]) {
        *self.digest.lock().expect("config revision lock") = crate::sha256_bytes(bytes);
    }

    fn applies_to(&self, path: &Path) -> bool {
        self.path == absolute_path(path)
    }
}

fn absolute_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

#[derive(Debug)]
pub struct ConfigFileChanged;

impl std::fmt::Display for ConfigFileChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Configuration changed on disk. Reload and try again.")
    }
}

impl std::error::Error for ConfigFileChanged {}

pub(crate) fn save_config(
    path: &Path,
    yaml: &str,
    revision: Option<ConfigFileRevision>,
) -> io::Result<()> {
    prepare_save(path, yaml, revision)?.publish()
}

pub(crate) async fn save_config_async(
    path: &Path,
    yaml: String,
    revision: Option<ConfigFileRevision>,
) -> anyhow::Result<()> {
    let path = path.to_path_buf();
    let config =
        crate::spawn_blocking_with_current_dispatcher(move || prepare_save(&path, &yaml, revision))
            .await??;
    // A save cancelled during staging drops the pending files. The caller
    // only starts publication once staging has completed under its save lane.
    crate::spawn_blocking_with_current_dispatcher(move || config.publish()).await??;
    Ok(())
}

struct PendingSave {
    staged: StagedConfig,
    // The lock is on a stable sibling so it survives replacement of the YAML.
    _lock: File,
    revision: Option<ConfigFileRevision>,
    digest: [u8; 32],
}

impl PendingSave {
    fn publish(self) -> io::Result<()> {
        self.check_current()?;
        self.publish_after_check()
    }

    fn check_current(&self) -> io::Result<()> {
        check_revision(&self.staged.config.target, self.revision.as_ref())
    }

    fn publish_after_check(self) -> io::Result<()> {
        self.staged.publish()?;
        if let Some(revision) = self.revision {
            *revision.digest.lock().expect("config revision lock") = self.digest;
        }
        Ok(())
    }
}

// CLI generation and the daemon must coordinate on the same stable sibling,
// including across replacement of the YAML inode.
fn profile_lock(path: &Path) -> io::Result<File> {
    let mut lock_path = path.as_os_str().to_os_string();
    lock_path.push(".save.lock");
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(OWNER_READ_WRITE)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_READ_WRITE: u32 = 3;
        options
            .share_mode(FILE_SHARE_READ_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let lock = options.open(lock_path)?;
    if !lock.metadata()?.is_file() {
        return Err(io::Error::other(
            "configuration save lock is not a regular file",
        ));
    }
    Ok(lock)
}

#[cfg(feature = "surge-module-core")]
pub(crate) fn save_config_if_unchanged(path: &Path, original: &[u8], yaml: &str) -> io::Result<()> {
    let lock = profile_lock(path)?;
    meowz_common::fs_util::try_lock_exclusive(&lock)?;
    let revision = ConfigFileRevision::from_bytes(path, original);
    check_revision(path, Some(&revision))?;
    let staged = stage_config(path, yaml)?;
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other(ConfigFileChanged));
    }
    PendingSave {
        staged,
        _lock: lock,
        revision: Some(revision),
        digest: crate::sha256_bytes(yaml.as_bytes()),
    }
    .publish()
}

fn prepare_save(
    path: &Path,
    yaml: &str,
    revision: Option<ConfigFileRevision>,
) -> io::Result<PendingSave> {
    let lock = profile_lock(path)?;
    meowz_common::fs_util::lock_exclusive(&lock)?;
    check_revision(path, revision.as_ref())?;
    Ok(PendingSave {
        staged: stage_config(path, yaml)?,
        _lock: lock,
        revision,
        digest: crate::sha256_bytes(yaml.as_bytes()),
    })
}

pub(crate) fn check_revision(path: &Path, revision: Option<&ConfigFileRevision>) -> io::Result<()> {
    if let Some(revision) = revision {
        if !revision.applies_to(path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "configuration revision belongs to a different path",
            ));
        }
        let expected = *revision.digest.lock().expect("config revision lock");
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let mut file = match options.open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(io::Error::other(ConfigFileChanged));
            }
            Err(e) => return Err(e),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::other(ConfigFileChanged));
        }
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        if <[u8; 32]>::from(hash.finalize()) != expected {
            return Err(io::Error::other(ConfigFileChanged));
        }
    }
    Ok(())
}

#[cfg(all(
    feature = "surge-module",
    not(target_env = "ohos"),
    any(target_os = "linux", target_os = "macos", target_os = "ios")
))]
pub(crate) fn write_script_value(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    stage_write(path, OWNER_READ_WRITE, |file| file.write_all(bytes))?.publish()
}

pub(crate) async fn write_cache(path: &Path, bytes: Vec<u8>) {
    let path = path.to_path_buf();
    let staged = crate::spawn_blocking_with_current_dispatcher(move || {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        stage_write(&path, OWNER_READ_WRITE, |file| file.write_all(&bytes))
    })
    .await;
    if let Ok(Ok(staged)) = staged {
        let _ = crate::spawn_blocking_with_current_dispatcher(move || staged.publish()).await;
    }
}

pub(crate) async fn touch_cache(path: &Path, modified: SystemTime) -> bool {
    let path = path.to_path_buf();
    crate::spawn_blocking_with_current_dispatcher(move || touch_file(&path, modified))
        .await
        .is_ok_and(|res| res.is_ok())
}

fn touch_file(path: &Path, modified: SystemTime) -> io::Result<()> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.read(true);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        options.write(true);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    file.set_modified(modified)
}

struct StagedConfig {
    config: StagedWrite,
    backup: Option<StagedWrite>,
}

impl StagedConfig {
    fn publish(self) -> io::Result<()> {
        // Put the live rename immediately after the revision check.
        // Keep the previous backup if publication of the live file fails.
        self.config.publish()?;
        if let Some(backup) = self.backup {
            let _ = backup.publish();
        }
        Ok(())
    }
}

fn stage_config(path: &Path, yaml: &str) -> io::Result<StagedConfig> {
    let config = stage_write(path, OWNER_READ_WRITE, |file| {
        file.write_all(yaml.as_bytes())
    })?;
    // Keep the backup best-effort and the live file in place until the
    // replacement is ready to publish.
    let backup = stage_backup(path);
    Ok(StagedConfig { config, backup })
}

fn stage_backup(path: &Path) -> Option<StagedWrite> {
    if !fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // A config path changed during staging must not redirect the backup
    // to another file or cause us to block opening a FIFO.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut source = options.open(path).ok()?;
    let metadata = source.metadata().ok()?;
    if !metadata.is_file() {
        return None;
    }
    let mut backup_path = path.as_os_str().to_os_string();
    backup_path.push(".bak");
    stage_write(Path::new(&backup_path), private_mode(&metadata), |file| {
        io::copy(&mut source, file)?;
        Ok(())
    })
    .ok()
}

struct StagedWrite {
    scratch: PathBuf,
    target: PathBuf,
    published: bool,
}

impl StagedWrite {
    fn publish(mut self) -> io::Result<()> {
        fs::rename(&self.scratch, &self.target)?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.scratch);
        }
    }
}

/// Creates the scratch file with private permissions before writing any
/// credentials. Exclusive creation keeps each writer on its own inode.
fn stage_write(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<StagedWrite> {
    meowz_common::fs_util::sweep_scratch_siblings(path, meowz_common::fs_util::SCRATCH_STALE_AGE);
    #[cfg(not(windows))]
    let mut options = OpenOptions::new();
    #[cfg(not(windows))]
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let existing_mode = fs::metadata(path)
            .ok()
            .filter(fs::Metadata::is_file)
            .map_or(OWNER_READ_WRITE, |metadata| private_mode(&metadata));
        options.mode(mode & existing_mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let (scratch, mut file) = loop {
        let scratch = crate::unique_scratch_path(path);
        #[cfg(windows)]
        let opened = meowz_common::fs_util::OwnerSecurity::create_file(&scratch);
        #[cfg(not(windows))]
        let opened = options.open(&scratch);
        match opened {
            Ok(file) => break (scratch, file),
            // A recent scratch file can survive a restart with the same
            // PID, notably when the process runs as PID 1 in a container.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };
    let staged = StagedWrite {
        scratch,
        target: path.to_path_buf(),
        published: false,
    };
    let result = write(&mut file);
    drop(file);
    result?;
    Ok(staged)
}

fn private_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.permissions().mode() & OWNER_READ_WRITE
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        OWNER_READ_WRITE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "surge-module-core")]
    #[test]
    fn concurrent_or_stale_generation_preserves_the_current_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("meowz.yaml");
        fs::write(&path, "mode: rule").unwrap();
        let lock = profile_lock(&path).unwrap();
        meowz_common::fs_util::lock_exclusive(&lock).unwrap();
        assert!(save_config_if_unchanged(&path, b"mode: rule", "mode: global").is_err());
        drop(lock);
        assert_eq!(fs::read_to_string(&path).unwrap(), "mode: rule");
        let stale = ConfigFileRevision::from_bytes(&path, b"mode: rule");
        save_config_if_unchanged(&path, b"mode: rule", "mode: direct").unwrap();
        assert!(save_config_if_unchanged(&path, b"mode: rule", "mode: global").is_err());
        assert!(save_config(&path, "mode: global", Some(stale)).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "mode: direct");
        assert_eq!(
            fs::read(dir.path().join("meowz.yaml.bak")).unwrap(),
            b"mode: rule"
        );
        let count = 3; // Live profile, backup and stable .save.lock.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), count);
    }

    #[test]
    fn discarded_save_leaves_live_files_and_removes_scratch() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.yaml");
        let backup = dir.path().join("config.yaml.bak");
        fs::write(&config, "mode: rule").unwrap();
        fs::write(&backup, "mode: global").unwrap();

        let pending = stage_config(&config, "mode: direct").unwrap();
        assert!(pending.backup.is_some());
        assert_eq!(fs::read_to_string(&config).unwrap(), "mode: rule");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "mode: global");
        drop(pending);

        assert_eq!(fs::read_to_string(&config).unwrap(), "mode: rule");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "mode: global");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn external_replacement_during_staging_keeps_both_live_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let backup = dir.path().join("config.yaml.bak");
        fs::write(&path, "mode: rule\n").unwrap();
        fs::write(&backup, "mode: global\n").unwrap();
        let revision = ConfigFileRevision::from_bytes(&path, b"mode: rule\n");
        let pending = prepare_save(&path, "mode: direct\n", Some(revision)).unwrap();
        let newer = dir.path().join("newer.yaml");
        fs::write(&newer, b"mode: rule\nx-late: true\n").unwrap();
        fs::rename(newer, &path).unwrap();

        let error = pending.publish().unwrap_err();
        assert!(error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<ConfigFileChanged>));
        assert_eq!(fs::read(&path).unwrap(), b"mode: rule\nx-late: true\n");
        assert_eq!(fs::read(&backup).unwrap(), b"mode: global\n");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[test]
    fn separate_writers_with_the_same_base_have_only_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "mode: rule\n").unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let writers = ["mode: direct\n", "mode: global\n"].map(|yaml| {
                let revision = ConfigFileRevision::from_bytes(&path, b"mode: rule\n");
                let (path, barrier) = (&path, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    save_config(path, yaml, Some(revision))
                })
            });
            let mut successes = 0;
            for writer in writers {
                match writer.join().unwrap() {
                    Ok(()) => successes += 1,
                    Err(error) => assert!(error.get_ref().is_some_and(
                        <dyn std::error::Error + Send + Sync>::is::<ConfigFileChanged>
                    )),
                }
            }
            assert_eq!(successes, 1);
        });
        assert_eq!(
            fs::read(path.with_extension("yaml.bak")).unwrap(),
            b"mode: rule\n"
        );
    }

    #[test]
    fn failed_live_rename_leaves_the_previous_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let backup = dir.path().join("config.yaml.bak");
        fs::write(&path, b"mode: rule\n").unwrap();
        fs::write(&backup, b"mode: global\n").unwrap();
        let revision = ConfigFileRevision::from_bytes(&path, b"mode: rule\n");
        let pending = prepare_save(&path, "mode: direct\n", Some(revision)).unwrap();
        fs::remove_file(&pending.staged.config.scratch).unwrap();

        let error = pending.publish().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(fs::read(&path).unwrap(), b"mode: rule\n");
        assert_eq!(fs::read(&backup).unwrap(), b"mode: global\n");
    }

    #[test]
    fn an_unlocked_writer_can_replace_the_file_after_the_final_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, b"mode: rule\n").unwrap();
        let revision = ConfigFileRevision::from_bytes(&path, b"mode: rule\n");
        let pending = prepare_save(&path, "mode: direct\n", Some(revision)).unwrap();

        pending.check_current().unwrap();
        let external = dir.path().join("external.yaml");
        fs::write(&external, b"mode: rule\nx-unlocked: true\n").unwrap();
        fs::rename(external, &path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"mode: rule\nx-unlocked: true\n");
        pending.publish_after_check().unwrap();

        // An ordinary rename cannot condition its update on the inode/hash read above.
        assert_eq!(fs::read(&path).unwrap(), b"mode: direct\n");
        assert_eq!(
            fs::read(path.with_extension("yaml.bak")).unwrap(),
            b"mode: rule\n"
        );
    }
}
