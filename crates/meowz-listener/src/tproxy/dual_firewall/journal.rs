//! One stable, host-private inode per policy. Keep its advisory lock for
//! the entire lease, including failed teardown. Never rename/unlink it:
//! a second inode would allow two independent writers. Each durable line
//! contains only successful creation receipts, never inferred ownership.

use super::{
    validate_selector, FamilyGuard, IptablesFamilyGuard, NftFamilyGuard, Resources,
    RoutePolicyGuard,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub(super) struct Journal {
    file: File,
    scope: String,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "untrusted, incomplete or out-of-scope TPROXY journal",
    )
}

fn scope(file: &File) -> io::Result<String> {
    let m = file.metadata()?;
    let net = fs::metadata("/proc/thread-self/ns/net")?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    if m.nlink() != 1 || boot.trim().is_empty() {
        return Err(invalid());
    }
    Ok(format!(
        "mz1:{}:{}:{}:{}",
        boot.trim(),
        net.ino(),
        m.dev(),
        m.ino()
    ))
}

fn identity(g: Option<&FamilyGuard>) -> [u32; 3] {
    let (kind, (pid, seq)) = match g {
        None => return [0; 3],
        Some(FamilyGuard::Nft(g)) => (1, g.identity()),
        Some(FamilyGuard::Iptables(g)) => (2, g.identity()),
    };
    [kind, pid, seq]
}

fn decode(v6: bool, fields: [u32; 3], bits: u8) -> io::Result<Option<FamilyGuard>> {
    let [kind, pid, seq] = fields;
    if fields == [0; 3] {
        return Ok(None);
    }
    if bits != 3 || pid == 0 || seq == 0 {
        return Err(invalid());
    }
    Ok(Some(match kind {
        1 => FamilyGuard::Nft(NftFamilyGuard::from_identity(v6, pid, seq)),
        2 => FamilyGuard::Iptables(IptablesFamilyGuard::from_identity(v6, pid, seq)),
        _ => return Err(invalid()),
    }))
}

impl Journal {
    fn open(path: &Path, create: bool) -> io::Result<Self> {
        // SAFETY: geteuid takes no arguments and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let parent = fs::symlink_metadata(path.parent().ok_or_else(invalid)?)?;
        if !path.is_absolute()
            || !parent.is_dir()
            || parent.uid() != uid
            || parent.mode() & 0o022 != 0
        {
            return Err(invalid());
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(create)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != uid || m.mode() & 0o077 != 0 {
            return Err(invalid());
        }
        // The host's status probe and this lease must contend on the same
        // inode even where Android's std File locking is unsupported.
        meowz_common::fs_util::try_lock_exclusive(&file)?;
        Ok(Self {
            scope: scope(&file)?,
            file,
        })
    }

    pub(super) fn acquire(path: &Path) -> io::Result<Self> {
        let lease = Self::open(path, true)?;
        if lease.file.metadata()?.len() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "recover previous TPROXY lease first",
            ));
        }
        Ok(lease)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        if scope(&self.file)? != self.scope {
            return Err(invalid());
        }
        Ok(())
    }

    // A crash between a kernel mutation and its ACK must not turn a
    // previous snapshot into authority to remove dependent routes.
    pub(super) fn begin(&mut self) -> io::Result<()> {
        self.check()?;
        self.file.write_all(b"pending\n")?;
        self.file.sync_all()
    }

    pub(super) fn record(
        &mut self,
        p: &RoutePolicyGuard,
        v4: Option<&FamilyGuard>,
        v6: Option<&FamilyGuard>,
    ) -> io::Result<()> {
        self.check()?;
        if p.is_torn_down() && v4.is_none() && v6.is_none() {
            self.file.set_len(0)?;
        } else {
            let [a, b, c] = identity(v4);
            let [d, e, f] = identity(v6);
            let line = format!(
                "{} {} {} {} {} {} {} {} {} {a} {b} {c} {d} {e} {f} end\n",
                self.scope,
                p.table,
                p.priority,
                p.mark.0,
                p.mark.1,
                p.lo,
                p.nonce,
                p.owned[0],
                p.owned[1]
            );
            self.file.write_all(line.as_bytes())?;
        }
        self.file.sync_all()
    }

    pub(super) fn recover(path: &Path) -> io::Result<Option<Resources>> {
        let mut journal = Self::open(path, false)?;
        // Read just the last complete snapshot; a torn tail is not authority.
        let len = journal.file.metadata()?.len();
        if len == 0 {
            return Ok(None);
        }
        use std::io::{Seek, SeekFrom};
        journal
            .file
            .seek(SeekFrom::Start(len.saturating_sub(512)))?;
        let mut tail = String::new();
        Read::by_ref(&mut journal.file)
            .take(513)
            .read_to_string(&mut tail)?;
        let last = tail
            .strip_suffix(" end\n")
            .and_then(|s| s.lines().last())
            .ok_or_else(invalid)?;
        let mut fields = last.split_ascii_whitespace();
        if fields.next() != Some(journal.scope.as_str()) {
            return Err(invalid());
        }
        let mut next = || {
            fields
                .next()
                .ok_or_else(invalid)?
                .parse::<u32>()
                .map_err(|_| invalid())
        };
        let policy = RoutePolicyGuard {
            table: next()?,
            priority: next()?,
            mark: (next()?, next()?),
            lo: next()?,
            nonce: next()?,
            owned: [
                next()?.try_into().map_err(|_| invalid())?,
                next()?.try_into().map_err(|_| invalid())?,
            ],
        };
        validate_selector(policy.table, policy.priority, policy.mark)?;
        if policy.lo == 0
            || policy.nonce == 0
            || policy.is_torn_down()
            || policy.owned.iter().any(|v| !matches!(v, 0 | 1 | 3 | 4 | 5))
        {
            return Err(invalid());
        }
        let v4 = decode(false, [next()?, next()?, next()?], policy.owned[0])?;
        let v6 = decode(true, [next()?, next()?, next()?], policy.owned[1])?;
        if fields.next().is_some() {
            return Err(invalid());
        }
        Ok(Some(Resources {
            v4,
            v6,
            policy,
            journal: Some(journal),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn journal_and_host_probe_exclude_each_other_on_one_inode() {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("owner");
        let owner = Journal::acquire(&path).unwrap();
        // The host opens a separate, read-only descriptor to probe status.
        let probe = File::open(&path).unwrap();
        let inode = probe.metadata().unwrap().ino();
        assert!(matches!(
            meowz_common::fs_util::try_lock_exclusive(&probe),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(owner);
        meowz_common::fs_util::try_lock_exclusive(&probe).unwrap();
        for result in [
            Journal::acquire(&path).map(drop),
            Journal::recover(&path).map(drop),
        ] {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
        drop(probe);
        assert!(Journal::recover(&path).unwrap().is_none());
        let next = Journal::acquire(&path).unwrap();
        assert_eq!(next.file.metadata().unwrap().ino(), inode);
    }

    #[test]
    fn receipts_are_private_and_bound_to_the_original_file() {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("owner");
        let mut j = Journal::acquire(&path).unwrap();
        let p = RoutePolicyGuard {
            table: 555,
            priority: 888,
            mark: (4, 12),
            lo: 1,
            nonce: 777,
            owned: [3, 3],
        };
        let v4 = FamilyGuard::Nft(NftFamilyGuard::from_identity(false, 321, 456));
        let v6 = FamilyGuard::Iptables(IptablesFamilyGuard::from_identity(true, 321, 789));
        j.record(&p, Some(&v4), Some(&v6)).unwrap();
        drop(j);
        let copy = dir.path().join("copy");
        fs::copy(&path, &copy).unwrap();
        assert!(Journal::recover(&copy).is_err());
        let link = dir.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(Journal::recover(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Journal::recover(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let state = Journal::recover(&path).unwrap().unwrap();
        assert_eq!(state.policy, p);
        assert_eq!(identity(state.v4.as_ref()), [1, 321, 456]);
        assert_eq!(identity(state.v6.as_ref()), [2, 321, 789]);
    }

    #[test]
    fn interrupted_create_or_torn_receipt_never_authorizes_cleanup() {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = dir.path().join("owner");
        let mut j = Journal::acquire(&path).unwrap();
        j.begin().unwrap();
        drop(j);
        assert!(Journal::recover(&path).is_err());
        assert!(Journal::acquire(&path).is_err());
        fs::write(&path, b"broken end\n").unwrap();
        assert!(Journal::recover(&path).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"broken end\n");
    }
}
