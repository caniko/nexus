use std::{
    collections::HashMap,
    ffi::{CString, OsStr},
    fs::File,
    io::{Read, Write},
    os::fd::OwnedFd,
    path::{Component, Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, Gid, Mode, OFlags},
    io::Errno,
};

use crate::{
    auth::{any_token_claim, token_matches},
    db::Token,
};

pub(super) const DIR_LOCK_NAME: &str = ".nexus-reconcile.lock";
pub(super) const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) type LockBudgets = HashMap<(u64, u64), Duration>;

fn is_reserved_component(name: &OsStr) -> bool {
    name == OsStr::new(DIR_LOCK_NAME)
        || name
            .to_str()
            .is_some_and(|s| s.starts_with(".nexus-token-") && s.ends_with(".tmp"))
}

pub(super) fn normalize(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "output path must be absolute");
    ensure!(
        path.to_str().is_some_and(|s| !s.contains('\0')),
        "output path must be UTF-8 without NUL"
    );
    ensure!(
        !path.components().any(|c| c == Component::ParentDir),
        "output path must not contain '..'"
    );
    let path: PathBuf = path.components().collect();
    ensure!(
        !path.starts_with("/nix/store"),
        "output path must be outside /nix/store"
    );
    ensure!(path.file_name().is_some(), "output path must name a file");
    ensure!(
        !path
            .components()
            .any(|c| matches!(c, Component::Normal(name) if is_reserved_component(name))),
        "output path uses a reserved Nexus internal filename"
    );
    Ok(path)
}

#[derive(Clone, Copy)]
pub(super) struct Permissions {
    mode: Mode,
    gid: Gid,
}

impl Permissions {
    pub(super) fn validate(mode: Option<&str>, group: Option<&str>) -> Result<Self> {
        let mode = match mode.unwrap_or("0440") {
            "0400" => 0o400,
            "0440" => 0o440,
            "0600" => 0o600,
            "0640" => 0o640,
            _ => anyhow::bail!("invalid workload token file mode"),
        };
        let gid = group.map_or_else(|| Ok(rustix::process::getegid()), resolve_group)?;
        Ok(Self {
            mode: Mode::from_bits_truncate(mode),
            gid,
        })
    }

    pub(super) fn reader_gid(self) -> Option<i64> {
        self.mode
            .contains(Mode::RGRP)
            .then(|| i64::from(self.gid.as_raw()))
    }

    pub(super) fn matches(self, file: &File) -> Result<bool> {
        let stat = checked_stat(file)?;
        Ok(self.mode_matches(
            stat.st_uid,
            rustix::process::geteuid().as_raw(),
            stat.st_mode,
            stat.st_gid,
            has_extended_posix_acl(file)?,
        ))
    }

    pub(super) fn requires_rotation(self, file: &File) -> Result<bool> {
        let stat = checked_stat(file)?;
        Ok(self.mode_requires_rotation(
            stat.st_uid,
            rustix::process::geteuid().as_raw(),
            stat.st_mode,
            stat.st_gid,
            has_extended_posix_acl(file)?,
        ))
    }

    fn mode_matches(self, uid: u32, euid: u32, mode: fs::RawMode, gid: u32, has_acl: bool) -> bool {
        uid == euid
            && Mode::from_raw_mode(mode) == self.mode
            && gid == self.gid.as_raw()
            && !has_acl
    }

    fn mode_requires_rotation(
        self,
        uid: u32,
        euid: u32,
        mode: fs::RawMode,
        gid: u32,
        has_acl: bool,
    ) -> bool {
        uid != euid
            || has_acl
            || mode & 0o7037 != 0
            || (mode & 0o040 != 0 && (!self.mode.contains(Mode::RGRP) || gid != self.gid.as_raw()))
    }

    pub(super) fn apply(self, file: &File) -> Result<()> {
        let stat = checked_stat(file)?;
        strip_extended_posix_acl(file)?;
        if stat.st_gid != self.gid.as_raw() {
            if stat.st_mode & 0o077 != 0 {
                fs::fchmod(file, self.mode & Mode::RWXU)?;
            }
            fs::fchown(file, None, Some(self.gid))?;
        }
        fs::fchmod(file, self.mode)?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
const ACCESS_ACL: &std::ffi::CStr = c"system.posix_acl_access";

#[cfg(target_os = "linux")]
fn has_extended_posix_acl(file: &File) -> Result<bool> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: the size query takes a null buffer; the read takes a live writable slice.
        let size = unsafe {
            libc::fgetxattr(
                file.as_raw_fd(),
                ACCESS_ACL.as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        let read = if size < 0 {
            size
        } else {
            let mut acl = vec![0; size as usize];
            let read = unsafe {
                libc::fgetxattr(
                    file.as_raw_fd(),
                    ACCESS_ACL.as_ptr(),
                    acl.as_mut_ptr().cast(),
                    acl.len(),
                )
            };
            if read >= 0 {
                if read > size {
                    continue;
                }
                return Ok(extended_acl_bytes(&acl[..read as usize]));
            }
            read
        };
        debug_assert_eq!(read, -1);
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ERANGE) => continue,
            Some(libc::ENODATA | libc::EOPNOTSUPP) => return Ok(false),
            _ => return Err(error).context("inspect credential access ACL"),
        }
    }
}

#[cfg(target_os = "linux")]
fn extended_acl_bytes(acl: &[u8]) -> bool {
    let Some(entries) = acl.strip_prefix(&2u32.to_le_bytes()) else {
        return true;
    };
    let (entries, remainder) = entries.as_chunks::<8>();
    !remainder.is_empty()
        || entries
            .iter()
            .any(|e| !matches!(u16::from_le_bytes([e[0], e[1]]), 0x01 | 0x04 | 0x20))
}

#[cfg(target_os = "linux")]
fn strip_extended_posix_acl(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    if has_extended_posix_acl(file)? {
        // SAFETY: the borrowed file descriptor and static C string remain valid.
        if unsafe { libc::fremovexattr(file.as_raw_fd(), ACCESS_ACL.as_ptr()) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ENODATA) {
                return Err(error).context("remove credential access ACL");
            }
        }
        ensure!(
            !has_extended_posix_acl(file)?,
            "credential still has an extended access ACL"
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn has_extended_posix_acl(_: &File) -> Result<bool> {
    anyhow::bail!("workload token reconciliation requires Linux POSIX ACL support")
}

#[cfg(not(target_os = "linux"))]
fn strip_extended_posix_acl(_: &File) -> Result<()> {
    anyhow::bail!("workload token reconciliation requires Linux POSIX ACL support")
}

fn resolve_group(name: &str) -> Result<Gid> {
    ensure!(!name.is_empty(), "workload token group must not be empty");
    let name = CString::new(name).context("invalid workload token group name")?;
    let mut buffer = vec![0u8; 1024];
    loop {
        let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: all outputs are writable and live through the call. The group is
        // initialized only on success with a non-null result; we copy just its GID.
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                group.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status))
                .context("resolve workload token group");
        }
        ensure!(!found.is_null(), "unknown workload token group");
        return Ok(Gid::from_raw(unsafe { group.assume_init() }.gr_gid));
    }
}

pub(super) struct Parent<'a> {
    dir: OwnedFd,
    ancestors: Vec<OwnedFd>,
    name: &'a OsStr,
    lock_file: Option<OwnedFd>,
}

pub(super) enum Target {
    Missing,
    Unsafe,
    ForeignUnsafe,
    Hardlinked,
    Unreadable(fs::Stat),
    File { file: File, foreign: bool },
}

pub(super) enum InstallError {
    PreRename(anyhow::Error),
    PostRename(anyhow::Error),
}

pub(super) enum ParentLookup<'a> {
    Missing,
    Ready(Parent<'a>),
    Unsafe(anyhow::Error),
}

pub(super) fn parent(path: &Path, create: bool) -> Result<ParentLookup<'_>> {
    parent_impl(path, create, false)
}

pub(super) fn parent_for_audit(path: &Path) -> Result<ParentLookup<'_>> {
    parent_impl(path, false, true)
}

fn is_safe_parent_dir(stat: &fs::Stat, euid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_uid == euid
        && stat.st_mode & 0o022 == 0
        && (stat.st_mode & 0o100 != 0 || stat.st_mode & 0o011 == 0)
}

fn is_safe_ancestor_dir(stat: &fs::Stat, euid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && (stat.st_uid == 0 || stat.st_uid == euid)
        && (stat.st_mode & 0o022 == 0 || stat.st_mode & 0o1000 != 0)
        && !(stat.st_uid == euid && stat.st_mode & 0o100 == 0 && stat.st_mode & 0o011 != 0)
}

fn create_directory(dir: &OwnedFd, component: &OsStr, flags: OFlags) -> Result<Option<OwnedFd>> {
    let mode = Mode::from_bits_truncate(0o711);
    let context = "create credential output directory";
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Set and sync the final mode before publishing the directory under its real name.
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).context("OS random source unavailable")?;
        let staging = staging_name(&hex::encode(nonce));
        let staging = staging.as_str();
        fs::mkdirat(dir, staging, mode).context(context)?;
        let result = (|| {
            let next = fs::openat(dir, staging, flags, Mode::empty())
                .context("open credential output directory without following symlinks")?;
            fs::fchmod(&next, mode)?;
            fs::fsync(&next)?;
            match fs::renameat_with(dir, staging, dir, component, fs::RenameFlags::NOREPLACE) {
                Ok(()) => Ok(Some(next)),
                Err(Errno::EXIST) => Ok(None),
                Err(error) => Err(error).context(context),
            }
        })();
        match &result {
            Ok(Some(_)) => fs::fsync(dir)?,
            _ => {
                let _ = fs::unlinkat(dir, staging, AtFlags::REMOVEDIR);
            }
        }
        result
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        match fs::mkdirat(dir, component, mode) {
            Ok(()) => {}
            Err(Errno::EXIST) => return Ok(None),
            Err(error) => return Err(error).context(context),
        }
        let next = fs::openat(dir, component, flags, Mode::empty())
            .context("open credential output directory without following symlinks")?;
        fs::fchmod(&next, mode)?;
        fs::fsync(&next)?;
        fs::fsync(dir)?;
        Ok(Some(next))
    }
}

fn parent_impl(path: &Path, create: bool, audit_only: bool) -> Result<ParentLookup<'_>> {
    let name = path.file_name().context("output path must name a file")?;
    let parent = path.parent().context("output path must have a parent")?;
    #[cfg(target_os = "linux")]
    let access = if audit_only {
        OFlags::PATH
    } else {
        OFlags::RDONLY
    };
    #[cfg(not(target_os = "linux"))]
    let access = {
        let _ = audit_only;
        OFlags::RDONLY
    };
    let flags = access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = fs::open("/", flags, Mode::empty())?;
    let mut ancestors = Vec::new();
    let euid = rustix::process::geteuid().as_raw();
    let mut components = parent
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .peekable();
    let unsafe_parent = "credential output directory must be owned by Nexus and not group- or world-writable or searchable only by group/other";
    let unsafe_ancestor = "credential output ancestor directory is writable by untrusted users or has unsafe ownership or search permissions";
    // Resolve each component relative to a pinned descriptor, never through a symlink.
    loop {
        let stat = fs::fstat(&dir)?;
        let Some(component) = components.next() else {
            if !is_safe_parent_dir(&stat, euid) {
                return Ok(ParentLookup::Unsafe(anyhow::anyhow!(unsafe_parent)));
            }
            break;
        };
        if !is_safe_ancestor_dir(&stat, euid) {
            return Ok(ParentLookup::Unsafe(anyhow::anyhow!(unsafe_ancestor)));
        }
        let opened = match fs::openat(&dir, component, flags, Mode::empty()) {
            Err(Errno::NOENT) if !create => return Ok(ParentLookup::Missing),
            Err(Errno::NOENT) => match create_directory(&dir, component, flags)? {
                Some(next) => Ok(next),
                None => fs::openat(&dir, component, flags, Mode::empty()),
            },
            opened => opened,
        };
        let next = match opened {
            Ok(next) => next,
            Err(error) => {
                let contextual = anyhow::Error::new(error)
                    .context("open credential output directory without following symlinks");
                if matches!(error, Errno::LOOP | Errno::NOTDIR) {
                    return Ok(ParentLookup::Unsafe(contextual));
                }
                if error == Errno::ACCESS {
                    match fs::statat(&dir, component, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(child) => {
                            if FileType::from_raw_mode(child.st_mode) != FileType::Directory {
                                return Ok(ParentLookup::Unsafe(contextual));
                            }
                            if components.peek().is_none() {
                                if !is_safe_parent_dir(&child, euid) {
                                    return Ok(ParentLookup::Unsafe(anyhow::anyhow!(
                                        unsafe_parent
                                    )));
                                }
                            } else if !is_safe_ancestor_dir(&child, euid) {
                                return Ok(ParentLookup::Unsafe(anyhow::anyhow!(unsafe_ancestor)));
                            }
                        }
                        Err(Errno::ACCESS) if stat.st_mode & 0o011 != 0 => {
                            return Ok(ParentLookup::Unsafe(contextual));
                        }
                        Err(_) => {}
                    }
                }
                return Err(contextual);
            }
        };
        let next_stat = fs::fstat(&next)?;
        if stat.st_uid == euid || next_stat.st_uid == euid {
            ancestors.push(dir);
        }
        dir = next;
    }
    Ok(ParentLookup::Ready(Parent {
        dir,
        ancestors,
        name,
        lock_file: None,
    }))
}

pub(super) fn staging_name(token_id: &str) -> String {
    format!(".nexus-token-{token_id}.tmp")
}

fn valid_staging_id(token_id: &str) -> bool {
    token_id.len() == 32 && token_id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn safe_file(stat: &fs::Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1
}

fn check_stat(stat: fs::Stat) -> Result<fs::Stat> {
    ensure!(
        safe_file(&stat),
        "credential output must be a singly linked regular file"
    );
    Ok(stat)
}

fn checked_stat(file: &File) -> Result<fs::Stat> {
    check_stat(fs::fstat(file)?)
}

pub(super) fn stat_is_exposed(stat: &fs::Stat) -> bool {
    stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o7077 != 0
}

pub(super) const MAX_CREDENTIAL_BYTES: usize = 4096;

pub(super) fn read(file: &File) -> Result<Option<String>> {
    let mut bytes = Vec::new();
    file.take(MAX_CREDENTIAL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(if bytes.len() <= MAX_CREDENTIAL_BYTES {
        String::from_utf8(bytes).ok()
    } else {
        None
    })
}

impl Parent<'_> {
    #[allow(clippy::unnecessary_cast)] // Stat field widths vary by platform.
    pub(super) fn dir_id(&self) -> Result<(u64, u64)> {
        let stat = fs::fstat(&self.dir)?;
        Ok((stat.st_dev as u64, stat.st_ino as u64))
    }

    pub(super) async fn lock_exclusive_budget(
        &mut self,
        budgets: &mut LockBudgets,
        cap: Duration,
    ) -> Result<()> {
        let budget = budgets.entry(self.dir_id()?).or_insert(LOCK_TIMEOUT);
        let started = tokio::time::Instant::now();
        let result = self.lock_exclusive_timeout((*budget).min(cap)).await;
        *budget = budget.saturating_sub(started.elapsed());
        result
    }

    pub(super) async fn lock_exclusive_timeout(&mut self, timeout: Duration) -> Result<()> {
        let mode = Mode::RUSR | Mode::WUSR;
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(
            fs::openat(&self.dir, DIR_LOCK_NAME, flags, mode)
                .context("open credential directory lock")?,
        );
        let stat = fs::fstat(&file)?;
        ensure!(
            safe_file(&stat) && stat.st_uid == rustix::process::geteuid().as_raw(),
            "credential directory lock must be a singly linked regular file owned by Nexus"
        );
        strip_extended_posix_acl(&file)?;
        if Mode::from_raw_mode(stat.st_mode) != mode {
            fs::fchmod(&file, mode)?;
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match fs::flock(&file, fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    self.lock_file = Some(file.into());
                    return Ok(());
                }
                Err(Errno::WOULDBLOCK) => {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    ensure!(
                        !remaining.is_zero(),
                        "timed out waiting for credential directory lock"
                    );
                    // The holder may need this executor to finish its database work.
                    tokio::time::sleep(remaining.min(Duration::from_millis(20))).await;
                }
                Err(Errno::INTR) => {
                    ensure!(
                        tokio::time::Instant::now() < deadline,
                        "timed out waiting for credential directory lock"
                    );
                }
                Err(error) => return Err(error).context("lock credential output directory"),
            }
        }
    }

    fn target_stat(&self, name: &OsStr) -> Result<Option<fs::Stat>> {
        match fs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error).context("inspect credential output"),
        }
    }

    pub(super) fn sync(&self) -> Result<()> {
        fs::fsync(&self.dir)?;
        for ancestor in self.ancestors.iter().rev() {
            fs::fsync(ancestor)?;
        }
        Ok(())
    }

    pub(super) fn open_target(&self) -> Result<Target> {
        self.open_named(self.name)
    }

    pub(super) fn open_staging(&self, token_id: &str) -> Result<Target> {
        if !valid_staging_id(token_id) {
            return Ok(Target::Missing);
        }
        self.open_named(OsStr::new(&staging_name(token_id)))
    }

    fn open_named(&self, name: &OsStr) -> Result<Target> {
        let Some(stat) = self.target_stat(name)? else {
            return Ok(Target::Missing);
        };
        let euid = rustix::process::geteuid().as_raw();
        let foreign = |stat: &fs::Stat| {
            stat.st_uid != euid && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        };
        let unsafe_target = |stat: &fs::Stat| {
            if foreign(stat) {
                Target::ForeignUnsafe
            } else if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && stat.st_nlink > 1
            {
                Target::Hardlinked
            } else {
                Target::Unsafe
            }
        };
        if !safe_file(&stat) {
            return Ok(unsafe_target(&stat));
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = match fs::openat(&self.dir, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(Target::Missing),
            Err(Errno::LOOP) => return Ok(Target::Unsafe),
            Err(Errno::ACCESS) if foreign(&stat) => return Ok(Target::ForeignUnsafe),
            Err(Errno::ACCESS) => return Ok(Target::Unreadable(stat)),
            Err(error) => {
                return Err(error).context("open credential output without following symlinks");
            }
        };
        let stat = fs::fstat(&file)?;
        Ok(if safe_file(&stat) {
            Target::File {
                file,
                foreign: foreign(&stat),
            }
        } else {
            unsafe_target(&stat)
        })
    }

    fn ensure_target(&self, name: &OsStr, expected: Option<&File>, owned: bool) -> Result<()> {
        let inode = |stat: fs::Stat| (stat.st_dev, stat.st_ino);
        let expected = expected.map(checked_stat).transpose()?.map(inode);
        let current = self.target_stat(name)?.map(check_stat).transpose()?;
        ensure!(
            !owned
                || current
                    .as_ref()
                    .is_none_or(|stat| stat.st_uid == rustix::process::geteuid().as_raw()),
            "preserving foreign-owned retired workload credential output"
        );
        ensure!(
            expected == current.map(inode),
            "credential output changed before replacement or removal"
        );
        Ok(())
    }

    pub(super) fn install(
        &self,
        token_id: &str,
        value: &str,
        permissions: Permissions,
        expected: Option<&File>,
    ) -> std::result::Result<(), InstallError> {
        let name = staging_name(token_id);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(
            fs::openat(&self.dir, name.as_str(), flags, Mode::RUSR | Mode::WUSR)
                .context("create temporary credential file")
                .map_err(InstallError::PreRename)?,
        );
        let result = (|| -> Result<()> {
            file.write_all(value.as_bytes())?;
            permissions.apply(&file)?;
            file.sync_all()?;
            drop(file);
            self.publish(&name, expected)
        })();
        if let Err(error) = result {
            let error = match fs::unlinkat(&self.dir, name.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => error,
                Err(cleanup) => {
                    error.context(format!("could not remove temporary credential: {cleanup}"))
                }
            };
            return Err(InstallError::PreRename(error));
        }
        (|| -> Result<()> {
            self.sync()?;
            let Target::File { file, .. } = self.open_target()? else {
                anyhow::bail!("installed credential file is missing or unsafe");
            };
            ensure!(
                permissions.matches(&file)?
                    && read(&file)?.is_some_and(|raw| token_matches(&raw, value)),
                "installed credential failed read-back verification"
            );
            Ok(())
        })()
        .map_err(InstallError::PostRename)
    }

    fn publish(&self, staging: &str, expected: Option<&File>) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if expected.is_none() {
            fs::renameat_with(
                &self.dir,
                staging,
                &self.dir,
                self.name,
                fs::RenameFlags::NOREPLACE,
            )?;
            return Ok(());
        }
        self.ensure_target(self.name, expected, false)?;
        fs::renameat(&self.dir, staging, &self.dir, self.name)?;
        Ok(())
    }

    pub(super) fn clean_retired(&self, row: &Token) -> Result<()> {
        let staging = staging_name(&row.id);
        let staging = valid_staging_id(&row.id).then(|| OsStr::new(&staging));
        let mut first_error = None;
        let mut removed = false;
        for name in std::iter::once(self.name).chain(staging) {
            match self.clean_named(name, row) {
                Ok(unlinked) => removed |= unlinked,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        if (removed || first_error.is_none())
            && let Err(error) = self.sync()
        {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(()), Err)
    }

    fn clean_named(&self, name: &OsStr, row: &Token) -> Result<bool> {
        let file = match self.open_named(name)? {
            Target::Missing => return Ok(false),
            Target::Unsafe | Target::Hardlinked => {
                anyhow::bail!("preserving unsafe retired workload credential output")
            }
            Target::ForeignUnsafe => {
                anyhow::bail!("preserving unsafe foreign-owned retired workload credential output")
            }
            Target::Unreadable(_) => {
                anyhow::bail!("preserving unreadable retired workload credential output")
            }
            Target::File { foreign: true, .. } => {
                anyhow::bail!("preserving foreign-owned retired workload credential output")
            }
            Target::File {
                file,
                foreign: false,
            } => file,
        };
        if !read(&file)?.is_some_and(|raw| {
            any_token_claim(raw.trim_end_matches(['\r', '\n']))
                .is_some_and(|(_, id, digest)| id == row.id && token_matches(&row.digest, &digest))
        }) {
            return Ok(false);
        }
        self.ensure_target(name, Some(&file), true)?;
        fs::unlinkat(&self.dir, name, AtFlags::empty())
            .context("remove retired workload credential")?;
        Ok(true)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn empty_slot_install_does_not_replace_an_appearing_target() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    let target = root.join("target");
    let parent = Parent {
        dir: File::open(root).unwrap().into(),
        ancestors: vec![],
        name: OsStr::new("target"),
        lock_file: None,
    };
    assert!(matches!(parent.open_target().unwrap(), Target::Missing));
    let staging = ".staging";
    std::fs::write(root.join(staging), "replacement").unwrap();
    std::fs::write(&target, "appeared").unwrap();
    let error = parent.publish(staging, None).unwrap_err();
    assert_eq!(error.downcast_ref::<Errno>(), Some(&Errno::EXIST));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "appeared");
    std::fs::remove_file(&target).unwrap();
    parent.publish(staging, None).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "replacement");
}

#[cfg(target_os = "linux")]
#[test]
fn workload_directory_modes_under_restrictive_umask() {
    const CHILD: &str = "NEXUS_TEST_DIRECTORY_UMASK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new("sh")
            .args(["-c", "umask 077; exec \"$@\"", "sh"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "reconcile::files::workload_directory_modes_under_restrictive_umask",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let root = tempfile::tempdir().unwrap();
    let operator = root.path().canonicalize().unwrap().join("operator");
    let first = operator.join("first");
    let second = first.join("second");
    std::fs::create_dir(&operator).unwrap();
    assert!(matches!(
        parent(&second.join("token"), true).unwrap(),
        ParentLookup::Ready(_)
    ));
    for (dir, mode, entries) in [
        (&operator, 0o700, 1),
        (&first, 0o711, 1),
        (&second, 0o711, 0),
    ] {
        assert_eq!(fs::stat(dir).unwrap().st_mode & 0o777, mode);
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), entries);
    }
}

#[test]
fn reserved_credential_filenames_are_rejected() {
    for path in [
        "/tokens/.nexus-reconcile.lock",
        "/tokens/.nexus-token-id.tmp",
    ] {
        assert!(normalize(Path::new(path)).is_err());
    }
    assert!(normalize(Path::new("/tokens/.nexus-token-id")).is_ok());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn workload_lock_is_private_and_times_out_only_on_inode_contention() {
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(
        root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let path = root.path().join("token");
    let directory_reader = File::open(root.path()).unwrap();
    fs::flock(&directory_reader, fs::FlockOperation::LockExclusive).unwrap();

    let ParentLookup::Ready(mut holder) = parent(&path, false).unwrap() else {
        panic!("expected a safe credential directory");
    };
    let ParentLookup::Ready(mut contender) = parent(&path, false).unwrap() else {
        panic!("expected a safe credential directory");
    };
    let timeout = Duration::from_millis(30);
    holder.lock_exclusive_timeout(timeout).await.unwrap();
    let lock = fs::stat(root.path().join(DIR_LOCK_NAME)).unwrap();
    assert_eq!(lock.st_mode & 0o777, 0o600);
    let error = contender.lock_exclusive_timeout(timeout).await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("timed out waiting for credential directory lock")
    );
    drop(holder);
    contender.lock_exclusive_timeout(timeout).await.unwrap();
    drop(directory_reader);
}

#[test]
fn wrong_credential_owner_requires_rotation() {
    let permissions = Permissions {
        mode: Mode::from_bits_truncate(0o440),
        gid: Gid::from_raw(42),
    };
    assert!(permissions.mode_matches(1000, 1000, 0o440, 42, false));
    assert!(!permissions.mode_requires_rotation(1000, 1000, 0o440, 42, false));
    assert!(!permissions.mode_matches(1001, 1000, 0o440, 42, false));
    assert!(permissions.mode_requires_rotation(1001, 1000, 0o440, 42, false));
}

#[test]
fn credential_rotation_disallows_extra_group_and_special_bits() {
    let permissions = Permissions {
        mode: Mode::from_bits_truncate(0o440),
        gid: Gid::from_raw(42),
    };
    for mode in [0o400, 0o600, 0o440, 0o640] {
        assert!(!permissions.mode_requires_rotation(1000, 1000, mode, 42, false));
    }
    for bit in [0o001, 0o002, 0o004, 0o010, 0o020, 0o1000, 0o2000, 0o4000] {
        assert!(permissions.mode_requires_rotation(1000, 1000, 0o640 | bit, 42, false));
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn workload_acl_helpers_fail_closed() {
    let file = tempfile::tempfile().unwrap();
    assert!(has_extended_posix_acl(&file).is_err());
    assert!(strip_extended_posix_acl(&file).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn extended_acl_parser_treats_malformed_and_unknown_entries_as_extended() {
    assert!(extended_acl_bytes(&[]));
    assert!(extended_acl_bytes(&[3, 0, 0, 0]));
    let mut acl = vec![2, 0, 0, 0];
    for tag in [0x01, 0x04, 0x20] {
        acl.extend([tag, 0, 0, 0, 0, 0, 0, 0]);
    }
    assert!(!extended_acl_bytes(&acl));
    acl.push(0x02);
    assert!(extended_acl_bytes(&acl));
    acl.extend([0; 7]);
    assert!(extended_acl_bytes(&acl));
}
