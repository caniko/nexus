use std::{
    ffi::{CString, OsStr},
    fs::File,
    io::{Read, Write},
    os::fd::OwnedFd,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{self, AtFlags, FileType, Gid, Mode, OFlags},
    io::Errno,
};

use crate::auth::{random, token_matches};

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
    Ok(path)
}

#[derive(Clone, Copy)]
pub(super) struct Permissions {
    mode: Mode,
    gid: Option<Gid>,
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
        let gid = group.map(resolve_group).transpose()?;
        Ok(Self {
            mode: Mode::from_bits_truncate(mode),
            gid,
        })
    }

    pub(super) fn matches(self, file: &File) -> Result<bool> {
        let stat = checked_stat(file)?;
        Ok(Mode::from_raw_mode(stat.st_mode) == self.mode
            && self.gid.is_none_or(|gid| stat.st_gid == gid.as_raw()))
    }

    pub(super) fn apply(self, file: &File) -> Result<()> {
        let stat = checked_stat(file)?;
        if let Some(gid) = self.gid.filter(|gid| stat.st_gid != gid.as_raw()) {
            fs::fchown(file, None, Some(gid))?;
        }
        fs::fchmod(file, self.mode)?;
        Ok(())
    }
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
    name: &'a OsStr,
}

pub(super) fn parent(path: &Path, create: bool) -> Result<Option<Parent<'_>>> {
    let name = path.file_name().context("output path must name a file")?;
    let parent = path.parent().context("output path must have a parent")?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = fs::open("/", flags, Mode::empty())?;
    // Resolve each component relative to a pinned descriptor, never through a symlink.
    for component in parent.components() {
        let Component::Normal(component) = component else {
            continue;
        };
        dir = match fs::openat(&dir, component, flags, Mode::empty()) {
            Ok(next) => next,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(Errno::NOENT) => {
                let mode = Mode::from_bits_truncate(0o711);
                let created = match fs::mkdirat(&dir, component, mode) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(error) => return Err(error).context("create credential output directory"),
                };
                let next = fs::openat(&dir, component, flags, Mode::empty())
                    .context("open credential output directory without following symlinks")?;
                if created {
                    fs::fchmod(&next, mode)?;
                    fs::fsync(&next)?;
                    fs::fsync(&dir)?;
                }
                next
            }
            Err(error) => {
                return Err(error)
                    .context("open credential output directory without following symlinks");
            }
        };
    }
    Ok(Some(Parent { dir, name }))
}

fn check_stat(stat: fs::Stat) -> Result<fs::Stat> {
    ensure!(
        FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile && stat.st_nlink == 1,
        "credential output must be a singly linked regular file"
    );
    Ok(stat)
}

fn checked_stat(file: &File) -> Result<fs::Stat> {
    check_stat(fs::fstat(file)?)
}

pub(super) fn read(file: &File) -> Result<Option<String>> {
    const LIMIT: u64 = 4096;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    Ok(if bytes.len() as u64 <= LIMIT {
        String::from_utf8(bytes).ok()
    } else {
        None
    })
}

impl Parent<'_> {
    pub(super) fn check_target(&self) -> Result<bool> {
        match fs::statat(&self.dir, self.name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                check_stat(stat)?;
                Ok(true)
            }
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(error).context("inspect credential output"),
        }
    }

    pub(super) fn open_target(&self) -> Result<Option<File>> {
        if !self.check_target()? {
            return Ok(None);
        }
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let file = File::from(
            fs::openat(&self.dir, self.name, flags, Mode::empty())
                .context("open credential output without following symlinks")?,
        );
        checked_stat(&file)?;
        Ok(Some(file))
    }

    pub(super) fn install(&self, value: &str, permissions: Permissions) -> Result<()> {
        let name = format!(".nexus-token-{}.tmp", random()?);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut file = File::from(
            fs::openat(&self.dir, name.as_str(), flags, Mode::RUSR | Mode::WUSR)
                .context("create temporary credential file")?,
        );
        let result = (|| -> Result<()> {
            file.write_all(value.as_bytes())?;
            permissions.apply(&file)?;
            file.sync_all()?;
            drop(file);
            self.check_target()?;
            fs::renameat(&self.dir, name.as_str(), &self.dir, self.name)?;
            fs::fsync(&self.dir)?;
            let file = self
                .open_target()?
                .context("installed credential file is missing")?;
            ensure!(
                permissions.matches(&file)?
                    && read(&file)?.is_some_and(|raw| token_matches(&raw, value)),
                "installed credential failed read-back verification"
            );
            Ok(())
        })();
        if let Err(error) = result {
            match fs::unlinkat(&self.dir, name.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => return Err(error),
                Err(cleanup) => {
                    return Err(error)
                        .context(format!("could not remove temporary credential: {cleanup}"));
                }
            }
        }
        Ok(())
    }

    pub(super) fn unlink_target(&self) -> Result<()> {
        if self.check_target()? {
            match fs::unlinkat(&self.dir, self.name, AtFlags::empty()) {
                Ok(()) => fs::fsync(&self.dir)?,
                Err(Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}
