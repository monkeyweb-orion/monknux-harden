//! What the server had before each change, kept on disk so that it can be undone.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::host::Host;
use crate::sysctl;

const DIR: &str = "/var/lib/monknux/harden";
const FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Content {
    pub text: String,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFile {
    pub path: String,
    /// `None` if the file did not exist.
    pub before: Option<Content>,
    pub after: Content,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Generation {
    pub format: u32,
    /// Version of the program that made the change.
    pub version: String,
    pub files: Vec<SavedFile>,
    pub sysctl: Vec<sysctl::Value>,
}

impl Generation {
    pub fn new(files: Vec<SavedFile>, sysctl: Vec<sysctl::Value>) -> Self {
        Generation {
            format: FORMAT,
            version: env!("CARGO_PKG_VERSION").to_string(),
            files,
            sysctl,
        }
    }

    pub fn has(&self, path: &str) -> bool {
        self.files.iter().any(|file| file.path == path)
    }
}

/// Access to the saved generations. Only one program at a time can hold it.
pub struct Store {
    dir: PathBuf,
    _lock: File,
}

impl Store {
    /// Fails at once if another command is running.
    pub fn open(host: &Host) -> Result<Store> {
        let (dir, lock) = Store::prepare(host)?;
        match lock.try_lock() {
            Ok(()) => Ok(Store { dir, _lock: lock }),
            Err(TryLockError::WouldBlock) => bail!("another monknux-harden command is running"),
            Err(TryLockError::Error(e)) => Err(e).context("cannot lock the saved changes"),
        }
    }

    /// For the automatic rollback, which must not be skipped because of another command.
    pub fn wait(host: &Host) -> Result<Store> {
        let (dir, lock) = Store::prepare(host)?;
        lock.lock().context("cannot lock the saved changes")?;
        Ok(Store { dir, _lock: lock })
    }

    fn prepare(host: &Host) -> Result<(PathBuf, File)> {
        let base = host.path(DIR);
        // The parent belongs to Monknux OS, and keeps the usual mode if it is created here
        if let Some(parent) = base.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create {}", parent.display()))?;
        }
        private_dir(&base)?;
        let dir = base.join("generations");
        private_dir(&dir)?;
        let path = base.join("lock");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        Ok((dir, lock))
    }

    fn path(&self, number: u32) -> PathBuf {
        self.dir.join(format!("{number}.json"))
    }

    pub fn last(&self) -> Result<Option<(u32, Generation)>> {
        last_in(&self.dir)
    }

    pub fn save(&self, number: u32, generation: &Generation) -> Result<()> {
        let content = Content {
            text: serde_json::to_string_pretty(generation)? + "\n",
            mode: 0o600,
        };
        write_file(&self.path(number), &content)
    }

    pub fn remove(&self, number: u32) -> Result<()> {
        remove_file(&self.path(number))
    }
}

/// Whether another command is running. Creates nothing, unlike `Store::open`.
pub fn is_busy(host: &Host) -> Result<bool> {
    let lock = match File::open(host.path(DIR).join("lock")) {
        Ok(lock) => lock,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).context("cannot open the lock of the saved changes"),
    };
    match lock.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e).context("cannot read the lock"),
    }
}

/// The last saved change, for commands that only read.
pub fn last(host: &Host) -> Result<Option<(u32, Generation)>> {
    let dir = host.path(DIR).join("generations");
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => last_in(&dir),
    }
}

fn last_in(dir: &Path) -> Result<Option<(u32, Generation)>> {
    let mut last = None;
    for entry in fs::read_dir(dir).context("cannot read the saved changes")? {
        let name = entry?.file_name();
        let number = name
            .to_str()
            .and_then(|n| n.strip_suffix(".json"))
            .and_then(|n| n.parse::<u32>().ok());
        last = last.max(number);
    }
    let Some(number) = last else { return Ok(None) };
    let path = dir.join(format!("{number}.json"));
    let text =
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let generation: Generation =
        serde_json::from_str(&text).with_context(|| format!("{} is not valid", path.display()))?;
    if generation.format != FORMAT {
        bail!(
            "{} was made by monknux-harden {}, which uses another format",
            path.display(),
            generation.version
        );
    }
    Ok(Some((number, generation)))
}

pub fn private_dir(dir: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("cannot create {}", dir.display())),
    }
    Ok(())
}

/// `None` if the file does not exist. Refuses links and anything else that is not a file.
pub fn read_file(path: &Path) -> Result<Option<Content>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Some(Content {
        text,
        mode: meta.permissions().mode() & 0o7777,
    }))
}

/// Replaces the file in one step. It is on disk when this returns.
pub fn write_file(path: &Path, content: &Content) -> Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        bail!("{} is not a file path", path.display());
    };
    // Programs that read the folder ignore this name: it is hidden and has another ending
    let tmp = parent.join(format!(".{}.tmp", name.to_string_lossy()));
    let write = || -> io::Result<()> {
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(content.text.as_bytes())?;
        file.set_permissions(Permissions::from_mode(content.mode))?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(parent)?.sync_all()
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        anyhow::Error::new(e).context(format!("cannot write {}", path.display()))
    })
}

pub fn remove_file(path: &Path) -> Result<()> {
    let remove = || -> io::Result<()> {
        match fs::remove_file(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        }
        match path.parent() {
            Some(parent) => File::open(parent)?.sync_all(),
            None => Ok(()),
        }
    };
    remove().with_context(|| format!("cannot remove {}", path.display()))
}
