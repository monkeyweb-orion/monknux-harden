//! File integrity of the reinforced level: a daily check with AIDE.
//!
//! Updates change many files every week. The ones that are equal to what a Debian package installs
//! are accepted without asking, so that only the other ones need attention.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::confirm::{self, Pending};
use crate::generation::{self, Content};
use crate::host::Host;
use crate::item::{Item, State};
use crate::term::clean;

pub const FILE: &str = "/etc/monknux/harden-aide.conf";
const PROGRAM: &str = "/usr/bin/aide";
pub const TIMER: &str = "monknux-harden-files.timer";
const SERVICE: &str = "monknux-harden-files.service";
const DIR: &str = "/var/lib/monknux/harden/files";
pub const DATABASE: &str = "/var/lib/monknux/harden/files/aide.db";
const PACKAGES: &str = "/var/lib/dpkg";
/// AIDE adds 1, 2, and 4 for new, removed, and changed files. From 14 on, they are errors.
const FOUND_CHANGES: i32 = 7;
/// The check is daily, and the server may be off for some time.
const LATE_DAYS: u64 = 3;
const DAY: u64 = 24 * 60 * 60;

pub const LINES: &str = r"# To leave out a folder that changes often, add a line as this one to harden-aide.local:
#   !/etc/example(/|$)
database_in=file:/var/lib/monknux/harden/files/aide.db
database_out=file:/var/lib/monknux/harden/files/aide.db.new
gzip_dbout=yes
database_attrs=E
report_format=json
report_url=stdout
Content = ftype+p+u+g+l+s+acl+xattrs+caps+sha256
/(etc|boot|usr/(bin|sbin|lib|lib64|libexec|local))(/|$) Content
/root/\.ssh(/|$) Content
# Written by the system itself, at each update or while it runs
!/boot/(efi|grub)(/|$)
!/boot/initrd\.img-[^/]+$
!/etc/(ld\.so\.cache|resolv\.conf|\.pwd\.lock|issue|motd)$
!/usr/lib/modules/[^/]+/modules\.[^/]+$
!/usr/(local/)?lib/python3[^/]*/(.*/)?__pycache__(/|$)
@@if exists /etc/monknux/harden-aide.local
@@include /etc/monknux/harden-aide.local
@@endif
";

pub fn is_installed(host: &Host) -> bool {
    host.path(PROGRAM).exists()
}

pub fn item(host: &Host) -> Item {
    let state = if !is_installed(host) {
        State::Missing("not installed; to include it, run `sudo apt install aide`")
    } else {
        match timer_state(host) {
            Err(e) => State::Unreadable(e),
            Ok(None) => State::Keep("on".to_string()),
            Ok(Some(state)) => State::Change {
                from: state,
                to: "on".to_string(),
            },
        }
    };
    Item {
        name: "Daily file check".to_string(),
        about: "AIDE looks for changes in programs and settings that no update explains",
        rule: "R76",
        state,
    }
}

/// `None` if the timer is on.
fn timer_state(host: &Host) -> Result<Option<String>, String> {
    let enabled = host.systemctl("is-enabled", TIMER)?;
    if enabled != "enabled" {
        return Ok(Some("off".to_string()));
    }
    let active = host.systemctl("is-active", TIMER)?;
    Ok((active != "active").then_some(format!("enabled, but {active}")))
}

/// Whether the level includes the check, and is confirmed.
pub fn is_on(host: &Host) -> bool {
    host.path(FILE).exists() && !confirm::boot_unit_enabled(host)
}

pub fn turn_on(host: &Host) -> Result<()> {
    host.run("aide", &["--config", &real(host, FILE), "--config-check"])
        .and_then(|_| host.run("systemctl", &["--quiet", "enable", "--now", TIMER]))
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

/// Also forgets what the files were like: the next time starts again.
pub fn turn_off(host: &Host) -> Result<()> {
    host.run("systemctl", &["--quiet", "disable", TIMER])
        // While the server starts, waiting for another unit could wait forever
        .and_then(|_| host.run("systemctl", &["--no-block", "stop", TIMER, SERVICE]))
        .map_err(anyhow::Error::msg)?;
    match fs::remove_dir_all(host.path(DIR)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("cannot remove {DIR}"))
        }
        _ => Ok(()),
    }
}

/// Records what the files are like now, in the background, if that was not done yet.
pub fn start_first_check(host: &Host) -> Result<()> {
    if host.path(FILE).exists() && !host.path(DIR).join("aide.db").exists() {
        host.run("systemctl", &["--no-block", "start", SERVICE])
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

fn real(host: &Host, path: &str) -> String {
    host.path(path).to_string_lossy().into_owned()
}

/// Result of the last check, kept on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Last {
    /// Seconds since 1970.
    pub time: u64,
    /// The files were only recorded: there was nothing to compare them with.
    #[serde(default)]
    pub first: bool,
    /// Why the check could not run.
    pub error: Option<String>,
    /// Changes that are equal to what the Debian packages install.
    pub explained: usize,
    pub changes: Vec<Change>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub path: String,
    pub what: String,
}

impl Last {
    pub fn is_ok(&self) -> bool {
        self.error.is_none() && self.changes.is_empty()
    }

    pub fn is_late(&self, now: u64) -> bool {
        now.saturating_sub(self.time) > LATE_DAYS * DAY
    }

    pub fn to_text(&self, now: u64) -> String {
        let mut out = format!("Last check: {}\n", ago(now.saturating_sub(self.time)));
        if let Some(error) = &self.error {
            out += &format!("It failed: {}\n", clean(error));
            return out;
        }
        if self.first {
            out += "The files were recorded as they are. The next checks compare with them.\n";
            return out;
        }
        if self.explained > 0 {
            out += &format!("Explained by Debian packages: {}\n", self.explained);
        }
        if self.changes.is_empty() {
            out += "No other file changed.\n";
            return out;
        }
        out += &format!("\nChanged files to review ({})\n", self.changes.len());
        for change in &self.changes {
            out += &format!("  {}: {}\n", clean(&change.path), clean(&change.what));
        }
        out
    }
}

pub fn ago(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0..60 => return "less than a minute ago".to_string(),
        60..3600 => (seconds / 60, "minute"),
        3600..DAY => (seconds / 3600, "hour"),
        _ => (seconds / DAY, "day"),
    };
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural} ago")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `None` if no check has finished yet.
pub fn last(host: &Host) -> Result<Option<Last>> {
    let Some(content) = generation::read_file(&host.path(DIR).join("last.json"))? else {
        return Ok(None);
    };
    serde_json::from_str(&content.text)
        .context("the result of the last file check is not valid")
        .map(Some)
}

fn save(host: &Host, last: &Last) -> Result<()> {
    let content = Content {
        text: serde_json::to_string_pretty(last)? + "\n",
        mode: 0o600,
    };
    generation::write_file(&host.path(DIR).join("last.json"), &content)
}

/// One check at a time. Not the lock of the saved changes: a rollback must not wait for a check.
fn lock(host: &Host) -> Result<File> {
    let dir = host.path(DIR);
    generation::private_dir(&dir)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(dir.join("lock"))
        .context("cannot open the lock of the file check")?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => bail!("another file check is running"),
        Err(TryLockError::Error(e)) => Err(e).context("cannot lock the file check"),
    }
}

/// Fails if the level does not include the check, or if that is not confirmed yet.
fn check_ready(host: &Host) -> Result<()> {
    if !host.path(FILE).exists() {
        bail!("the daily file check is not on: install aide, and run apply");
    }
    if Pending::load(host)?.is_some() {
        bail!("the last change is waiting for confirmation: run confirm or undo first");
    }
    Ok(())
}

/// Compares the files with what they were like. The first time, only records it.
pub fn check(host: &Host) -> Result<Last> {
    check_ready(host)?;
    let _lock = lock(host)?;
    let found = compare(host);
    let last = match &found {
        Ok(last) => last.clone(),
        Err(e) => Last {
            time: now(),
            first: false,
            error: Some(format!("{e:#}")),
            explained: 0,
            changes: Vec::new(),
        },
    };
    save(host, &last)?;
    found
}

fn compare(host: &Host) -> Result<Last> {
    let dir = host.path(DIR);
    let (known, new) = (dir.join("aide.db"), dir.join("aide.db.new"));
    let is_first = !known.exists();
    let action = if is_first { "--init" } else { "--update" };
    let output = host
        .run_up_to(
            "aide",
            &["--config", &real(host, FILE), action],
            FOUND_CHANGES,
        )
        .map_err(anyhow::Error::msg)?;
    let found: Found = serde_json::from_str(&output).context("unexpected answer from AIDE")?;
    let (explained, changes) = if is_first {
        (0, Vec::new())
    } else {
        explain(host, &found)?
    };
    // With something to review, the old state is kept, so that it shows again until it is accepted
    if changes.is_empty() {
        fs::rename(&new, &known).context("cannot keep the new state of the files")?;
    }
    Ok(Last {
        time: now(),
        first: is_first,
        error: None,
        explained,
        changes,
    })
}

/// Accepts exactly the changes that the last check found, and that `seen` lists.
pub fn accept(host: &Host, seen: &Last) -> Result<()> {
    check_ready(host)?;
    let _lock = lock(host)?;
    if last(host)?.as_ref() != Some(seen) {
        bail!("there is a newer check: look at its result first");
    }
    let dir = host.path(DIR);
    fs::rename(dir.join("aide.db.new"), dir.join("aide.db"))
        .context("cannot keep the new state of the files")?;
    save(
        host,
        &Last {
            changes: Vec::new(),
            explained: 0,
            ..seen.clone()
        },
    )
}

/// What AIDE prints. A section is missing when it is empty.
#[derive(Debug, Default, Deserialize)]
struct Found {
    #[serde(default)]
    added: BTreeMap<String, String>,
    #[serde(default)]
    removed: BTreeMap<String, String>,
    #[serde(default)]
    changed: BTreeMap<String, String>,
    /// The attributes that changed in each file.
    #[serde(default)]
    details: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
}

/// How many changes come from Debian packages, and the other ones.
fn explain(host: &Host, found: &Found) -> Result<(usize, Vec<Change>)> {
    let paths: BTreeSet<&str> = found
        .added
        .keys()
        .chain(found.changed.keys())
        .chain(found.removed.keys())
        .map(String::as_str)
        .collect();
    if paths.is_empty() {
        return Ok((0, Vec::new()));
    }
    let packages = Packages::read(host, &paths)?;
    let mut explained = 0;
    let mut changes = Vec::new();
    let mut sort = |path: &str, what: String, is_known: bool| {
        if is_known {
            explained += 1;
        } else {
            changes.push(Change {
                path: path.to_string(),
                what,
            });
        }
    };
    for path in found.added.keys() {
        let is_known = packages.installed(path) && !gives_privileges(&host.path(path));
        sort(path, "new".to_string(), is_known);
    }
    for path in found.changed.keys() {
        let attributes: Vec<&str> = found
            .details
            .get(path)
            .map(|d| d.keys().map(String::as_str).collect())
            .unwrap_or_default();
        // dpkg records the content, but not the owner nor the permissions
        let only_content = !attributes.is_empty()
            && attributes
                .iter()
                .all(|a| ["size", "sha256", "linkname"].contains(a));
        let what = format!("changed ({})", attributes.join(", "));
        sort(path, what, only_content && packages.installed(path));
    }
    for path in found.removed.keys() {
        // No longer in any package. Nothing tells if it was, except that only packages write here
        let is_known = [
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/lib/",
            "/usr/libexec/",
            "/boot/",
        ]
        .iter()
        .any(|dir| path.starts_with(dir))
            && !packages.listed.contains(path);
        sort(path, "removed".to_string(), is_known);
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((explained, changes))
}

/// setuid or setgid: shown even if a package installs it.
fn gives_privileges(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o6000 != 0)
}

/// What the Debian packages say about some files.
struct Packages {
    /// In the list of files of a package.
    listed: HashSet<String>,
    /// Files, folders, and links that are as their package installs them.
    installed: HashSet<String>,
}

impl Packages {
    fn installed(&self, path: &str) -> bool {
        self.installed.contains(path)
    }

    fn read(host: &Host, paths: &BTreeSet<&str>) -> Result<Packages> {
        // A link is only as good as the file it leads to
        let root = host.path("/").canonicalize().context("cannot read /")?;
        let mut links: HashMap<&str, String> = HashMap::new();
        for path in paths {
            let real = host.path(path);
            if fs::symlink_metadata(&real).is_ok_and(|m| m.is_symlink())
                && let Ok(target) = real.canonicalize()
                && let Ok(target) = target.strip_prefix(&root)
            {
                links.insert(path, format!("/{}", target.to_string_lossy()));
            }
        }
        let wanted: HashSet<&str> = paths
            .iter()
            .copied()
            .chain(links.values().map(String::as_str))
            .collect();

        let mut listed = HashSet::new();
        let mut sums: HashMap<String, Vec<String>> = HashMap::new();
        let info = host.path(PACKAGES).join("info");
        for entry in fs::read_dir(&info).context("cannot read the list of packages")? {
            let path = entry?.path();
            let kind = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !["list", "md5sums"].contains(&kind) {
                continue;
            }
            let text =
                fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
            for line in String::from_utf8_lossy(&text).lines() {
                if kind == "list" {
                    let path = merged(line);
                    if wanted.contains(path.as_str()) {
                        listed.insert(path);
                    }
                } else if let Some((sum, path)) = line.split_once("  ") {
                    let path = merged(&format!("/{path}"));
                    if wanted.contains(path.as_str()) {
                        sums.entry(path).or_default().push(sum.to_string());
                    }
                }
            }
        }
        let status = host
            .read(&format!("{PACKAGES}/status"))
            .map_err(anyhow::Error::msg)?;
        for (path, sum) in settings_files(&status) {
            if wanted.contains(path) {
                sums.entry(path.to_string())
                    .or_default()
                    .push(sum.to_string());
            }
        }

        let files: Vec<&String> = sums
            .keys()
            .filter(|path| fs::symlink_metadata(host.path(path)).is_ok_and(|m| m.is_file()))
            .collect();
        let mut installed = HashSet::new();
        // A new kernel has thousands of files, and a command line has a limit
        for some in files.chunks(500) {
            let real: BTreeMap<String, &String> =
                some.iter().map(|path| (real(host, path), *path)).collect();
            let mut args = vec!["--"];
            args.extend(real.keys().map(String::as_str));
            let output = host.run("md5sum", &args).map_err(anyhow::Error::msg)?;
            for line in output.lines() {
                if let Some((sum, name)) = line.split_once("  ")
                    && let Some(path) = real.get(name)
                    && sums[*path].iter().any(|known| known == sum)
                {
                    installed.insert(path.to_string());
                }
            }
        }
        let others: Vec<String> = listed
            .iter()
            .filter(|path| match links.get(path.as_str()) {
                Some(target) => installed.contains(target),
                None => fs::symlink_metadata(host.path(path)).is_ok_and(|m| m.is_dir()),
            })
            .cloned()
            .collect();
        installed.extend(others);
        // Made by `update-alternatives` and `update-rc.d`, so they are not in any list
        for (path, target) in &links {
            let next = fs::read_link(host.path(path)).unwrap_or_default();
            let is_managed = [Path::new(path), next.as_path()]
                .iter()
                .any(|p| p.starts_with("/etc/alternatives"))
                || path.starts_with("/etc/rc");
            if is_managed && installed.contains(target) {
                installed.insert(path.to_string());
            }
        }
        Ok(Packages { listed, installed })
    }
}

/// Some packages still use the folders that are now links to `/usr`.
fn merged(path: &str) -> String {
    let moved = ["/bin/", "/sbin/", "/lib/", "/lib64/"]
        .iter()
        .any(|dir| path.starts_with(dir));
    if moved {
        format!("/usr{path}")
    } else {
        path.to_string()
    }
}

/// Settings files in `/var/lib/dpkg/status`, with the sum of the version in the package.
fn settings_files(status: &str) -> impl Iterator<Item = (&str, &str)> {
    status.lines().filter_map(|line| {
        let (path, rest) = line.strip_prefix(' ')?.rsplit_once(' ')?;
        (path.starts_with("/etc/") && rest.len() == 32).then_some((path, rest))
    })
}

#[cfg(test)]
mod tests;
