//! One pass over the local filesystems, shared by every check that needs it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::host::Host;

const LOCAL_FILESYSTEMS: &[&str] = &["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "tmpfs"];

/// Container storage has its own accounts and permissions.
const CONTAINER_STORAGE: &[&str] = &[
    "/var/lib/docker",
    "/var/lib/containerd",
    "/var/lib/containers",
    "/var/lib/machines",
];

#[derive(Debug, Default)]
pub struct Scan {
    pub unowned: Vec<String>,
    pub open_dirs_without_sticky: Vec<String>,
    pub open_dirs_not_root: Vec<String>,
    pub open_files: Vec<String>,
    /// setuid or setgid programs that no Debian package installed.
    pub unknown_setid: Vec<String>,
    pub errors: Vec<String>,
}

impl Scan {
    pub fn run(host: &Host) -> Scan {
        let mut scan = Scan::default();
        let mounts = match host.read("/proc/self/mountinfo") {
            Ok(text) => parse_mounts(&text),
            Err(e) => {
                scan.errors.push(e);
                return scan;
            }
        };
        let uids = ids(host, "/etc/passwd", &mut scan.errors);
        let gids = ids(host, "/etc/group", &mut scan.errors);
        let mut setid = BTreeSet::new();

        let mut pending = vec![PathBuf::from("/")];
        while let Some(dir) = pending.pop() {
            let real = host.path(&dir.to_string_lossy());
            let entries = match fs::read_dir(&real) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    scan.errors
                        .push(format!("cannot read {}: {e}", dir.display()));
                    continue;
                }
            };
            for entry in entries.flatten() {
                // DirEntry::metadata does not follow symbolic links
                let Ok(meta) = entry.metadata() else { continue };
                let path = dir.join(entry.file_name());
                if meta.is_dir() && is_skipped(&path, &mounts) {
                    continue;
                }
                let name = path.to_string_lossy().into_owned();
                let mode = meta.mode();
                if !(uids.contains(&meta.uid()) && gids.contains(&meta.gid())) {
                    scan.unowned.push(name.clone());
                }
                if meta.is_dir() {
                    if mode & 0o002 != 0 {
                        if mode & 0o1000 == 0 {
                            scan.open_dirs_without_sticky.push(name.clone());
                        }
                        if meta.uid() != 0 {
                            scan.open_dirs_not_root.push(name);
                        }
                    }
                    pending.push(path);
                } else if meta.is_file() {
                    if mode & 0o002 != 0 {
                        scan.open_files.push(name.clone());
                    }
                    if mode & 0o6000 != 0 {
                        setid.insert(name);
                    }
                }
            }
        }
        scan.unknown_setid = not_packaged(host, setid, &mut scan.errors);
        for list in [
            &mut scan.unowned,
            &mut scan.open_dirs_without_sticky,
            &mut scan.open_dirs_not_root,
            &mut scan.open_files,
        ] {
            list.sort();
        }
        scan
    }
}

fn is_skipped(path: &Path, mounts: &BTreeMap<PathBuf, String>) -> bool {
    CONTAINER_STORAGE.iter().any(|p| path == Path::new(p))
        || path.ends_with(".local/share/containers")
        || mounts
            .get(path)
            .is_some_and(|fs| !LOCAL_FILESYSTEMS.contains(&fs.as_str()))
}

/// Mount point to filesystem type. A later mount hides an earlier one at the same place.
fn parse_mounts(text: &str) -> BTreeMap<PathBuf, String> {
    text.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let point = left.split(' ').nth(4)?;
            let point = point.replace("\\040", " ").replace("\\011", "\t");
            Some((PathBuf::from(point), right.split(' ').next()?.to_string()))
        })
        .collect()
}

struct Ids(BTreeSet<u32>);

impl Ids {
    fn contains(&self, id: &u32) -> bool {
        // systemd's DynamicUser range has no entry in /etc/passwd
        (61184..=65519).contains(id) || self.0.contains(id)
    }
}

fn ids(host: &Host, path: &str, errors: &mut Vec<String>) -> Ids {
    let text = host.read(path).unwrap_or_else(|e| {
        errors.push(e);
        String::new()
    });
    Ids(text
        .lines()
        .filter_map(|l| l.split(':').nth(2)?.parse().ok())
        .collect())
}

/// `/bin`, `/sbin` and `/lib` are links into `/usr`, and packages may list either path.
fn without_usr(path: &str) -> &str {
    match path.strip_prefix("/usr") {
        Some(rest)
            if ["/bin/", "/sbin/", "/lib"]
                .iter()
                .any(|p| rest.starts_with(p)) =>
        {
            rest
        }
        _ => path,
    }
}

fn not_packaged(host: &Host, files: BTreeSet<String>, errors: &mut Vec<String>) -> Vec<String> {
    let mut left: BTreeMap<String, String> = files
        .into_iter()
        .map(|f| (without_usr(&f).to_string(), f))
        .collect();
    let entries = match fs::read_dir(host.path("/var/lib/dpkg/info")) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push(format!("cannot read /var/lib/dpkg/info: {e}"));
            return Vec::new();
        }
    };
    for entry in entries.flatten() {
        if left.is_empty() {
            break;
        }
        if entry.path().extension().is_some_and(|e| e == "list")
            && let Ok(text) = fs::read_to_string(entry.path())
        {
            for line in text.lines() {
                left.remove(without_usr(line));
            }
        }
    }
    left.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_are_parsed_and_remote_ones_skipped() {
        let mounts = parse_mounts(
            "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
             2 1 0:5 / /mnt/my\\040nas rw shared:1 - nfs4 host:/x rw\n",
        );
        assert!(is_skipped(Path::new("/mnt/my nas"), &mounts));
        assert!(!is_skipped(Path::new("/home"), &mounts));
        assert!(is_skipped(Path::new("/var/lib/docker"), &mounts));
        assert!(is_skipped(
            Path::new("/home/a/.local/share/containers"),
            &mounts
        ));
    }

    #[test]
    fn merged_usr_paths_match() {
        assert_eq!(without_usr("/usr/bin/su"), "/bin/su");
        assert_eq!(without_usr("/bin/su"), "/bin/su");
        assert_eq!(without_usr("/usr/local/bin/x"), "/usr/local/bin/x");
    }
}
