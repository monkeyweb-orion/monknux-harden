//! Access to the server. The only modules that change it are the ones behind `apply` and `undo`.

use std::cell::OnceCell;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;

use crate::scan::Scan;

/// Stands for the programs of the server in tests.
type Programs = Rc<dyn Fn(&str, &[&str]) -> Result<String, String>>;

pub struct Host {
    /// `/` on a real server, a temporary folder in tests.
    prefix: PathBuf,
    pub is_root: bool,
    programs: Option<Programs>,
    sshd: OnceCell<Result<String, String>>,
    sudoers: OnceCell<Result<Vec<String>, String>>,
    scan: OnceCell<Scan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

impl Host {
    pub fn new(prefix: impl Into<PathBuf>, is_root: bool) -> Self {
        Host {
            prefix: prefix.into(),
            is_root,
            programs: None,
            sshd: OnceCell::new(),
            sudoers: OnceCell::new(),
            scan: OnceCell::new(),
        }
    }

    pub fn local() -> Self {
        let is_root = fs::read_to_string("/proc/self/status")
            .is_ok_and(|status| effective_uid(&status) == Some(0));
        Host::new("/", is_root)
    }

    #[cfg(test)]
    pub fn with_programs(mut self, programs: Programs) -> Self {
        self.programs = Some(programs);
        self
    }

    /// The same server, without what was already read: needed after a change.
    pub fn fresh(&self) -> Host {
        Host {
            programs: self.programs.clone(),
            ..Host::new(&self.prefix, self.is_root)
        }
    }

    pub fn path(&self, path: &str) -> PathBuf {
        self.prefix.join(path.trim_start_matches('/'))
    }

    pub fn read(&self, path: &str) -> Result<String, String> {
        fs::read(self.path(path))
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|e| format!("cannot read {path}: {e}"))
    }

    /// Standard output of a command that succeeded.
    pub fn run(&self, program: &str, args: &[&str]) -> Result<String, String> {
        self.run_up_to(program, args, 0)
    }

    /// Same as `run`, for programs that use exit codes up to `max` for results.
    pub fn run_up_to(&self, program: &str, args: &[&str], max: i32) -> Result<String, String> {
        if let Some(programs) = &self.programs {
            return programs(program, args);
        }
        let out = command(program, args)
            .output()
            .map_err(|e| format!("cannot run {program}: {e}"))?;
        if out.status.code().is_some_and(|code| code <= max) {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let detail = stderr.lines().next().unwrap_or("no error message").trim();
            Err(format!("{program} failed: {detail}"))
        }
    }

    /// First line printed by `systemctl`, whose exit code also reports the state.
    pub fn systemctl(&self, verb: &str, unit: &str) -> Result<String, String> {
        if let Some(programs) = &self.programs {
            return programs("systemctl", &[verb, unit]);
        }
        let out = command("systemctl", &[verb, unit])
            .output()
            .map_err(|e| format!("cannot run systemctl: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        match stdout.lines().next() {
            Some(state) => Ok(state.trim().to_string()),
            None => Ok("not-found".to_string()),
        }
    }

    /// Names of the packages in `names` that are installed.
    pub fn installed(&self, names: &[&str]) -> Result<Vec<String>, String> {
        let status = self.read("/var/lib/dpkg/status")?;
        let installed = installed_packages(&status);
        Ok(names
            .iter()
            .filter(|name| installed.contains(name))
            .map(|name| name.to_string())
            .collect())
    }

    pub fn accounts(&self) -> Result<Vec<Account>, String> {
        self.read("/etc/passwd").map(|text| parse_passwd(&text))
    }

    /// Effective global OpenSSH settings (`Match` blocks are not evaluated).
    pub fn sshd(&self, key: &str) -> Result<String, String> {
        let config = self
            .sshd
            .get_or_init(|| self.run("sshd", &["-T"]))
            .as_ref()
            .map_err(Clone::clone)?;
        sshd_value(config, key).ok_or_else(|| format!("sshd -T does not report {key}"))
    }

    pub fn sudoers(&self) -> Result<&[String], String> {
        self.sudoers
            .get_or_init(|| {
                let mut lines = Vec::new();
                self.read_sudoers("/etc/sudoers", 0, &mut lines)?;
                Ok(lines)
            })
            .as_deref()
            .map_err(Clone::clone)
    }

    fn read_sudoers(&self, path: &str, depth: u8, out: &mut Vec<String>) -> Result<(), String> {
        if depth > 16 {
            return Err("sudoers files include each other".to_string());
        }
        for line in sudoers_lines(&self.read(path)?) {
            let mut words = line.split_whitespace();
            let (keyword, target) = (words.next().unwrap_or(""), words.next());
            match (keyword.trim_start_matches(['#', '@']), target) {
                ("include", Some(target)) => {
                    self.read_sudoers(&sibling(path, target), depth + 1, out)?;
                }
                ("includedir", Some(target)) => {
                    let dir = sibling(path, target);
                    let entries = match fs::read_dir(self.path(&dir)) {
                        Ok(entries) => entries,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(format!("cannot read {dir}: {e}")),
                    };
                    let mut names: Vec<String> = entries
                        .filter_map(|e| e.ok())
                        .filter(|e| e.path().is_file())
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        // sudo ignores these names, so they have no effect
                        .filter(|name| !name.contains('.') && !name.ends_with('~'))
                        .collect();
                    names.sort();
                    for name in names {
                        self.read_sudoers(&format!("{dir}/{name}"), depth + 1, out)?;
                    }
                }
                _ => out.push(line),
            }
        }
        Ok(())
    }

    pub fn scan(&self) -> &Scan {
        self.scan.get_or_init(|| Scan::run(self))
    }
}

fn command(program: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    cmd
}

fn sibling(file: &str, target: &str) -> String {
    if target.starts_with('/') {
        target.to_string()
    } else {
        let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
        format!("{dir}/{target}")
    }
}

fn effective_uid(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

fn installed_packages(status: &str) -> Vec<&str> {
    status
        .split("\n\n")
        .filter(|entry| {
            entry
                .lines()
                .any(|l| l.starts_with("Status:") && l.ends_with(" installed"))
        })
        .filter_map(|entry| entry.lines().find_map(|l| l.strip_prefix("Package: ")))
        .collect()
}

pub fn parse_passwd(text: &str) -> Vec<Account> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            Some(Account {
                name: f.first()?.to_string(),
                uid: f.get(2)?.parse().ok()?,
                gid: f.get(3)?.parse().ok()?,
                home: f.get(5)?.to_string(),
                shell: f.get(6)?.to_string(),
            })
        })
        .collect()
}

pub fn sshd_value(config: &str, key: &str) -> Option<String> {
    config.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        name.eq_ignore_ascii_case(key)
            .then(|| value.trim().to_ascii_lowercase())
    })
}

/// Joins continued lines and drops comments. `#include` and `#1000` are not comments in sudoers.
fn sudoers_lines(text: &str) -> Vec<String> {
    text.replace("\\\n", " ")
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with("#include") {
                return Some(line.to_string());
            }
            let mut end = line.len();
            for (at, _) in line.match_indices('#') {
                let is_uid = line[at + 1..].starts_with(|c: char| c.is_ascii_digit());
                if !is_uid && !line[..at].ends_with('\\') {
                    end = at;
                    break;
                }
            }
            let line = line[..end].trim();
            (!line.is_empty()).then(|| line.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_uid_is_the_second_number() {
        assert_eq!(effective_uid("Name:\tx\nUid:\t1000\t0\t0\t0\n"), Some(0));
        assert_eq!(effective_uid("Name:\tx\n"), None);
    }

    #[test]
    fn removed_packages_are_not_installed() {
        let status = "Package: ntp\nStatus: deinstall ok config-files\n\n\
                      Package: sudo\nStatus: install ok installed\n";
        assert_eq!(installed_packages(status), ["sudo"]);
    }

    #[test]
    fn sshd_values_ignore_case() {
        let config = "x11forwarding no\npermitrootlogin without-password\n";
        assert_eq!(sshd_value(config, "X11Forwarding").as_deref(), Some("no"));
        assert_eq!(sshd_value(config, "missing"), None);
    }

    #[test]
    fn sudoers_keeps_uids_and_includes() {
        let text =
            "# note\n#1000 ALL=(ALL) ALL # why\nDefaults a,\\\n b\n#includedir /etc/sudoers.d\n";
        assert_eq!(
            sudoers_lines(text),
            [
                "#1000 ALL=(ALL) ALL",
                "Defaults a,  b",
                "#includedir /etc/sudoers.d"
            ]
        );
    }
}
