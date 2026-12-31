//! Kernel settings of the reinforced level, read and written in `/proc/sys`.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};

use crate::host::Host;
use crate::item::{self, Item};

/// `sysctl.d` uses the last value read, so this name comes after the files of Monknux OS.
pub const FILE: &str = "/etc/sysctl.d/99-monknux-zz-harden.conf";

const INTERFACES: &str = "/proc/sys/net/ipv4/conf";

pub struct Setting {
    /// Path below `/proc/sys`. `*` stands for every network interface.
    path: &'static str,
    target: i64,
    /// True for the target and for anything stricter, which is never loosened.
    ok: fn(i64) -> bool,
    about: &'static str,
    rule: &'static str,
}

#[rustfmt::skip]
pub const SETTINGS: &[Setting] = &[
    Setting { path: "kernel/kptr_restrict", target: 2, ok: |v| v >= 2, rule: "R9",
        about: "hides kernel addresses, even from root" },
    Setting { path: "kernel/sysrq", target: 0, ok: |v| v == 0, rule: "R9",
        about: "turns off the SysRq keys on the console" },
    Setting { path: "kernel/perf_event_paranoid", target: 2, ok: |v| v >= 2, rule: "R9",
        about: "limits performance monitoring for regular users" },
    Setting { path: "net/core/bpf_jit_harden", target: 2, ok: |v| v >= 2, rule: "R12",
        about: "protects the BPF compiler, for all users" },
    Setting { path: "net/ipv4/conf/*/secure_redirects", target: 0, ok: |v| v == 0, rule: "R12",
        about: "ignores ICMP redirects from gateways, on every interface" },
    Setting { path: "net/ipv4/conf/*/accept_redirects", target: 0, ok: |v| v == 0, rule: "R12",
        about: "ignores all other ICMP redirects" },
    Setting { path: "net/ipv4/conf/*/send_redirects", target: 0, ok: |v| v == 0, rule: "R12",
        about: "does not send ICMP redirects" },
    Setting { path: "net/ipv4/conf/*/accept_source_route", target: 0, ok: |v| v == 0, rule: "R12",
        about: "the sender cannot choose the route of a packet" },
    Setting { path: "fs/protected_fifos", target: 2, ok: |v| v >= 2, rule: "R14",
        about: "protects named pipes in shared folders" },
    Setting { path: "fs/protected_regular", target: 2, ok: |v| v >= 2, rule: "R14",
        about: "protects files in shared folders" },
    Setting { path: "fs/suid_dumpable", target: 0, ok: |v| v == 0, rule: "R14",
        about: "no memory dumps from privileged programs" },
];

/// One file of `/proc/sys`, with its value before and after a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Value {
    pub path: String,
    pub before: i64,
    pub after: i64,
}

pub enum State {
    /// The setting does not exist in this kernel.
    Missing,
    Unreadable(String),
    Known(Vec<Value>),
}

impl Setting {
    pub fn item(&self, state: &State) -> Item {
        Item {
            name: dotted(self.path),
            about: self.about,
            rule: self.rule,
            state: match state {
                State::Missing => item::State::Missing("not in this kernel"),
                State::Unreadable(e) => item::State::Unreadable(e.clone()),
                State::Known(values) => match values.iter().find(|v| v.before != v.after) {
                    Some(v) => item::State::Change {
                        from: v.before.to_string(),
                        to: v.after.to_string(),
                    },
                    None => item::State::Keep(values[0].before.to_string()),
                },
            },
        }
    }

    pub fn state(&self, host: &Host) -> State {
        let paths = match self.paths(host) {
            Ok(paths) => paths,
            Err(e) => return State::Unreadable(format!("{e:#}")),
        };
        let mut values = Vec::new();
        for path in paths {
            match read(host, &path) {
                Ok(Some(before)) => values.push(Value {
                    path,
                    before,
                    after: if (self.ok)(before) {
                        before
                    } else {
                        self.target
                    },
                }),
                Ok(None) => {}
                Err(e) => return State::Unreadable(format!("{e:#}")),
            }
        }
        if values.is_empty() {
            State::Missing
        } else {
            State::Known(values)
        }
    }

    /// `default` and `all` first: writing `default` can change the interfaces.
    fn paths(&self, host: &Host) -> Result<Vec<String>> {
        if !self.path.contains('*') {
            return Ok(vec![self.path.to_string()]);
        }
        let mut names = interfaces(host)?;
        names.sort_by_key(|n| (n != "default", n != "all", n.clone()));
        Ok(names.iter().map(|n| self.path.replace('*', n)).collect())
    }

    /// Lines for `sysctl.d`. The values are the ones that will be in effect.
    pub fn lines(&self, values: &[Value]) -> String {
        if self.path.contains('*') {
            ["default", "all", "*"]
                .iter()
                .map(|n| format!("{} = {}\n", dotted(&self.path.replace('*', n)), self.target))
                .collect()
        } else {
            values
                .iter()
                .map(|v| format!("{} = {}\n", dotted(&v.path), v.after))
                .collect()
        }
    }
}

/// `name` is written with dots, as in `sysctl.d`.
pub fn item(host: &Host, name: &str) -> Option<Item> {
    let setting = SETTINGS.iter().find(|s| dotted(s.path) == name)?;
    Some(setting.item(&setting.state(host)))
}

fn dotted(path: &str) -> String {
    path.replace('/', ".")
}

fn interfaces(host: &Host) -> Result<Vec<String>> {
    let entries = match fs::read_dir(host.path(INTERFACES)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context(format!("cannot read {INTERFACES}")),
    };
    entries
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect()
}

fn read(host: &Host, path: &str) -> Result<Option<i64>> {
    let full = format!("/proc/sys/{path}");
    match fs::read_to_string(host.path(&full)) {
        Ok(text) => {
            let text = text.trim();
            let value = text
                .parse()
                .with_context(|| format!("unexpected value in {full}: {text}"))?;
            Ok(Some(value))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot read {full}")),
    }
}

/// Writes a value and reads it back. Returns false if the setting no longer exists.
fn write(host: &Host, path: &str, value: i64) -> Result<bool> {
    let full = format!("/proc/sys/{path}");
    match read(host, path)? {
        None => return Ok(false),
        Some(current) if current == value => return Ok(true),
        Some(_) => {}
    }
    let written = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(host.path(&full))
        .and_then(|mut file| file.write_all(value.to_string().as_bytes()));
    match written {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).with_context(|| format!("cannot write {full}")),
    }
    match read(host, path)? {
        Some(now) if now != value => bail!("{full} is still {now} after writing {value}"),
        found => Ok(found.is_some()),
    }
}

pub fn apply(host: &Host, values: &[Value]) -> Result<()> {
    for v in values {
        // Containers and tunnels come and go: a missing interface is not an error
        if !write(host, &v.path, v.after)? && !v.path.starts_with("net/ipv4/conf/") {
            bail!("/proc/sys/{} no longer exists", v.path);
        }
    }
    Ok(())
}

/// Puts back the values from before a change. Tries all of them, even if one fails.
pub fn restore(host: &Host, values: &[Value]) -> Result<()> {
    let mut wanted: Vec<(String, i64)> =
        values.iter().map(|v| (v.path.clone(), v.before)).collect();
    // Interfaces created after the change took their value from `default`
    for v in values {
        if let Some((folder, name)) = v.path.split_once("/default/") {
            for interface in interfaces(host)? {
                let path = format!("{folder}/{interface}/{name}");
                if !wanted.iter().any(|(p, _)| *p == path) {
                    wanted.push((path, v.before));
                }
            }
        }
    }
    let errors: Vec<String> = wanted
        .iter()
        .filter_map(|(path, value)| write(host, path, *value).err())
        .map(|e| format!("{e:#}"))
        .collect();
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
    Ok(())
}
