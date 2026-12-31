//! A change is undone unless it is confirmed in time, even if the server restarts first.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::process::Command;

use crate::generation::{self, Content};
use crate::host::Host;

/// Also checked by `monknux-harden-rollback.service` and by the package before its removal.
const PENDING: &str = "/var/lib/monknux/harden/pending.json";
const BOOT_UNIT: &str = "monknux-harden-rollback.service";
const BOOT_LINK: &str = "/etc/systemd/system/sysinit.target.wants/monknux-harden-rollback.service";
const TIMER: &str = "monknux-harden-confirm";
const NO_SESSION: &str = "4294967295";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub generation: u32,
    /// Tells this change from any other, so that an old timer never undoes a new one.
    pub token: String,
    boot_id: String,
    /// Login session that applied the change, if there is one.
    session: Option<String>,
    /// Seconds since the server started: the clock may be adjusted meanwhile.
    deadline: u64,
}

pub enum Phase {
    /// The timer is running, with this many seconds left.
    Waiting(u64),
    /// The time is over, or the server restarted, and the change was not undone.
    Expired,
}

impl Pending {
    pub fn new(host: &Host, generation: u32, seconds: u64) -> Result<Pending> {
        let boot_id = boot_id(host)?;
        let now = uptime(host)?;
        Ok(Pending {
            generation,
            token: random_id(host)?,
            boot_id,
            session: session(host),
            deadline: now + seconds,
        })
    }

    pub fn load(host: &Host) -> Result<Option<Pending>> {
        let Some(content) = generation::read_file(&host.path(PENDING))? else {
            return Ok(None);
        };
        serde_json::from_str(&content.text)
            .with_context(|| format!("{PENDING} is not valid"))
            .map(Some)
    }

    pub fn save(&self, host: &Host) -> Result<()> {
        let content = Content {
            text: serde_json::to_string_pretty(self)? + "\n",
            mode: 0o600,
        };
        generation::write_file(&host.path(PENDING), &content)
    }

    pub fn is_from_this_boot(&self, host: &Host) -> Result<bool> {
        Ok(self.boot_id == boot_id(host)?)
    }

    pub fn phase(&self, host: &Host) -> Result<Phase> {
        let left = self.deadline.saturating_sub(uptime(host)?);
        Ok(if left > 0 && self.is_from_this_boot(host)? {
            Phase::Waiting(left)
        } else {
            Phase::Expired
        })
    }

    /// An open session keeps working even when new connections are refused.
    pub fn is_same_session(&self, host: &Host) -> bool {
        self.session.is_some() && self.session == session(host)
    }
}

/// Without the pending file, neither the timer nor the boot service does anything.
pub fn clear(host: &Host) -> Result<()> {
    generation::remove_file(&host.path(PENDING))
}

/// Readable without root: `apply` enables this unit, and `confirm` and `undo` disable it.
pub fn boot_unit_enabled(host: &Host) -> bool {
    fs::symlink_metadata(host.path(BOOT_LINK)).is_ok()
}

fn read_line(host: &Host, path: &str) -> Result<String> {
    host.read(path)
        .map(|text| text.trim().to_string())
        .map_err(anyhow::Error::msg)
}

fn boot_id(host: &Host) -> Result<String> {
    read_line(host, "/proc/sys/kernel/random/boot_id")
}

fn random_id(host: &Host) -> Result<String> {
    read_line(host, "/proc/sys/kernel/random/uuid")
}

fn uptime(host: &Host) -> Result<u64> {
    let text = read_line(host, "/proc/uptime")?;
    text.split(['.', ' '])
        .next()
        .and_then(|seconds| seconds.parse().ok())
        .with_context(|| format!("unexpected value in /proc/uptime: {text}"))
}

fn session(host: &Host) -> Option<String> {
    let id = read_line(host, "/proc/self/sessionid").ok()?;
    (id != NO_SESSION).then_some(id)
}

/// What undoes the change if nobody confirms it.
pub trait Watchdog {
    fn start(&self, seconds: u64, token: &str) -> Result<()>;
    fn stop(&self) -> Result<()>;
}

pub struct Systemd;

impl Watchdog for Systemd {
    /// The timer belongs to systemd, so it does not depend on the SSH session.
    fn start(&self, seconds: u64, token: &str) -> Result<()> {
        let program = std::env::current_exe().context("cannot find this program")?;
        let program = program.to_str().context("unexpected program path")?;
        run("systemctl", &["--quiet", "enable", BOOT_UNIT])?;
        run(
            "systemd-run",
            &[
                "--quiet",
                "--collect",
                &format!("--unit={TIMER}"),
                &format!("--on-active={seconds}s"),
                "--timer-property=AccuracySec=1s",
                "--description=Undo a monknux-harden change that was not confirmed",
                program,
                "rollback",
                "--token",
                token,
            ],
        )
    }

    fn stop(&self) -> Result<()> {
        let timer = format!("{TIMER}.timer");
        let found = Host::local()
            .systemctl("is-active", &timer)
            .map_err(anyhow::Error::msg)?;
        // Not there after a restart, or when the timer itself is what is running
        let stopped = if found == "active" {
            run("systemctl", &["--quiet", "stop", &timer])
        } else {
            Ok(())
        };
        run("systemctl", &["--quiet", "disable", BOOT_UNIT])?;
        stopped
    }
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let out = Command::new(program)
        .args(args)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("cannot run {program}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("{program} failed: {}", stderr.trim());
    }
    Ok(())
}
