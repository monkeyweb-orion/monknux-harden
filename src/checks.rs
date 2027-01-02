//! What is verified on the server. Each check has a stable ID and names the guide rules it covers.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::host::Host;
use crate::item::{Item, State};
use crate::{audit, files, ssh, sudo, sysctl};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Pass,
    Fail,
    /// Information for the administrator, neither good nor bad by itself.
    Info,
    NotApplicable,
    /// The check could not run, so nothing is claimed.
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub status: Status,
    pub found: String,
    /// Files, accounts, or settings behind the result.
    pub items: Vec<String>,
}

/// Shown for the checks that were skipped because the program does not run as root.
pub const REQUIRES_ROOT: &str = "requires root";

type Found = Result<Outcome, String>;

pub struct Check {
    pub id: &'static str,
    pub title: &'static str,
    pub expected: &'static str,
    pub refs: &'static [&'static str],
    pub needs_root: bool,
    run: fn(&Host) -> Found,
}

impl Check {
    pub fn run(&self, host: &Host) -> Outcome {
        if self.needs_root && !host.is_root {
            return outcome(Status::NotChecked, REQUIRES_ROOT);
        }
        (self.run)(host).unwrap_or_else(|e| outcome(Status::NotChecked, e))
    }
}

fn outcome(status: Status, found: impl Into<String>) -> Outcome {
    Outcome {
        status,
        found: found.into(),
        items: Vec::new(),
    }
}

fn pass_if(ok: bool, found: impl Into<String>) -> Found {
    Ok(outcome(if ok { Status::Pass } else { Status::Fail }, found))
}

/// Passes when nothing was found.
fn none_of(items: Vec<String>) -> Found {
    let found = match items.len() {
        0 => "none found".to_string(),
        n => format!("{n} found"),
    };
    Ok(Outcome {
        items: items.clone(),
        ..pass_if(items.is_empty(), found)?
    })
}

/// Same as `none_of`, when the number of verified entries is known.
fn none_of_total(items: Vec<String>, total: usize) -> Found {
    let found = match items.len() {
        0 => format!("{total} checked"),
        n => format!("{n} of {total}"),
    };
    Ok(Outcome {
        items: items.clone(),
        ..pass_if(items.is_empty(), found)?
    })
}

fn info(found: impl Into<String>, items: Vec<String>) -> Found {
    Ok(Outcome {
        items,
        ..outcome(Status::Info, found)
    })
}

macro_rules! check {
    ($id:literal, $title:literal, $expected:literal, [$($rule:literal),+], $run:expr) => {
        Check { id: $id, title: $title, expected: $expected, refs: &[$($rule),+], needs_root: false, run: $run }
    };
    (root $id:literal, $title:literal, $expected:literal, [$($rule:literal),+], $run:expr) => {
        Check { id: $id, title: $title, expected: $expected, refs: &[$($rule),+], needs_root: true, run: $run }
    };
}

#[rustfmt::skip]
pub const CHECKS: &[Check] = &[
    // Kernel
    check!("MNX-KRN-001", "ptrace is restricted", "kernel.yama.ptrace_scope >= 1", ["R11"],
        |h| kernel_value(h, "kernel/yama/ptrace_scope", |v| v >= 1)),
    check!("MNX-KRN-002", "Kernel log is restricted", "kernel.dmesg_restrict = 1", ["R9", "UBTU-24-600140"],
        |h| kernel_value(h, "kernel/dmesg_restrict", |v| v == 1)),
    check!("MNX-KRN-003", "TCP syncookies are on", "net.ipv4.tcp_syncookies = 1", ["R12", "UBTU-24-600190"],
        |h| kernel_value(h, "net/ipv4/tcp_syncookies", |v| v == 1)),
    check!("MNX-KRN-004", "Address space is randomized", "kernel.randomize_va_space = 2", ["R9", "UBTU-24-700310"],
        |h| kernel_value(h, "kernel/randomize_va_space", |v| v == 2)),
    check!("MNX-KRN-005", "Memory can be marked non-executable", "processor support for NX", ["UBTU-24-700300"],
        |h| non_executable_memory(&h.read("/proc/cpuinfo")?, std::env::consts::ARCH)),
    check!("MNX-KRN-006", "Secure Boot", "reported only", ["R1", "R2", "R3"], secure_boot),
    check!("MNX-KRN-007", "Kernel addresses are hidden", "kernel.kptr_restrict = 2", ["R9"],
        |h| setting(h, "kernel.kptr_restrict")),
    check!("MNX-KRN-008", "SysRq keys are off", "kernel.sysrq = 0", ["R9"],
        |h| setting(h, "kernel.sysrq")),
    check!("MNX-KRN-009", "Performance monitoring is limited", "kernel.perf_event_paranoid >= 2", ["R9"],
        |h| setting(h, "kernel.perf_event_paranoid")),
    check!("MNX-KRN-010", "BPF is limited to privileged users", "kernel.unprivileged_bpf_disabled >= 1", ["R9"],
        |h| kernel_value(h, "kernel/unprivileged_bpf_disabled", |v| v >= 1)),
    check!(root "MNX-KRN-011", "The BPF compiler is protected", "net.core.bpf_jit_harden = 2", ["R12"],
        |h| setting(h, "net.core.bpf_jit_harden")),
    check!("MNX-KRN-012", "ICMP redirects from gateways are ignored", "net.ipv4.conf.*.secure_redirects = 0", ["R12"],
        |h| setting(h, "net.ipv4.conf.*.secure_redirects")),
    check!("MNX-KRN-013", "Other ICMP redirects are ignored", "net.ipv4.conf.*.accept_redirects = 0", ["R12"],
        |h| setting(h, "net.ipv4.conf.*.accept_redirects")),
    check!("MNX-KRN-019", "ICMP redirects are not sent", "net.ipv4.conf.*.send_redirects = 0", ["R12"],
        |h| setting(h, "net.ipv4.conf.*.send_redirects")),
    check!("MNX-KRN-020", "Source routes are refused", "net.ipv4.conf.*.accept_source_route = 0", ["R12"],
        |h| setting(h, "net.ipv4.conf.*.accept_source_route")),
    check!(root "MNX-KRN-014", "Named pipes in shared folders are protected", "fs.protected_fifos = 2", ["R14"],
        |h| setting(h, "fs.protected_fifos")),
    check!(root "MNX-KRN-015", "Files in shared folders are protected", "fs.protected_regular = 2", ["R14"],
        |h| setting(h, "fs.protected_regular")),
    check!(root "MNX-KRN-016", "Symbolic links in shared folders are protected", "fs.protected_symlinks = 1", ["R14"],
        |h| kernel_value(h, "fs/protected_symlinks", |v| v == 1)),
    check!(root "MNX-KRN-017", "Hard links are protected", "fs.protected_hardlinks = 1", ["R14"],
        |h| kernel_value(h, "fs/protected_hardlinks", |v| v == 1)),
    check!("MNX-KRN-018", "Privileged programs leave no memory dumps", "fs.suid_dumpable = 0", ["R14"],
        |h| setting(h, "fs.suid_dumpable")),

    // Mandatory access control
    check!("MNX-MAC-001", "AppArmor is installed and enabled", "apparmor installed, active in the kernel, service enabled",
        ["R37", "R45", "UBTU-24-100500", "UBTU-24-100510"], apparmor_enabled),
    check!(root "MNX-MAC-002", "AppArmor profiles are enforced", "at least one profile enforced, none in complain mode",
        ["R45"], |h| apparmor_profiles(&h.read("/sys/kernel/security/apparmor/profiles")?)),

    // Packages and updates
    check!("MNX-PKG-001", "NTP daemon is absent", "ntp and ntpsec not installed", ["UBTU-24-100020"],
        |h| none_of(h.installed(&["ntp", "ntpsec"])?)),
    check!("MNX-PKG-002", "Telnet is absent", "no telnet package installed", ["UBTU-24-100030"],
        |h| none_of(h.installed(&["telnet", "telnetd", "telnetd-ssl", "inetutils-telnet", "inetutils-telnetd"])?)),
    check!("MNX-PKG-003", "rsh server is absent", "no rsh server installed", ["UBTU-24-100040"],
        |h| none_of(h.installed(&["rsh-server", "rsh-redone-server"])?)),
    check!("MNX-PKG-004", "APT only accepts signed repositories", "no option or repository that skips signatures",
        ["R59", "UBTU-24-300001"], apt_signatures),
    check!("MNX-PKG-005", "Packages come from known repositories", "Debian, Monknux, and Docker repositories only",
        ["R59"], |h| apt_origins(&apt_targets(h)?)),
    check!("MNX-PKG-006", "Security updates are automatic", "unattended-upgrades installed and enabled", ["R61"], automatic_updates),
    check!("MNX-PKG-007", "The Debian release is supported", "Debian 13, until 2030-06-30", ["UBTU-24-700400"],
        |h| supported_release(&h.read("/etc/os-release")?, now())),
    check!("MNX-PKG-008", "NFS server", "reported only", ["UBTU-24-100050"],
        |h| {
            let found = h.installed(&["nfs-kernel-server"])?;
            info(if found.is_empty() { "not installed" } else { "installed: confirm that it is needed" }, found)
        }),

    // SSH
    check!("MNX-SSH-001", "OpenSSH is installed and enabled", "openssh-server installed, service or socket enabled",
        ["UBTU-24-100800", "UBTU-24-100810"], ssh_enabled),
    check!(root "MNX-SSH-002", "X11 forwarding is off", "X11Forwarding no", ["UBTU-24-300022"],
        |h| sshd(h, &[("X11Forwarding", "no")])),
    check!(root "MNX-SSH-003", "X11 proxy only listens locally", "X11UseLocalhost yes", ["UBTU-24-300023"],
        |h| sshd(h, &[("X11UseLocalhost", "yes")])),
    check!(root "MNX-SSH-004", "SSH has no unattended login", "PermitEmptyPasswords no, PermitUserEnvironment no",
        ["UBTU-24-300031"], |h| sshd(h, &[("PermitEmptyPasswords", "no"), ("PermitUserEnvironment", "no")])),
    check!(root "MNX-SSH-005", "Root cannot log in with SSH", "PermitRootLogin no", ["UBTU-24-400110"],
        |h| setting(h, "PermitRootLogin")),
    check!(root "MNX-SSH-006", "SSH limits the login attempts", "MaxAuthTries 3 or less", ["R79"],
        |h| setting(h, "MaxAuthTries")),
    check!(root "MNX-SSH-007", "SSH logs which key was used", "LogLevel VERBOSE or more detailed", ["UBTU-24-200090"],
        |h| setting(h, "LogLevel")),
    check!(root "MNX-SSH-008", "SSH agent forwarding is off", "AllowAgentForwarding no", ["R79"],
        |h| setting(h, "AllowAgentForwarding")),

    // Accounts and passwords
    check!(root "MNX-ACC-001", "No account has a blank password", "no empty password field", ["UBTU-24-300027"],
        |h| none_of(blank_passwords(&h.read("/etc/passwd")?, &h.read("/etc/shadow")?))),
    check!(root "MNX-ACC-002", "Stored passwords use a strong hash", "yescrypt or SHA-512", ["R68", "UBTU-24-400220"],
        |h| none_of(weak_hashes(&h.read("/etc/shadow")?))),
    check!("MNX-ACC-003", "New passwords use yescrypt", "yescrypt in /etc/pam.d/common-password", ["R68", "UBTU-24-400220"],
        |h| {
            let ok = pam_uses(&h.read("/etc/pam.d/common-password")?, "pam_unix.so", Some("yescrypt"));
            pass_if(ok, if ok { "yescrypt" } else { "another format" })
        }),
    check!("MNX-ACC-004", "System accounts have no login shell", "no login shell below UID 1000, except root", ["UBTU-24-101100"],
        |h| none_of(system_logins(h)?)),
    check!("MNX-ACC-005", "Each account has its own temporary folder", "pam_namespace or pam_tmpdir enabled", ["R55"], private_tmp),
    check!("MNX-ACC-006", "Repeated user IDs", "reported only", ["UBTU-24-400000"], repeated_uids),
    check!("MNX-ACC-007", "PAM accepts blank passwords", "reported only", ["UBTU-24-300028"],
        |h| {
            let nullok = pam_uses(&h.read("/etc/pam.d/common-auth")?, "pam_unix.so", Some("nullok"));
            info(if nullok { "nullok is set in common-auth" } else { "nullok is not set" }, vec![])
        }),
    check!(root "MNX-ACC-008", "Root cannot log in with a password", "locked password for root", ["UBTU-24-400110"],
        |h| root_password(&h.read("/etc/shadow")?)),

    // sudo
    check!(root "MNX-SUD-001", "sudo asks for the password again", "no NOPASSWD, !authenticate, or unlimited timeout",
        ["UBTU-24-300021"], |h| none_of(sudo_without_password(h.sudoers()?))),
    check!(root "MNX-SUD-002", "Who can use sudo", "reported only",
        ["R33", "R40", "UBTU-24-300019", "UBTU-24-300020", "UBTU-24-600130"], sudo_rules),
    check!(root "MNX-SUD-003", "sudo runs commands in their own terminal", "use_pty on", ["R39"],
        |h| setting(h, "use_pty")),

    // Files
    check!(root "MNX-FIL-001", "Sensitive files are protected", "restricted owner, group, and mode", ["R50", "R68"], sensitive_files),
    check!(root "MNX-FIL-002", "Every file has a known owner", "no file with an unknown user or group", ["R53"],
        |h| scanned(h, |s| &s.unowned)),
    check!(root "MNX-FIL-003", "Shared folders have the sticky bit", "sticky bit on world-writable folders",
        ["R54", "UBTU-24-600150"], |h| scanned(h, |s| &s.open_dirs_without_sticky)),
    check!(root "MNX-FIL-004", "Shared folders belong to root", "root owns world-writable folders", ["R54"],
        |h| scanned(h, |s| &s.open_dirs_not_root)),
    check!(root "MNX-FIL-005", "No file is writable by everyone", "no world-writable file", ["R54"],
        |h| scanned(h, |s| &s.open_files)),
    check!(root "MNX-FIL-006", "setuid and setgid programs are known", "all installed by a Debian package", ["R56"],
        |h| scanned(h, |s| &s.unknown_setid)),
    check!("MNX-FIL-007", "Commands are not writable by others", "mode 0755 or stricter", ["R50", "UBTU-24-300011"],
        |h| tree(h, COMMANDS, is_file, writable_by_others)),
    check!("MNX-FIL-008", "Commands belong to root", "owner root or a system account", ["R50", "UBTU-24-300012"],
        |h| tree(h, COMMANDS, is_file, |m| m.uid() >= 1000)),
    check!("MNX-FIL-009", "Commands belong to a system group", "group root or a system group", ["R50", "UBTU-24-300013"],
        |h| tree(h, COMMANDS, is_file, |m| m.gid() >= 1000)),
    check!("MNX-FIL-010", "Command folders are not writable by others", "mode 0755 or stricter", ["R50", "UBTU-24-901260"],
        |h| tree(h, COMMANDS, is_dir, writable_by_others)),
    check!("MNX-FIL-011", "Command folders belong to root", "owner root", ["R50", "UBTU-24-901270"],
        |h| tree(h, COMMANDS, is_dir, |m| m.uid() != 0)),
    check!("MNX-FIL-012", "Command folders belong to the root group", "group root", ["R50", "UBTU-24-901280"],
        |h| tree(h, COMMANDS, is_dir, |m| m.gid() != 0)),
    check!("MNX-FIL-013", "Libraries are not writable by others", "mode 0755 or stricter", ["UBTU-24-300006"],
        |h| tree(h, LIBRARIES, is_library, writable_by_others)),
    check!("MNX-FIL-014", "Libraries belong to root", "owner root", ["UBTU-24-300007"],
        |h| tree(h, LIBRARIES, is_library, |m| m.uid() != 0)),
    check!("MNX-FIL-015", "Libraries belong to a system group", "group root or a system group", ["UBTU-24-300009"],
        |h| tree(h, LIBRARIES, is_library, |m| m.gid() >= 1000)),
    check!("MNX-FIL-016", "Library folders belong to root", "owner root", ["UBTU-24-300008"],
        |h| tree(h, LIBRARIES, is_dir, |m| m.uid() != 0)),
    check!("MNX-FIL-017", "Library folders belong to the root group", "group root", ["UBTU-24-300010"],
        |h| tree(h, LIBRARIES, is_dir, |m| m.gid() != 0)),

    // Logs
    check!(root "MNX-LOG-001", "Log files are private", "mode 0640 or stricter in /var/log", ["UBTU-24-700010"],
        |h| tree(h, &["/var/log"], is_private_log, |m| m.mode() & 0o137 != 0)),
    check!(root "MNX-LOG-002", "Journal folders and files are private", "folders 2750, files 0640, or stricter", ["UBTU-24-700020"],
        |h| tree(h, JOURNAL, |_, _| true, |m| m.mode() & if m.is_dir() { 0o027 } else { 0o137 } != 0)),
    check!("MNX-LOG-003", "journalctl is restricted", "mode 0740 or stricter", ["UBTU-24-700030"],
        |h| one(h, "/usr/bin/journalctl", |m| m.mode() & 0o037 == 0)),
    check!("MNX-LOG-004", "journalctl belongs to root", "owner root", ["UBTU-24-700040"],
        |h| one(h, "/usr/bin/journalctl", |m| m.uid() == 0)),
    check!("MNX-LOG-005", "journalctl belongs to the root group", "group root", ["UBTU-24-700050"],
        |h| one(h, "/usr/bin/journalctl", |m| m.gid() == 0)),
    check!(root "MNX-LOG-006", "Journal folders belong to systemd-journal", "group systemd-journal", ["UBTU-24-700060"],
        |h| { let gid = journal_gid(h)?; tree(h, JOURNAL, is_dir, |m| m.gid() != gid) }),
    check!(root "MNX-LOG-007", "Journal files belong to systemd-journal", "group systemd-journal", ["UBTU-24-700070"],
        |h| { let gid = journal_gid(h)?; tree(h, JOURNAL, is_file, |m| m.gid() != gid) }),
    check!(root "MNX-LOG-008", "Journal folders belong to root", "owner root", ["UBTU-24-700080"],
        |h| tree(h, JOURNAL, is_dir, |m| m.uid() != 0)),
    check!(root "MNX-LOG-009", "Journal files belong to root", "owner root", ["UBTU-24-700090"],
        |h| tree(h, JOURNAL, is_file, |m| m.uid() != 0)),
    check!("MNX-LOG-010", "/var/log belongs to root", "owner root", ["UBTU-24-700110"],
        |h| one(h, "/var/log", |m| m.uid() == 0)),
    check!("MNX-LOG-011", "/var/log is not writable by others", "mode 0755 or stricter", ["UBTU-24-700120"],
        |h| one(h, "/var/log", |m| !writable_by_others(m))),
    check!("MNX-LOG-012", "Logs are kept on disk", "reported only", ["R71"],
        |h| info(if h.path("/var/log/journal").is_dir() { "the journal is kept on disk" } else { "the journal is lost on restart" }, vec![])),

    // Auditing
    check!("MNX-AUD-001", "auditd is installed and running", "auditd installed, service enabled and active",
        ["R73", "UBTU-24-100400", "UBTU-24-100410"], auditd),
    check!(root "MNX-AUD-002", "Changes to accounts are recorded", "audit rules for the account files",
        ["R73", "UBTU-24-200280", "UBTU-24-200290", "UBTU-24-200300", "UBTU-24-200310", "UBTU-24-200320"],
        |h| audited(h, &["accounts"])),
    check!(root "MNX-AUD-003", "Changes to sudo are recorded", "audit rules for /etc/sudoers and /etc/sudoers.d",
        ["R73", "UBTU-24-900510", "UBTU-24-900520"], |h| audited(h, &["sudoers"])),
    check!(root "MNX-AUD-004", "Changes to scheduled tasks are recorded", "audit rules for the cron folders",
        ["R73", "UBTU-24-200270"], |h| audited(h, &["cron"])),
    check!(root "MNX-AUD-005", "Uses of privileged programs are recorded", "audit rules for su, sudo, passwd, mount, and others",
        ["R73", "UBTU-24-900070", "UBTU-24-900080", "UBTU-24-900090", "UBTU-24-900100", "UBTU-24-900120",
         "UBTU-24-900170", "UBTU-24-900180", "UBTU-24-900190", "UBTU-24-900200", "UBTU-24-900220",
         "UBTU-24-900270", "UBTU-24-900280", "UBTU-24-900290", "UBTU-24-900300", "UBTU-24-900310",
         "UBTU-24-900315", "UBTU-24-900320", "UBTU-24-900330", "UBTU-24-900750"],
        |h| audited(h, &["programs"])),
    check!(root "MNX-AUD-006", "Changes to kernel modules are recorded", "audit rules for kmod and its system calls",
        ["R73", "UBTU-24-900340", "UBTU-24-900350", "UBTU-24-900730", "UBTU-24-900740"],
        |h| audited(h, &["modules"])),
    check!(root "MNX-AUD-007", "Programs that gain privileges are recorded", "audit rules for execve as another account",
        ["R73", "UBTU-24-200580", "UBTU-24-500010"], |h| audited(h, &["privileges"])),
    check!(root "MNX-AUD-008", "Changes to the journal are recorded", "audit rule for /var/log/journal",
        ["R73", "UBTU-24-300029"], |h| audited(h, &["journal"])),
    check!(root "MNX-AUD-009", "Changes to the login records are recorded", "audit rules for wtmp, btmp, lastlog, faillog, and utmp",
        ["R73", "UBTU-24-900250", "UBTU-24-900260", "UBTU-24-900590", "UBTU-24-900600", "UBTU-24-900610"],
        |h| audited(h, &["logins"])),
    check!(root "MNX-AUD-010", "Audit logs have enough space", "256 MB or more before the oldest are deleted",
        ["UBTU-24-900920"], audit_space),
    check!(root "MNX-AUD-011", "Audit settings are private", "mode 0640 or stricter, owner and group root",
        ["UBTU-24-900040", "UBTU-24-900050", "UBTU-24-900060"], |h| {
            if h.installed(&["auditd"])?.is_empty() { return not_installed("auditd"); }
            tree(h, &["/etc/audit"], is_file, |m| m.mode() & 0o137 != 0 || m.uid() != 0 || m.gid() != 0)
        }),
    check!("MNX-AUD-012", "Audit tools are protected", "mode 0755 or stricter, owner and group root",
        ["UBTU-24-901230", "UBTU-24-901240", "UBTU-24-901250"], |h| {
            if h.installed(&["auditd"])?.is_empty() { return not_installed("auditd"); }
            tree(h, AUDIT_TOOLS, is_file, |m| writable_by_others(m) || m.uid() != 0 || m.gid() != 0)
        }),
    check!(root "MNX-AUD-013", "Audit logs are private", "folder 0750, files 0640, or stricter; owner root, group root or adm",
        ["UBTU-24-901300", "UBTU-24-901310", "UBTU-24-901350", "UBTU-24-901380"], audit_logs),

    // File integrity
    check!("MNX-INT-001", "AIDE is installed", "aide installed", ["R76", "UBTU-24-100100"],
        |h| if h.installed(&["aide"])?.is_empty() { not_installed("aide") } else { pass_if(true, "installed") }),
    check!("MNX-INT-002", "Files are checked every day", "timer of monknux-harden or of aide-common enabled",
        ["R76", "UBTU-24-100120"], daily_files),
    check!(root "MNX-INT-003", "The state of the files is recorded", "AIDE database present",
        ["R76", "UBTU-24-100110"], |h| {
            let found = [files::DATABASE, "/var/lib/aide/aide.db"].into_iter().find(|p| h.path(p).is_file());
            pass_if(found.is_some(), found.unwrap_or("not recorded yet"))
        }),
    check!(root "MNX-INT-004", "The last file check worked", "finished without errors in the last 3 days",
        ["UBTU-24-100130"], last_files),
    check!(root "MNX-INT-005", "The audit tools are checked too", "included in the daily check of monknux-harden",
        ["UBTU-24-909890"], |h| pass_if(files::is_on(h), if files::is_on(h) { "included" } else { "the daily check is off" })),

    // Clock, mail, and disk
    check!("MNX-SYS-001", "The clock uses UTC", "time zone UTC or GMT", ["UBTU-24-901220"], utc_clock),
    check!("MNX-SYS-002", "The mail service only listens locally", "port 25 closed to the network", ["R74"], local_mail),
    check!("MNX-SYS-003", "Mail for system accounts is forwarded", "root alias in /etc/aliases, if there is a mail service",
        ["R75"], mail_alias),
    check!("MNX-SYS-004", "Disk encryption", "reported only", ["UBTU-24-600090"], disk_encryption),
    check!("MNX-SYS-005", "Separate partitions", "reported only", ["R28"], partitions),
    check!("MNX-SYS-006", "Network ports in use", "reported only", ["R62", "R79", "R80"], open_ports),
];

const COMMANDS: &[&str] = &["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"];
const LIBRARIES: &[&str] = &["/usr/lib", "/usr/lib64"];
const AUDIT_TOOLS: &[&str] = &[
    "/usr/sbin/auditctl",
    "/usr/sbin/auditd",
    "/usr/sbin/augenrules",
    "/usr/sbin/aureport",
    "/usr/sbin/ausearch",
    "/usr/sbin/audisp-af_unix",
    "/usr/sbin/audisp-filter",
    "/usr/sbin/audisp-syslog",
    "/usr/bin/aulast",
    "/usr/bin/aulastlog",
    "/usr/bin/ausyscall",
];
const JOURNAL: &[&str] = &["/run/log/journal", "/var/log/journal"];

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// Settings that `apply` can change

/// Uses the rules of `apply`, so that the report and the plan never disagree.
fn setting(host: &Host, name: &str) -> Found {
    let item = if name.contains('.') {
        sysctl::item(host, name)
    } else if name == "use_pty" {
        Some(sudo::item(host))
    } else {
        ssh::item(host, name)
    };
    from_item(item.ok_or_else(|| format!("{name} is not a known setting"))?)
}

fn from_item(item: Item) -> Found {
    let (ok, value) = match item.state {
        State::Missing(why) => return Ok(outcome(Status::NotApplicable, why)),
        State::Unreadable(e) => return Err(e),
        State::Keep(value) => (true, value),
        State::Change { from, .. } => (false, from),
    };
    let equals = if item.name.contains('.') { " =" } else { "" };
    pass_if(ok, format!("{}{equals} {value}", item.name))
}

// Kernel

fn kernel_value(host: &Host, key: &str, ok: fn(i64) -> bool) -> Found {
    let text = host.read(&format!("/proc/sys/{key}"))?;
    let value = text.trim();
    let number = value
        .parse()
        .map_err(|_| format!("unexpected value: {value}"))?;
    pass_if(ok(number), format!("{} = {value}", key.replace('/', ".")))
}

fn non_executable_memory(cpuinfo: &str, arch: &str) -> Found {
    if arch == "aarch64" {
        return pass_if(true, "always available on ARM64");
    }
    let nx = cpuinfo
        .lines()
        .find(|l| l.starts_with("flags"))
        .is_some_and(|l| l.split_whitespace().any(|flag| flag == "nx"));
    pass_if(
        nx,
        if nx {
            "supported"
        } else {
            "the processor does not report it"
        },
    )
}

fn secure_boot(host: &Host) -> Found {
    let vars = host.path("/sys/firmware/efi/efivars");
    if !vars.is_dir() {
        return info("not started in UEFI mode", vec![]);
    }
    let file = vars.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    let value = fs::read(file).map_err(|e| format!("cannot read the Secure Boot state: {e}"))?;
    // Four bytes of attributes come before the value
    info(
        if value.get(4) == Some(&1) {
            "on"
        } else {
            "off"
        },
        vec![],
    )
}

// AppArmor

fn apparmor_enabled(host: &Host) -> Found {
    if host.installed(&["apparmor"])?.is_empty() {
        return pass_if(false, "apparmor is not installed");
    }
    let kernel = host
        .read("/sys/module/apparmor/parameters/enabled")
        .is_ok_and(|v| v.trim() == "Y");
    if !kernel {
        return pass_if(false, "not active in the kernel");
    }
    let service = host.systemctl("is-enabled", "apparmor.service")?;
    pass_if(
        service == "enabled",
        format!("active in the kernel, service {service}"),
    )
}

fn apparmor_profiles(profiles: &str) -> Found {
    let in_mode = |mode: &str| -> Vec<String> {
        let suffix = format!(" ({mode})");
        profiles
            .lines()
            .filter_map(|l| l.strip_suffix(&suffix).map(str::to_string))
            .collect()
    };
    let (enforced, complain) = (in_mode("enforce"), in_mode("complain"));
    Ok(Outcome {
        items: complain.clone(),
        ..outcome(
            if !enforced.is_empty() && complain.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            format!(
                "{} enforced, {} in complain mode",
                enforced.len(),
                complain.len()
            ),
        )
    })
}

// Packages and updates

struct AptTarget {
    origin: String,
    site: String,
    trusted: bool,
}

fn apt_targets(host: &Host) -> Result<Vec<AptTarget>, String> {
    let out = host.run(
        "apt-get",
        &[
            // Keep APT from writing its cache files: the report must not change the server
            "-o",
            "Dir::Cache::pkgcache=",
            "-o",
            "Dir::Cache::srcpkgcache=",
            "indextargets",
            "--format",
            "$(ORIGIN)|$(SITE)|$(TRUSTED)",
            "Created-By: Packages",
        ],
    )?;
    let targets = parse_apt_targets(&out);
    if targets.is_empty() {
        return Err("APT has no package lists: run `apt-get update` first".to_string());
    }
    Ok(targets)
}

/// APT leaves the text `$(NAME)` in place when a field has no value.
fn parse_apt_targets(out: &str) -> Vec<AptTarget> {
    out.lines()
        .filter_map(|line| {
            let mut fields = line.split('|').map(|f| {
                if f.starts_with("$(") {
                    String::new()
                } else {
                    f.trim().to_string()
                }
            });
            Some(AptTarget {
                origin: fields.next()?,
                site: fields.next()?,
                trusted: fields.next()? == "yes",
            })
        })
        .collect()
}

fn apt_signatures(host: &Host) -> Found {
    let mut problems = unsafe_apt_options(&host.run("apt-config", &["dump"])?);
    for file in apt_source_files(host)? {
        if skips_signatures(&host.read(&file)?, file.ends_with(".sources")) {
            problems.push(format!("{file} turns off signature checks"));
        }
    }
    // Lists that APT downloaded without being able to verify them
    if let Ok(targets) = apt_targets(host) {
        let unverified: BTreeSet<String> = targets
            .iter()
            .filter(|t| !t.trusted)
            .map(|t| format!("{} has no valid signature", t.site))
            .collect();
        problems.extend(unverified);
    }
    none_of(problems)
}

fn apt_source_files(host: &Host) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    if host.path("/etc/apt/sources.list").is_file() {
        files.push("/etc/apt/sources.list".to_string());
    }
    let dir = "/etc/apt/sources.list.d";
    match fs::read_dir(host.path(dir)) {
        Ok(entries) => files.extend(
            entries
                .flatten()
                .map(|e| format!("{dir}/{}", e.file_name().to_string_lossy()))
                .filter(|f| f.ends_with(".list") || f.ends_with(".sources")),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot read {dir}: {e}")),
    }
    files.sort();
    Ok(files)
}

/// `indextargets` answers "trusted" both for a valid signature and for `trusted=yes`,
/// so the option has to be read from the source files.
fn skips_signatures(text: &str, deb822: bool) -> bool {
    const OPTIONS: &[&str] = &["trusted", "allow-insecure", "allow-weak"];
    let is_on = |name: &str, value: &str| {
        OPTIONS.contains(&name.trim().to_ascii_lowercase().as_str())
            && ["yes", "true", "1", "on"].contains(&value.trim().to_ascii_lowercase().as_str())
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .any(|line| {
            if deb822 {
                return line.split_once(':').is_some_and(|(n, v)| is_on(n, v));
            }
            let options = line
                .split_once('[')
                .and_then(|(_, rest)| rest.split_once(']'))
                .map_or("", |(options, _)| options);
            options
                .split_whitespace()
                .filter_map(|o| o.split_once('='))
                .any(|(n, v)| is_on(n, v))
        })
}

fn unsafe_apt_options(config: &str) -> Vec<String> {
    const OPTIONS: &[&str] = &[
        "APT::Get::AllowUnauthenticated",
        "Acquire::AllowInsecureRepositories",
        "Acquire::AllowWeakRepositories",
        "Acquire::AllowDowngradeToInsecureRepositories",
    ];
    config
        .lines()
        .filter(|line| {
            let Some((name, value)) = line.split_once(' ') else {
                return false;
            };
            let value = value.trim_matches(['"', ';']).to_ascii_lowercase();
            OPTIONS.iter().any(|o| o.eq_ignore_ascii_case(name))
                && ["1", "true", "yes", "on", "enable", "with"].contains(&value.as_str())
        })
        .map(str::to_string)
        .collect()
}

fn apt_origins(targets: &[AptTarget]) -> Found {
    const KNOWN: &[&str] = &["Debian", "Debian Backports", "Monknux", "Docker"];
    let unknown: BTreeSet<String> = targets
        .iter()
        .filter(|t| !KNOWN.contains(&t.origin.as_str()))
        .map(|t| {
            let origin = if t.origin.is_empty() {
                "no origin"
            } else {
                &t.origin
            };
            format!("{} ({origin})", t.site)
        })
        .collect();
    none_of(unknown.into_iter().collect())
}

fn automatic_updates(host: &Host) -> Found {
    if host.installed(&["unattended-upgrades"])?.is_empty() {
        return pass_if(false, "unattended-upgrades is not installed");
    }
    let config = host.run(
        "apt-config",
        &[
            "dump",
            "--format",
            "%v%n",
            "APT::Periodic::Unattended-Upgrade",
        ],
    )?;
    if ["", "0"].contains(&config.trim()) {
        return pass_if(false, "installed, but turned off in APT");
    }
    let timer = host.systemctl("is-enabled", "apt-daily-upgrade.timer")?;
    pass_if(timer == "enabled", format!("installed, timer {timer}"))
}

fn supported_release(os_release: &str, now: u64) -> Found {
    // End of Debian 13 LTS, 2030-06-30, from Debian's distro-info-data
    const END: u64 = 1_909_094_400;
    let codename = os_release
        .lines()
        .find_map(|l| l.strip_prefix("VERSION_CODENAME="))
        .unwrap_or("unknown")
        .trim_matches('"');
    pass_if(codename == "trixie" && now < END, codename)
}

// SSH

fn ssh_enabled(host: &Host) -> Found {
    if host.installed(&["openssh-server"])?.is_empty() {
        return pass_if(false, "openssh-server is not installed");
    }
    let service = host.systemctl("is-enabled", "ssh.service")?;
    let socket = host.systemctl("is-enabled", "ssh.socket")?;
    pass_if(
        service == "enabled" || socket == "enabled",
        format!("service {service}, socket {socket}"),
    )
}

fn sshd(host: &Host, settings: &[(&str, &str)]) -> Found {
    let mut ok = true;
    let mut found = Vec::new();
    for (key, expected) in settings {
        let value = host.sshd(key)?;
        ok &= value == *expected;
        found.push(format!("{key} {value}"));
    }
    pass_if(ok, found.join(", "))
}

// Accounts and passwords

fn blank_passwords(passwd: &str, shadow: &str) -> Vec<String> {
    passwd
        .lines()
        .chain(shadow.lines())
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            (fields.next()?.is_empty() && !name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

fn weak_hashes(shadow: &str) -> Vec<String> {
    shadow
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            // A leading `!` locks a password that is still stored
            let hash = fields.next()?.trim_start_matches('!');
            let locked = hash.is_empty() || hash.starts_with('*');
            let strong = ["$y$", "$gy$", "$6$"].iter().any(|p| hash.starts_with(p));
            (!locked && !strong).then(|| name.to_string())
        })
        .collect()
}

fn root_password(shadow: &str) -> Found {
    let field = shadow
        .lines()
        .find_map(|l| l.strip_prefix("root:")?.split(':').next())
        .ok_or("root is not in /etc/shadow")?;
    let locked = field.starts_with(['!', '*']);
    pass_if(
        locked,
        if locked {
            "locked"
        } else if field.is_empty() {
            "blank password"
        } else {
            "root has a password"
        },
    )
}

/// Whether an active PAM line loads `module`, with `option` if one is given.
fn pam_uses(config: &str, module: &str, option: Option<&str>) -> bool {
    config
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .any(|line| {
            let mut words = line.split_whitespace();
            words.any(|w| w == module) && option.is_none_or(|o| words.any(|w| w == o))
        })
}

fn system_logins(host: &Host) -> Result<Vec<String>, String> {
    let no_login = ["nologin", "false", "sync", "shutdown", "halt"];
    Ok(host
        .accounts()?
        .into_iter()
        .filter(|a| (1..1000).contains(&a.uid))
        .filter(|a| !no_login.contains(&a.shell.rsplit('/').next().unwrap_or("")))
        .map(|a| format!("{} ({})", a.name, a.shell))
        .collect())
}

fn private_tmp(host: &Host) -> Found {
    for file in ["common-session", "sshd", "login"] {
        let Ok(config) = host.read(&format!("/etc/pam.d/{file}")) else {
            continue;
        };
        for module in ["pam_namespace.so", "pam_tmpdir.so"] {
            if pam_uses(&config, module, None) {
                return pass_if(true, format!("{module} in /etc/pam.d/{file}"));
            }
        }
    }
    pass_if(false, "all accounts share /tmp and /var/tmp")
}

fn repeated_uids(host: &Host) -> Found {
    let mut by_uid: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for account in host.accounts()? {
        by_uid.entry(account.uid).or_default().push(account.name);
    }
    let items: Vec<String> = by_uid
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(uid, names)| format!("{uid}: {}", names.join(", ")))
        .collect();
    info(format!("{} repeated", items.len()), items)
}

// sudo

fn sudo_without_password(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|line| {
            let compact: String = line.split_whitespace().collect();
            compact.contains("NOPASSWD:")
                || compact.contains("!authenticate")
                || compact.contains("timestamp_timeout=-")
        })
        .cloned()
        .collect()
}

fn sudo_rules(host: &Host) -> Found {
    let mut items: Vec<String> = host
        .sudoers()?
        .iter()
        .filter(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            !first.starts_with("Defaults") && !first.ends_with("_Alias")
        })
        .cloned()
        .collect();
    let count = items.len();
    let group = host.read("/etc/group")?;
    if let Some(members) = group
        .lines()
        .find_map(|l| l.strip_prefix("sudo:")?.rsplit(':').next())
        .filter(|members| !members.is_empty())
    {
        items.push(format!("members of the sudo group: {members}"));
    }
    info(format!("{count} rules"), items)
}

// Files

fn is_file(_: &Path, meta: &Metadata) -> bool {
    meta.is_file()
}

fn is_dir(_: &Path, meta: &Metadata) -> bool {
    meta.is_dir()
}

fn is_library(path: &Path, meta: &Metadata) -> bool {
    meta.is_file()
        && path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains(".so"))
}

/// The STIG leaves out the login records.
fn is_private_log(path: &Path, meta: &Metadata) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    meta.is_file()
        && !["wtmp", "btmp", "lastlog"]
            .iter()
            .any(|p| name.starts_with(p))
}

fn writable_by_others(meta: &Metadata) -> bool {
    meta.mode() & 0o022 != 0
}

fn describe(path: &str, meta: &Metadata) -> String {
    format!(
        "{path} (mode {:04o}, uid {}, gid {})",
        meta.mode() & 0o7777,
        meta.uid(),
        meta.gid()
    )
}

/// Looks under `roots` for entries that match `kind` and are `bad`. Links are not followed.
fn tree(
    host: &Host,
    roots: &[&str],
    kind: fn(&Path, &Metadata) -> bool,
    bad: impl Fn(&Metadata) -> bool,
) -> Found {
    let mut items = Vec::new();
    let mut seen = 0usize;
    let mut pending: Vec<String> = roots.iter().map(|r| r.to_string()).collect();
    while let Some(path) = pending.pop() {
        let real = host.path(&path);
        let meta = match fs::symlink_metadata(&real) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot read {path}: {e}")),
        };
        if meta.is_symlink() {
            continue;
        }
        if kind(&real, &meta) {
            seen += 1;
            if bad(&meta) {
                items.push(describe(&path, &meta));
            }
        }
        if meta.is_dir() {
            match fs::read_dir(&real) {
                Ok(entries) => pending.extend(
                    entries
                        .flatten()
                        .map(|e| format!("{path}/{}", e.file_name().to_string_lossy())),
                ),
                Err(e) => return Err(format!("cannot read {path}: {e}")),
            }
        }
    }
    if seen == 0 {
        return Err(format!("nothing to check in {}", roots.join(", ")));
    }
    items.sort();
    none_of_total(items, seen)
}

fn one(host: &Host, path: &str, ok: fn(&Metadata) -> bool) -> Found {
    let meta = fs::metadata(host.path(path)).map_err(|e| format!("cannot read {path}: {e}"))?;
    pass_if(ok(&meta), describe(path, &meta))
}

fn scanned(host: &Host, list: fn(&crate::scan::Scan) -> &Vec<String>) -> Found {
    let scan = host.scan();
    let items = list(scan).clone();
    // A problem is certain even in a partial scan; its absence is not
    if items.is_empty() && !scan.errors.is_empty() {
        return Err(scan.errors[0].clone());
    }
    none_of(items)
}

fn sensitive_files(host: &Host) -> Found {
    let groups = host.read("/etc/group")?;
    let shadow = group_id(&groups, "shadow");
    let mut files: Vec<(String, u32)> = [
        ("/etc/passwd", 0o644),
        ("/etc/group", 0o644),
        ("/etc/shells", 0o644),
        ("/etc/shadow", 0o640),
        ("/etc/gshadow", 0o640),
        ("/etc/sudoers", 0o440),
        ("/etc/ssh/sshd_config", 0o644),
    ]
    .map(|(path, mode)| (path.to_string(), mode))
    .into();
    for (dir, matches, mode) in [
        ("/etc/sudoers.d", "", 0o440),
        ("/etc/ssh", "_key", 0o600),
        ("/etc/ssh", "_key.pub", 0o644),
    ] {
        if let Ok(entries) = fs::read_dir(host.path(dir)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(matches) && entry.path().is_file() {
                    files.push((format!("{dir}/{name}"), mode));
                }
            }
        }
    }
    let mut items = Vec::new();
    let mut seen = 0;
    for (path, mode) in files {
        let Ok(meta) = fs::metadata(host.path(&path)) else {
            continue;
        };
        seen += 1;
        let group_ok = meta.gid() == 0 || (path.ends_with("shadow") && Some(meta.gid()) == shadow);
        if meta.mode() & 0o7777 & !mode != 0 || meta.uid() != 0 || !group_ok {
            items.push(describe(&path, &meta));
        }
    }
    for account in host.accounts()? {
        if !(1000..60000).contains(&account.uid) {
            continue;
        }
        if let Ok(meta) = fs::metadata(host.path(&account.home)) {
            seen += 1;
            if meta.uid() != account.uid || writable_by_others(&meta) {
                items.push(describe(&account.home, &meta));
            }
        }
    }
    none_of_total(items, seen)
}

fn group_id(groups: &str, name: &str) -> Option<u32> {
    groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name)
            .then(|| fields.nth(1)?.parse().ok())
            .flatten()
    })
}

fn journal_gid(host: &Host) -> Result<u32, String> {
    group_id(&host.read("/etc/group")?, "systemd-journal")
        .ok_or_else(|| "the systemd-journal group does not exist".to_string())
}

// Auditing and file integrity

fn not_installed(package: &str) -> Found {
    pass_if(false, format!("{package} is not installed"))
}

fn auditd(host: &Host) -> Found {
    if host.installed(&["auditd"])?.is_empty() {
        return not_installed("auditd");
    }
    let enabled = host.systemctl("is-enabled", "auditd.service")?;
    let active = host.systemctl("is-active", "auditd.service")?;
    pass_if(
        enabled == "enabled" && active == "active",
        format!("service {enabled} and {active}"),
    )
}

/// Any loaded rule counts, also the ones of the administrator.
fn audited(host: &Host, keys: &[&str]) -> Found {
    if host.installed(&["auditd"])?.is_empty() {
        return not_installed("auditd");
    }
    let (total, missing) = audit::missing_rules(host, keys)?;
    if total == 0 {
        return Ok(outcome(Status::NotApplicable, "nothing to record"));
    }
    Ok(Outcome {
        items: missing.clone(),
        ..pass_if(
            missing.is_empty(),
            format!("{} of {total} rules loaded", total - missing.len()),
        )?
    })
}

fn audit_space(host: &Host) -> Found {
    if host.installed(&["auditd"])?.is_empty() {
        return not_installed("auditd");
    }
    let limit = audit::log_limit(host)?;
    pass_if(
        audit::keeps_enough(limit),
        limit.map_or("auditd does not delete them".to_string(), |megabytes| {
            format!("up to {megabytes} MB")
        }),
    )
}

fn audit_logs(host: &Host) -> Found {
    if host.installed(&["auditd"])?.is_empty() {
        return not_installed("auditd");
    }
    let adm = group_id(&host.read("/etc/group")?, "adm");
    tree(
        host,
        &["/var/log/audit"],
        |_, _| true,
        |m| {
            let extra = if m.is_dir() { 0o027 } else { 0o137 };
            m.mode() & extra != 0 || m.uid() != 0 || !(m.gid() == 0 || Some(m.gid()) == adm)
        },
    )
}

fn daily_files(host: &Host) -> Found {
    if host.installed(&["aide"])?.is_empty() {
        return not_installed("aide");
    }
    for timer in [files::TIMER, "dailyaidecheck.timer"] {
        if host.systemctl("is-enabled", timer)? == "enabled" {
            return pass_if(true, timer);
        }
    }
    pass_if(false, "no timer enabled")
}

fn last_files(host: &Host) -> Found {
    if !files::is_on(host) {
        return pass_if(false, "the daily check of monknux-harden is off");
    }
    let Some(last) = files::last(host).map_err(|e| format!("{e:#}"))? else {
        return Err("the first check has not finished yet".to_string());
    };
    let now = now();
    let when = files::ago(now.saturating_sub(last.time));
    Ok(Outcome {
        items: last.changes.iter().map(|c| c.path.clone()).collect(),
        ..pass_if(
            last.error.is_none() && !last.is_late(now),
            match &last.error {
                Some(error) => format!("failed {when}: {error}"),
                None => format!("{when}, {} changed files to review", last.changes.len()),
            },
        )?
    })
}

// Clock, mail, and disk

fn utc_clock(host: &Host) -> Found {
    let zone = match fs::read_link(host.path("/etc/localtime")) {
        Ok(target) => {
            let target = target.to_string_lossy();
            target
                .split_once("zoneinfo/")
                .map_or(target.to_string(), |(_, zone)| zone.to_string())
        }
        // systemd uses UTC when the link does not exist
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "UTC".to_string(),
        Err(e) => return Err(format!("cannot read /etc/localtime: {e}")),
    };
    let ok = [
        "UTC",
        "GMT",
        "UCT",
        "Universal",
        "Zulu",
        "GMT0",
        "Greenwich",
    ]
    .contains(&zone.trim_start_matches("Etc/"));
    pass_if(ok, zone)
}

fn has_mail_service(host: &Host) -> bool {
    host.path("/usr/sbin/sendmail").exists()
}

fn local_mail(host: &Host) -> Found {
    let open: Vec<String> = listening(host, "tcp")?
        .into_iter()
        .filter(|(port, local)| *port == 25 && !local)
        .map(|_| "port 25 is open to the network".to_string())
        .take(1)
        .collect();
    if open.is_empty() && !has_mail_service(host) {
        return pass_if(true, "no mail service installed");
    }
    none_of(open)
}

fn mail_alias(host: &Host) -> Found {
    if !has_mail_service(host) {
        return Ok(outcome(Status::NotApplicable, "no mail service installed"));
    }
    let aliases = host.read("/etc/aliases").unwrap_or_default();
    let root = aliases.lines().find_map(|l| {
        let (name, target) = l.split_once(':')?;
        (name.trim() == "root" && !target.trim().is_empty()).then(|| target.trim().to_string())
    });
    pass_if(
        root.is_some(),
        if root.is_some() {
            "root has an alias"
        } else {
            "root has no alias"
        },
    )
}

/// Listening ports, and whether each one only accepts local connections.
fn listening(host: &Host, protocol: &str) -> Result<BTreeSet<(u16, bool)>, String> {
    let mut ports = parse_listening(&host.read(&format!("/proc/net/{protocol}"))?);
    // The IPv6 table does not exist when IPv6 is turned off
    if let Ok(text) = host.read(&format!("/proc/net/{protocol}6")) {
        ports.extend(parse_listening(&text));
    }
    Ok(ports)
}

fn parse_listening(table: &str) -> BTreeSet<(u16, bool)> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // 0A is a TCP socket that listens; 07 is a UDP socket with no peer
            if !["0A", "07"].contains(fields.get(3)?) {
                return None;
            }
            let (address, port) = fields.get(1)?.split_once(':')?;
            let ipv4 = address
                .strip_prefix("0000000000000000FFFF0000")
                .unwrap_or(address);
            let local = address == "00000000000000000000000001000000"
                || (ipv4.len() == 8 && ipv4.ends_with("7F"));
            Some((u16::from_str_radix(port, 16).ok()?, local))
        })
        .collect()
}

fn open_ports(host: &Host) -> Found {
    let mut items = Vec::new();
    for protocol in ["tcp", "udp"] {
        for (port, local) in listening(host, protocol)? {
            if !local {
                items.push(format!("{port}/{protocol}"));
            }
        }
    }
    info(
        format!(
            "{} not limited to this server (the firewall may still block them)",
            items.len()
        ),
        items,
    )
}

fn disk_encryption(host: &Host) -> Found {
    let encrypted = fs::read_dir(host.path("/sys/class/block"))
        .map_err(|e| format!("cannot read /sys/class/block: {e}"))?
        .flatten()
        .any(|entry| {
            fs::read_to_string(entry.path().join("dm/uuid"))
                .is_ok_and(|uuid| uuid.starts_with("CRYPT-"))
        });
    info(
        if encrypted {
            "an encrypted volume is in use"
        } else {
            "no encrypted volume in use"
        },
        vec![],
    )
}

fn partitions(host: &Host) -> Found {
    let mounts = host.read("/proc/self/mountinfo")?;
    let points: BTreeSet<&str> = mounts.lines().filter_map(|l| l.split(' ').nth(4)).collect();
    let separate: Vec<String> = [
        "/boot", "/home", "/opt", "/srv", "/tmp", "/usr", "/var", "/var/log", "/var/tmp",
    ]
    .iter()
    .filter(|p| points.contains(*p))
    .map(|p| p.to_string())
    .collect();
    info(format!("{} separate", separate.len()), separate)
}

#[cfg(test)]
mod tests;
