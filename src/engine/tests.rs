use super::*;
use crate::test_folder::Folder;
use std::fs;

const ETC: &str = "etc/sysctl.d/99-monknux-zz-harden.conf";

fn server() -> Folder {
    let folder = Folder::new();
    for (path, value) in [
        ("kernel/kptr_restrict", "1"),
        ("kernel/sysrq", "438"),
        ("kernel/perf_event_paranoid", "3"),
        ("net/core/bpf_jit_harden", "0"),
        ("net/ipv4/conf/default/secure_redirects", "1"),
        ("net/ipv4/conf/all/secure_redirects", "1"),
        ("net/ipv4/conf/eth0/secure_redirects", "1"),
        ("net/ipv4/conf/wg0/secure_redirects", "0"),
        ("fs/protected_fifos", "1"),
        ("fs/protected_regular", "2"),
        ("fs/suid_dumpable", "0"),
    ] {
        folder.write(&format!("proc/sys/{path}"), value, 0o644);
    }
    folder.write(
        "etc/sysctl.d/99-monknux-base.conf",
        "vm.swappiness = 10\n",
        0o644,
    );
    folder
}

fn value(folder: &Folder, path: &str) -> String {
    fs::read_to_string(folder.0.join("proc/sys").join(path)).unwrap()
}

/// Every file of `/etc` and `/proc`, with its content.
fn snapshot(folder: &Folder) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut folders = vec![folder.0.join("etc"), folder.0.join("proc")];
    while let Some(dir) = folders.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else {
                found.push((
                    path.display().to_string(),
                    fs::read_to_string(&path).unwrap(),
                ));
            }
        }
    }
    found.sort();
    found
}

fn apply_now(folder: &Folder) -> Result<()> {
    let host = folder.host();
    apply(&host, &Store::open(&host)?, &Plan::new(&host)?)
}

fn undo_now(folder: &Folder, force: bool) -> Result<bool> {
    let host = folder.host();
    undo(&host, &Store::open(&host)?, force)
}

fn is_as_applied(folder: &Folder) -> bool {
    let host = folder.host();
    status(&host, &Store::open(&host).unwrap()).unwrap().1
}

#[test]
fn rules_exist_and_belong_to_the_reinforced_level() {
    let catalog = crate::catalog::load().unwrap();
    for setting in SETTINGS {
        let rule = catalog.rules.iter().find(|r| r.id == setting.rule).unwrap();
        assert_eq!(rule.decision, crate::catalog::Decision::Reinforced);
    }
}

#[test]
fn planning_changes_nothing() {
    let folder = server();
    let before = snapshot(&folder);
    let plan = Plan::new(&folder.host()).unwrap();
    assert!(plan.has_changes());
    let text = plan.to_text(false).unwrap();
    assert!(text.contains("CHANGE   kernel.kptr_restrict: 1 -> 2\n"));
    assert!(text.contains("KEEP     kernel.perf_event_paranoid: 3\n"));
    assert!(text.contains("CREATE   /etc/sysctl.d/99-monknux-zz-harden.conf\n"));
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn apply_then_undo_leaves_everything_as_before() {
    let folder = server();
    let before = snapshot(&folder);
    apply_now(&folder).unwrap();
    assert_eq!(value(&folder, "kernel/sysrq"), "0");
    assert_eq!(value(&folder, "net/ipv4/conf/eth0/secure_redirects"), "0");
    let file = fs::read_to_string(folder.0.join(ETC)).unwrap();
    assert!(file.contains("net.ipv4.conf.*.secure_redirects = 0\n"));
    // Stricter than the target: kept, and written that way
    assert_eq!(value(&folder, "kernel/perf_event_paranoid"), "3");
    assert!(file.contains("kernel.perf_event_paranoid = 3\n"));
    assert!(is_as_applied(&folder));

    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(snapshot(&folder), before);
    assert!(!undo_now(&folder, false).unwrap());
}

#[test]
fn a_second_apply_has_nothing_to_change() {
    let folder = server();
    apply_now(&folder).unwrap();
    assert!(!Plan::new(&folder.host()).unwrap().has_changes());
}

#[test]
fn edited_files_are_only_undone_with_force() {
    let folder = server();
    let before = snapshot(&folder);
    apply_now(&folder).unwrap();
    folder.write(ETC, "kernel.sysrq = 1\n", 0o644);
    assert!(!is_as_applied(&folder));
    let error = undo_now(&folder, false).unwrap_err().to_string();
    assert!(error.contains("  + kernel.sysrq = 1\n"), "{error}");
    assert_eq!(value(&folder, "kernel/sysrq"), "0");
    assert!(undo_now(&folder, true).unwrap());
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn a_failed_apply_puts_everything_back() {
    let folder = server();
    let before = snapshot(&folder);
    let host = folder.host();
    let mut plan = Plan::new(&host).unwrap();
    plan.settings.push(State::Known(vec![Value {
        path: "kernel/gone".to_string(),
        before: 0,
        after: 1,
    }]));
    let store = Store::open(&host).unwrap();
    assert!(apply(&host, &store, &plan).is_err());
    assert!(store.last().unwrap().is_none());
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn an_interrupted_apply_can_be_undone() {
    let folder = server();
    let before = snapshot(&folder);
    apply_now(&folder).unwrap();
    // As if it had stopped after saving the previous state and before writing the file
    fs::remove_file(folder.0.join(ETC)).unwrap();
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(snapshot(&folder), before);
}

#[test]
fn undo_follows_interfaces_that_come_and_go() {
    let folder = server();
    apply_now(&folder).unwrap();
    fs::remove_dir_all(folder.0.join("proc/sys/net/ipv4/conf/eth0")).unwrap();
    folder.write("proc/sys/net/ipv4/conf/veth1/secure_redirects", "0", 0o644);
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(value(&folder, "net/ipv4/conf/veth1/secure_redirects"), "1");
    assert_eq!(value(&folder, "net/ipv4/conf/wg0/secure_redirects"), "0");
}

#[test]
fn changes_are_undone_one_at_a_time() {
    let folder = server();
    apply_now(&folder).unwrap();
    folder.write("proc/sys/kernel/sysrq", "1", 0o644);
    assert!(!is_as_applied(&folder));
    apply_now(&folder).unwrap();
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(value(&folder, "kernel/sysrq"), "1");
    assert!(undo_now(&folder, false).unwrap());
    assert_eq!(value(&folder, "kernel/sysrq"), "438");
}

#[test]
fn apply_refuses_unsafe_states() {
    let folder = server();
    folder.write("var/lib/monknux/fw-confirm/pending.json", "{}", 0o600);
    assert!(
        apply_now(&folder)
            .unwrap_err()
            .to_string()
            .contains("firewall")
    );

    let folder = server();
    folder.write("proc/sys/kernel/sysrq", "?", 0o644);
    assert!(apply_now(&folder).is_err());
    assert!(!folder.0.join(ETC).exists());

    let folder = server();
    std::os::unix::fs::symlink("/dev/null", folder.0.join(ETC)).unwrap();
    assert!(apply_now(&folder).is_err());
}

#[test]
fn only_one_command_at_a_time() {
    let folder = server();
    let host = folder.host();
    let _first = Store::open(&host).unwrap();
    assert!(Store::open(&host).is_err());
}

#[test]
fn a_restored_file_without_saved_state_is_reported() {
    let folder = server();
    assert!(is_as_applied(&folder));
    folder.write(ETC, "kernel.sysrq = 0\n", 0o644);
    assert!(!is_as_applied(&folder));
}
