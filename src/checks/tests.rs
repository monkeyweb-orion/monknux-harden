use super::*;
use crate::catalog;
use crate::test_folder::Folder;
use std::os::unix::fs::PermissionsExt;

fn status(found: Found) -> Status {
    found.unwrap().status
}

#[test]
fn ids_are_unique_and_rules_exist() {
    let catalog = catalog::load().unwrap();
    let mut ids = BTreeSet::new();
    for check in CHECKS {
        assert!(ids.insert(check.id), "{} is repeated", check.id);
        for id in check.refs {
            assert!(catalog.rules.iter().any(|r| r.id == *id), "{id} is unknown");
        }
    }
}

#[test]
fn every_basic_rule_has_a_check() {
    let catalog = catalog::load().unwrap();
    let missing: Vec<&str> = catalog
        .rules
        .iter()
        .filter(|r| r.decision == catalog::Decision::Basic)
        .filter(|r| !CHECKS.iter().any(|c| c.refs.contains(&r.id.as_str())))
        .map(|r| r.id.as_str())
        .collect();
    assert!(missing.is_empty(), "no check for {missing:?}");
}

#[test]
fn root_checks_do_not_run_without_root() {
    let folder = Folder::new();
    let host = Host::new(&folder.0, false);
    for check in CHECKS.iter().filter(|c| c.needs_root) {
        assert_eq!(check.run(&host).status, Status::NotChecked, "{}", check.id);
    }
}

#[test]
fn unreadable_values_are_not_reported_as_passed() {
    let folder = Folder::new();
    let check = CHECKS.iter().find(|c| c.id == "MNX-KRN-001").unwrap();
    assert_eq!(check.run(&folder.host()).status, Status::NotChecked);
    folder.write("proc/sys/kernel/yama/ptrace_scope", "0\n", 0o644);
    assert_eq!(check.run(&folder.host()).status, Status::Fail);
    folder.write("proc/sys/kernel/yama/ptrace_scope", "2\n", 0o644);
    assert_eq!(check.run(&folder.host()).status, Status::Pass);
}

#[test]
fn apparmor_needs_enforced_profiles() {
    assert_eq!(
        status(apparmor_profiles("a (enforce)\nb (unconfined)\n")),
        Status::Pass
    );
    assert_eq!(
        status(apparmor_profiles("a (enforce)\nb (complain)\n")),
        Status::Fail
    );
    assert_eq!(status(apparmor_profiles("b (unconfined)\n")), Status::Fail);
}

#[test]
fn apt_options_and_repositories() {
    let config =
        "APT::Get::AllowUnauthenticated \"true\";\nAcquire::AllowInsecureRepositories \"0\";\n";
    assert_eq!(unsafe_apt_options(config).len(), 1);

    let targets = parse_apt_targets(
        "Debian|http://deb.debian.org/debian|$(TRUSTED)\nEvil|http://x.test|yes\n$(ORIGIN)|http://y.test|\n",
    );
    assert!(!targets[0].trusted && targets[1].trusted);
    let result = apt_origins(&targets).unwrap();
    assert_eq!(
        result.items,
        ["http://x.test (Evil)", "http://y.test (no origin)"]
    );
}

#[test]
fn release_support_ends() {
    let release = "ID=monknux\nVERSION_CODENAME=trixie\n";
    assert_eq!(
        status(supported_release(release, 1_800_000_000)),
        Status::Pass
    );
    assert_eq!(
        status(supported_release(release, 2_000_000_000)),
        Status::Fail
    );
    assert_eq!(
        status(supported_release("VERSION_CODENAME=sid\n", 0)),
        Status::Fail
    );
}

#[test]
fn password_fields() {
    let shadow =
        "root:*:1::::::\na::1::::::\nb:$y$x:1::::::\nc:!$1$x:1::::::\nd:!:1::::::\ne:!*:1::::::\n";
    assert_eq!(
        blank_passwords("root:x:0:0::/root:/bin/sh\n", shadow),
        ["a"]
    );
    assert_eq!(weak_hashes(shadow), ["c"]);
}

#[test]
fn pam_comments_are_ignored() {
    let config = "# auth required pam_x.so\npassword [success=1 default=ignore] pam_unix.so obscure yescrypt\n";
    assert!(pam_uses(config, "pam_unix.so", Some("yescrypt")));
    assert!(!pam_uses(config, "pam_unix.so", Some("nullok")));
    assert!(!pam_uses(config, "pam_x.so", None));
}

#[test]
fn system_accounts_with_a_shell() {
    let folder = Folder::new();
    let passwd = "root:x:0:0::/root:/bin/bash\nsync:x:4:65534::/bin:/bin/sync\n\
                  web:x:33:33::/var/www:/usr/sbin/nologin\ndb:x:999:999::/db:/bin/bash\n\
                  ana:x:1000:1000::/home/ana:/bin/bash\n";
    folder.write("etc/passwd", passwd, 0o644);
    assert_eq!(system_logins(&folder.host()).unwrap(), ["db (/bin/bash)"]);
}

#[test]
fn sudo_rules_without_password() {
    let folder = Folder::new();
    folder.write(
        "etc/sudoers",
        "Defaults use_pty\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
        0o600,
    );
    folder.write(
        "etc/sudoers.d/90-admin",
        "ana ALL=(ALL) NOPASSWD: ALL\n",
        0o600,
    );
    folder.write(
        "etc/sudoers.d/ignored.bak",
        "bob ALL=(ALL) NOPASSWD: ALL\n",
        0o600,
    );
    let host = folder.host();
    let found = sudo_without_password(host.sudoers().unwrap());
    assert_eq!(found, ["ana ALL=(ALL) NOPASSWD: ALL"]);
}

#[test]
fn modes_are_checked_and_links_ignored() {
    let folder = Folder::new();
    folder.write("usr/bin/good", "", 0o755);
    folder.write("usr/bin/bad", "", 0o775);
    std::os::unix::fs::symlink("good", folder.0.join("usr/bin/link")).unwrap();
    let result = tree(&folder.host(), COMMANDS, is_file, writable_by_others).unwrap();
    assert_eq!(result.items.len(), 1);
    assert!(result.items[0].starts_with("/usr/bin/bad (mode 0775"));
    assert!(tree(&folder.host(), &["/missing"], is_file, writable_by_others).is_err());
}

#[test]
fn scan_finds_open_and_unpackaged_files() {
    let folder = Folder::new();
    let (uid, gid) = fs::metadata(&folder.0).map(|m| (m.uid(), m.gid())).unwrap();
    folder.write(
        "etc/passwd",
        &format!("me:x:{uid}:{gid}::/:/bin/sh\n"),
        0o644,
    );
    folder.write("etc/group", &format!("me:x:{gid}:\n"), 0o644);
    folder.write(
        "proc/self/mountinfo",
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
        0o644,
    );
    folder.write("var/lib/dpkg/info/a.list", "/bin/known\n", 0o644);
    folder.write("usr/bin/known", "", 0o4755);
    folder.write("opt/unknown", "", 0o4755);
    folder.write("srv/open", "", 0o666);
    folder.write("srv/shared/x", "", 0o644);
    let set = |p: &str, mode| {
        fs::set_permissions(folder.0.join(p), fs::Permissions::from_mode(mode)).unwrap()
    };
    set("srv/shared", 0o777);
    let host = folder.host();
    let scan = host.scan();
    assert_eq!(scan.errors, [""; 0]);
    assert_eq!(scan.unowned, [""; 0]);
    assert_eq!(scan.unknown_setid, ["/opt/unknown"]);
    assert_eq!(scan.open_files, ["/srv/open"]);
    assert_eq!(scan.open_dirs_without_sticky, ["/srv/shared"]);
}

#[test]
fn listening_ports() {
    let table = "  sl  local_address rem_address   st\n\
        0: 0100007F:0019 00000000:0000 0A\n\
        1: 00000000:0016 00000000:0000 0A\n\
        2: 0100007F:1F90 0100007F:0001 01\n\
        3: 00000000000000000000000001000000:0050 0:0 0A\n\
        4: 0000000000000000FFFF00000100007F:0051 0:0 0A\n\
        6: B80D012000000000000000000000007F:0053 0:0 0A\n";
    let ports = parse_listening(table);
    let expected = [(22, false), (25, true), (80, true), (81, true), (83, false)];
    assert_eq!(ports, BTreeSet::from(expected));
}

#[test]
fn time_zone() {
    let folder = Folder::new();
    assert_eq!(status(utc_clock(&folder.host())), Status::Pass);
    fs::create_dir_all(folder.0.join("etc")).unwrap();
    let link = folder.0.join("etc/localtime");
    std::os::unix::fs::symlink("/usr/share/zoneinfo/Etc/UTC", &link).unwrap();
    assert_eq!(status(utc_clock(&folder.host())), Status::Pass);
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("/usr/share/zoneinfo/America/Sao_Paulo", &link).unwrap();
    assert_eq!(status(utc_clock(&folder.host())), Status::Fail);
}

#[test]
fn repositories_that_skip_signatures() {
    let list = |text| skips_signatures(text, false);
    assert!(list("deb [arch=amd64 trusted=yes] http://x.test ./\n"));
    assert!(!list(
        "# deb [trusted=yes] http://x.test ./\ndeb [signed-by=/k.asc] http://x.test ./\n"
    ));
    assert!(skips_signatures("Types: deb\nAllow-Insecure: yes\n", true));
    assert!(!skips_signatures(
        "Types: deb\n#Trusted: yes\nTrusted: no\nSigned-By: /k.asc\n",
        true
    ));
}

#[test]
fn every_setting_of_the_level_has_a_check() {
    let folder = Folder::new();
    folder.write("usr/sbin/sshd", "", 0o755);
    let host = folder
        .host()
        .with_programs(std::rc::Rc::new(|_, _| Err("not here".to_string())));
    let mut items = ssh::items(&host);
    items.push(sudo::item(&host));
    items.extend(
        sysctl::SETTINGS
            .iter()
            .map(|s| s.item(&sysctl::State::Missing)),
    );
    assert_eq!(items.len(), 14);
    for item in items {
        let check = CHECKS
            .iter()
            .find(|c| c.expected.contains(&item.name))
            .unwrap_or_else(|| panic!("no check for {}", item.name));
        assert!(check.refs.contains(&item.rule), "{}", check.id);
    }
}

#[test]
fn settings_use_the_rules_of_apply() {
    let folder = Folder::new();
    let sysrq = |host: &Host| setting(host, "kernel.sysrq").unwrap();
    assert_eq!(sysrq(&folder.host()).status, Status::NotApplicable);
    folder.write("proc/sys/kernel/sysrq", "438\n", 0o644);
    let found = sysrq(&folder.host());
    assert_eq!(
        (found.status, found.found.as_str()),
        (Status::Fail, "kernel.sysrq = 438")
    );
    assert_eq!(
        status(setting(&folder.host(), "PermitRootLogin")),
        Status::NotApplicable
    );
    folder.write("usr/sbin/sshd", "", 0o755);
    let host = folder.host().with_programs(std::rc::Rc::new(|_, _| {
        Ok("permitrootlogin without-password\nmaxauthtries 2\n".to_string())
    }));
    let found = setting(&host, "PermitRootLogin").unwrap();
    assert_eq!(
        (found.status, found.found.as_str()),
        (Status::Fail, "PermitRootLogin without-password")
    );
    assert_eq!(status(setting(&host, "MaxAuthTries")), Status::Pass);
    assert!(setting(&host, "LogLevel").is_err());
}

#[test]
fn one_interface_is_enough_to_fail() {
    let folder = Folder::new();
    let name = "net.ipv4.conf.*.secure_redirects";
    for (interface, value) in [("all", "0"), ("default", "0"), ("eth0", "1")] {
        let path = format!("proc/sys/net/ipv4/conf/{interface}/secure_redirects");
        folder.write(&path, value, 0o644);
    }
    assert_eq!(status(setting(&folder.host(), name)), Status::Fail);
    folder.write("proc/sys/net/ipv4/conf/eth0/secure_redirects", "0", 0o644);
    assert_eq!(status(setting(&folder.host(), name)), Status::Pass);
}

#[test]
fn root_needs_a_locked_password() {
    assert_eq!(
        status(root_password("a:x:1\nroot:*:1::::::\n")),
        Status::Pass
    );
    assert_eq!(status(root_password("root:!$y$x:1::::::\n")), Status::Pass);
    assert_eq!(status(root_password("root:$y$x:1::::::\n")), Status::Fail);
    assert_eq!(status(root_password("root::1::::::\n")), Status::Fail);
    assert!(root_password("bob:x:1\n").is_err());
}
