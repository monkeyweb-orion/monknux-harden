# monknux-harden

Rule-by-rule hardening report for [Monknux OS](https://monknux.monkey.eng.br). It checks a server against rules from the French ANSSI BP-028 guide and the Ubuntu 24.04 STIG, and shows which ones the server meets, which ones it does not, and which ones we left out, with the reason. It can also apply kernel, SSH, and `sudo` settings, audit rules, and a daily file check, and undo them.

> **Status:** `report` never changes the server. Only `apply`, `confirm`, and `undo` do, as described [below](#apply-and-undo).

This is not a certification, and it does not claim STIG or ANSSI compliance. There is no STIG for Debian, so the Ubuntu 24.04 one is used as a reference.

## Install

On a server with Monknux OS:

```bash
sudo apt update
sudo apt install monknux-harden
```

Installing it does not change any setting of the server.

## Use

```bash
sudo /usr/libexec/monknux/monknux-harden report
```

`monknuxctl harden` will run the same program once Monknux OS `0.5.0` is out.

| Option | Effect |
|---|---|
| `--all` | Shows every detail and all 275 rules |
| `--source anssi` or `--source stig` | Uses the rules of one guide only |
| `--json` | Prints the report as JSON ([schema](schemas/v1/monknux-harden-report.schema.json)) |

It also runs without `sudo`, but then the checks that need root are skipped, and the report says how many.

Colors are only used in a terminal. Set `NO_COLOR=1` to turn them off.

| Exit status | Meaning |
|---|---|
| `0` | No rule failed. Some may not have been checked |
| `1` | Error |
| `2` | Wrong usage |
| `3` | At least one rule failed |

## Apply and undo

`reinforced` is the only level for now. It covers kernel, SSH, and `sudo` settings. Auditing and the daily file check are also part of it if their packages are installed:

```bash
sudo apt install auditd aide    # optional; then run apply
```

```bash
sudo /usr/libexec/monknux/monknux-harden plan reinforced    # shows the changes, without applying them
sudo /usr/libexec/monknux/monknux-harden apply reinforced
sudo /usr/libexec/monknux/monknux-harden confirm            # from a new SSH connection
sudo /usr/libexec/monknux/monknux-harden status             # exit status 3 if anything is different
sudo /usr/libexec/monknux/monknux-harden undo
```

- A change must be confirmed within 120 seconds (`--confirm SECONDS`), from a **new** SSH connection: the one that applied it stays open even if new ones are refused. Otherwise it is undone, also if the server restarts first.
- Root can no longer log in with SSH. If no other account has both an SSH key and full access to `sudo`, nothing is applied.
- SSH accepts 3 attempts per connection. If your client offers many keys, set `IdentitiesOnly yes` and the right key in it.
- It writes its own files, and never edits yours: `/etc/sysctl.d/99-monknux-zz-harden.conf`, `/etc/ssh/sshd_config.d/10-monknux-harden.conf`, `/etc/sudoers.d/10-monknux-harden`, `/etc/audit/rules.d/50-monknux-harden.rules`, and `/etc/monknux/harden-aide.conf`. The only exception is the number of log files in `/etc/audit/auditd.conf`, which has no folder for extra files.
- A setting that is already stricter is kept.
- What was there before is saved in `/var/lib/monknux/harden`. `undo` puts back the last change.
- If one of these files was edited by hand, `undo` stops and shows the difference. `undo --force` discards the edits.

### Auditing

`auditd` records changes to accounts, `sudo`, cron, the journal, and the login records, uses of privileged programs and kernel modules, and programs that gain privileges. Every rule has a key:

```bash
sudo ausearch -i -k monknux-accounts    # also sudoers, cron, logins, journal, programs, modules, privileges
```

- The logs take up to 256 MB, in `/var/log/audit`. Then the oldest records are deleted.
- Rules of your own stay, if they are in `/etc/audit/rules.d`. If they are only in `/etc/audit/audit.rules`, auditing is skipped, and the plan says so.

### File check

Once a day, AIDE compares programs, libraries, the kernel, `/etc`, `/usr/local`, and the SSH keys of root with what they were like. Updates are accepted without asking: a changed file is only shown if it is different from what its Debian package installs, or if its owner or permissions changed.

```bash
sudo /usr/libexec/monknux/monknux-harden files           # result of the last check; exit status 3 if there are changes to review
sudo /usr/libexec/monknux/monknux-harden files check     # checks now
sudo /usr/libexec/monknux/monknux-harden files accept    # accepts the changes that it shows
```

- Your own changes to `/etc` are shown too: accept them after making them.
- The first check, right after `confirm`, only records the files. It cannot tell if the server was already changed by someone else.
- To leave out a folder, add a line such as `!/etc/example(/|$)` to `/etc/monknux/harden-aide.local`.
- Not checked: your data, and the boot files that each update writes again (`/boot/grub`, `/boot/efi`, and the initrd).

### Status and monitoring

`status --json` prints the same information as JSON ([schema](schemas/v1/monknux-harden-status.schema.json)). Without `sudo`, `status` still finds changes in the kernel settings that any account can read, and lists the settings that it could not check.

From Monknux OS `0.5.0`, `monknuxctl doctor` includes these checks once a level is applied:

| Check | Warning | Failure |
|---|---|---|
| `harden.settings` | Could not be fully checked, for example without `sudo` | Something is different from what was applied |
| `harden.confirmation` | A change is waiting for confirmation | A change was not confirmed in time, and is still there |
| `harden.files` | There are changed files to review, or no check in the last 3 days | The last file check failed |

## Results

| Result | Meaning |
|---|---|
| Pass | The server meets the rule |
| Fail | The server does not meet the rule |
| For you to review | Depends on how you use the server, or is only partly checked: `--all` shows what was left out |
| Not checked | The check could not run, or the rule belongs to a level planned for a later version |
| Alternative | Monknux OS handles it in a different way |
| Not applicable | About something the server does not have |
| Not adopted | Left out on purpose |

The report checks the 51 rules of the Basic level, and the rules behind what `apply` changes:

- `UBTU-24-400110` (no root login) also needs a locked root password, which `apply` does not change.
- Some rules can fail, but never pass, because they are only partly covered. `--all` shows what was left out.
- Without `auditd` and AIDE, the rules about them fail.

The other rules of the Reinforced level, and the Maximum level, come later.

## Limits

- SSH settings are the global ones. `Match` blocks are not evaluated.
- Container storage and network filesystems are not searched.
- Someone who already controls the server as root can change what the report shows, and also the audit logs and the record of the file check.

## Development

```bash
cargo test
packaging/build-deb.sh amd64        # or arm64; the package goes to dist/
docker run --rm -v "$PWD:/src:ro" debian:trixie-slim bash -c '/src/packaging/test-deb.sh /src/dist/*_amd64.deb'
tests/test-image.sh IMAGE.qcow2 dist/monknux-harden_0.3.0_amd64.deb   # needs KVM
```

The rules and decisions are in [data/rules.json](data/rules.json), and the checks are in [src/checks.rs](src/checks.rs).

## License

[MIT](LICENSE). The rule titles have their own terms: see [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
