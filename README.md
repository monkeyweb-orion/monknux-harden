# monknux-harden

Rule-by-rule hardening report for [Monknux OS](https://monknux.monkey.eng.br). It checks a server against rules from the French ANSSI BP-028 guide and the Ubuntu 24.04 STIG, and shows which ones the server meets, which ones it does not, and which ones we left out, with the reason.

> **Status:** `0.1` only reports: it never changes the server. Applying and undoing settings is in development for `0.2`, and is described [below](#apply-and-undo-in-development).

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

## Apply and undo (in development)

Not in `0.1`. It covers kernel, SSH, and `sudo` settings.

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
- It writes its own files, and never edits yours: `/etc/sysctl.d/99-monknux-zz-harden.conf`, `/etc/ssh/sshd_config.d/10-monknux-harden.conf`, and `/etc/sudoers.d/10-monknux-harden`.
- A setting that is already stricter is kept.
- What was there before is saved in `/var/lib/monknux/harden`. `undo` puts back the last change.
- If one of these files was edited by hand, `undo` stops and shows the difference. `undo --force` discards the edits.

### Status and monitoring

`status --json` prints the same information as JSON ([schema](schemas/v1/monknux-harden-status.schema.json)). Without `sudo`, `status` still finds changes in the kernel settings that any account can read, and lists the settings that it could not check.

From Monknux OS `0.5.0`, `monknuxctl doctor` includes two checks once a level is applied:

| Check | Warning | Failure |
|---|---|---|
| `harden.settings` | Could not be fully checked, for example without `sudo` | Something is different from what was applied |
| `harden.confirmation` | A change is waiting for confirmation | A change was not confirmed in time, and is still there |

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

Version `0.1` checks the 51 rules of the Basic level. The development version also checks the 7 rules behind what `apply` changes:

- Two can pass: `UBTU-24-200090` (SSH logs) and `UBTU-24-400110` (no root login). The second one also needs a locked root password, which `apply` does not change.
- `R9`, `R12`, `R14`, `R39`, and `R79` can fail, but never pass, because some of their options are left out.

The other rules of the Reinforced level, and the Maximum level, come later.

## Limits

- SSH settings are the global ones. `Match` blocks are not evaluated.
- Container storage and network filesystems are not searched.
- Someone who already controls the server as root can change what the report shows.

## Development

```bash
cargo test
packaging/build-deb.sh amd64        # or arm64; the package goes to dist/
docker run --rm -v "$PWD:/src:ro" debian:trixie-slim bash -c '/src/packaging/test-deb.sh /src/dist/*_amd64.deb'
tests/test-image.sh IMAGE.qcow2 dist/monknux-harden_0.1.0_amd64.deb   # needs KVM
```

The rules and decisions are in [data/rules.json](data/rules.json), and the checks are in [src/checks.rs](src/checks.rs).

## License

[MIT](LICENSE). The rule titles have their own terms: see [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
