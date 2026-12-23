# Changelog

## 2.2.0, 2026-12-23

- With no mode the script reports only. Until this version it changed the server, as `--fix`
  does. A scheduled job that relied on that has to name `--fix`.
- The log and the report can be read by root alone. They list the weak points of the server.

## 2.1.0, 2026-12-22

The audit now runs to its end. Until this version the script stopped at its first
result, because it counted in a way that Bash treats as an error under `set -e`.

- A check that finds nothing no longer ends the run, and two runs on the same system
  give the same result.
- `--dry-run` says which findings `--fix` would change.
- `vfat` is left alone on UEFI machines, where blocking it stops the next boot.
- `usb-storage` is found when it is loaded, the umask is read correctly, and a commented
  line in `/etc/pam.d/su` or `limits.conf` no longer counts as a setting.
- A login banner path is written whole into `sshd_config`.
- A file is copied once, before its first change, and an audit leaves no copies.
- The SSH protocol version is no longer checked: OpenSSH on RHEL 8 and 9 knows only
  version 2.
- The section numbers are those of the CIS Red Hat Enterprise Linux 9 Benchmark, version 2.0.0.
  They came from older editions.
- The settings of sshd are read as they are in force, with the files of `sshd_config.d`,
  and `--fix` writes them where they win. A stricter value stays as it is.
- Ciphers and MACs are no longer written into `sshd_config`, because release 9 ignores them
  there. HardHat reads the crypto policy of the system instead.
- `/etc/securetty` is no longer checked, because release 8 and 9 leave it unused. The hash of
  new passwords is checked in its place.
- The first database of AIDE goes where `aide --check` looks for it.
- Permissions are compared bit by bit. 622 used to pass for 644.
- `tests/run.sh` runs all of it on an invented server.
- The summary counts results, where it said checks: a banner that names the system adds one.
- The report and the project page were laid out again, and both can be read on a phone.

## 2.0.0, 2026-03-09

- Eleven modules, from the filesystem to the login banners.
- `--audit`, `--fix`, `--dry-run`, `--module` and `--profile`.
- Copies of configuration files, an HTML report and a score.
