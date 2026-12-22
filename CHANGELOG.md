# Changelog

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
- `tests/run.sh` runs all of it on an invented server.
- The report and the project page were laid out again.

## 2.0.0, 2026-03-09

- Eleven modules, from the filesystem to the login banners.
- `--audit`, `--fix`, `--dry-run`, `--module` and `--profile`.
- Copies of configuration files, an HTML report and a score.
