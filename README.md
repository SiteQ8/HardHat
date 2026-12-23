# <img src="docs/about/mark.svg" width="36" height="36" alt="" align="center"> HardHat

<!-- film -->
![Ten seconds of HardHat: 63% of the SSH module passes on an invented server, then 100% after one fix](docs/flow.gif)

Check a Red Hat server against the CIS Benchmark, and close the findings you choose.

**[How it works](https://siteq8.github.io/HardHat/)** | [بالعربية](#بالعربية)
<!-- /film -->

HardHat checks how hardened a Red Hat server is and, when you let it, hardens it. It is
one Bash script for Red Hat Enterprise Linux 8 and 9, CentOS Stream, Rocky Linux and
AlmaLinux. It makes 127 checks from the CIS Benchmark in eleven modules, prints each
result with the section it comes from, and writes a log and an HTML report.

## Run it

```bash
git clone https://github.com/SiteQ8/HardHat.git
cd HardHat

sudo ./hardhat.sh --audit                       # report, change nothing
sudo ./hardhat.sh --dry-run                     # report, and mark what --fix would change
sudo ./hardhat.sh --fix --module ssh,accounts   # change these two modules
```

**Nothing changes until you write `--fix`.** With no mode the script reports only. Read it
before you run it as root, and try `--fix` on a test machine first.

| Option | What it does |
| --- | --- |
| `--audit` | Reports only. This is what runs when you name no mode |
| `--dry-run` | Reports, and says after each finding whether `--fix` would change it |
| `--fix` | Reports and changes what can be changed |
| `--module LIST` | Runs only these modules, separated by commas |
| `--profile NAME` | A label for the report: `level1`, `level2` or `stig`. The checks stay the same |
| `--version`, `--help` | |

The log and the report go to `/var/log/hardhat`, where root alone can read them:

```
6. SSH server, CIS 1.6 and 5.1
  [FAIL] CIS 5.1.20: SSH PermitRootLogin = 'yes' (expected: no)
  [PASS] CIS 5.1.22: SSH UsePAM = yes
  [PASS] CIS 5.1.1: sshd_config permissions: 600
  [PASS] CIS 1.6.1: SSH ciphers and MACs: set by the crypto policy DEFAULT

Summary
  Passed    82
  Failed    34
  Warnings  12
  Skipped   1
  Results   129, of which 63% passed
```

This comes from the invented server in [tests/run.sh](tests/run.sh), and the whole of it
is in [docs/sample.txt](docs/sample.txt). The 127 checks give 129 results there, because two
login banners name the operating system and each of them adds a warning.

## What it checks

| Module | Checks | What it looks at |
| --- | --- | --- |
| `filesystem` | 19 | Unused filesystems and USB storage, `/tmp` and its mount options, separate partitions, the sticky bit |
| `packages` | 4 | GPG keys, `gpgcheck`, pending updates, AIDE |
| `boot` | 4 | Bootloader password and permissions, core dumps, address randomisation |
| `selinux` | 5 | Installed, not switched off at boot, policy, enforcing, unconfined services |
| `network` | 26 | 20 kernel settings, a running firewall, wireless, four rare protocols |
| `ssh` | 19 | 16 settings of sshd as they are in force, the permissions of `sshd_config`, and the crypto policy that sets the ciphers |
| `accounts` | 10 | Password age and hash, system accounts with a shell, UID 0, empty passwords, umask, `su` |
| `logging` | 5 | auditd, audit rules, rsyslog, permissions of the logs |
| `services` | 22 | 21 services a server seldom needs, and time synchronisation |
| `permissions` | 10 | The account files and their copies, world-writable files, files with no owner |
| `banners` | 3 | The login banners, with a warning for each one that names the system |

The section numbers are those of the CIS Red Hat Enterprise Linux 9 Benchmark, version 2.0.0.
They move from one edition to the next and are different for release 8, so match them with
the edition you are assessed against.

## What --fix changes

| Part | What it does | Think of this first |
| --- | --- | --- |
| Kernel modules | Blocks the unused filesystems, USB storage and rare protocols that are loaded | USB disks stop working. A virtual machine on Azure needs `udf`, so leave the `filesystem` module out there. `vfat` is left alone on a UEFI machine, because the boot partition needs it |
| Kernel settings | Sets them now and in `/etc/sysctl.d/99-hardhat.conf`, and turns core dumps off in `limits.conf` | IP forwarding goes off, and that cuts containers, routers and VPN gateways |
| Firewall | Starts firewalld when no firewall is running | Every port without a rule is closed from that moment. SSH stays open on port 22 and on no other |
| SSH | Writes the settings that differ at the top of `sshd_config`, where they win over the files of `sshd_config.d` | Root login and TCP forwarding go off. A stricter value stays as it is. Test with `sshd -t` and restart sshd yourself |
| Services | Stops, disables and masks those that are running | The list holds httpd, named, NFS, Samba and Dovecot. Leave the module out on a server that offers one |
| SELinux | Moves it from permissive to enforcing | Look for denials in the audit log before you do |
| Passwords | Sets the age limits in `login.defs` | They apply to accounts made afterwards |
| Packages and audit | Installs AIDE and auditd if they are missing, turns `gpgcheck` on, loads ten audit rules | Needs a working repository |
| Files and banners | Sets permissions, and writes a banner where there is none | Old permissions are not kept |

`sshd_config`, `login.defs`, `limits.conf`, `dnf.conf` and the SELinux file are copied to
`/var/backups/hardhat` before their first change. Services, permissions and kernel
settings have no copy.

## Limits

- The settings of sshd are those of the whole server. What a `Match` block changes for some
  users is not looked at.
- The ciphers and MACs of sshd come from the crypto policy of the system. HardHat reads the
  policy and leaves the change to you: `update-crypto-policies --set DEFAULT`.
- A module or a protocol passes when it is not loaded, which is not the same as blocked.
- A few checks have no fix: separate partitions, the bootloader password, accounts and
  the umask are for you to decide.
- A high score is not a certificate of compliance.

Use it only on systems you own or have written permission to test.

## Tests

`tests/run.sh` runs the whole script on an invented server made of files and stub
commands in a temporary folder. It needs no root and touches nothing else.

To add a check, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see
[SECURITY.md](SECURITY.md).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="docs/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

My textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), sets out the secure settings of a Linux server in these same eleven parts. When the benchmark changes a value, the script changes first, and the book after it if it names that setting.

HardHat is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
افحص خادم Red Hat على معيار CIS، وأصلح منه ما تختاره.

**[شرحها](https://siteq8.github.io/HardHat/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="docs/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) ترد الإعدادات الآمنة لخادم لينكس في هذه الأبواب الأحد عشر نفسها، وإذا غير المعيار قيمة تغيرت في الأداة أولا ثم في الكتاب إن كان قد ذكرها.

&rlm;HardHat من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT. See [LICENSE](LICENSE).
