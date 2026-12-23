#!/usr/bin/env bash
# Runs HardHat from start to end on an invented server: a folder of files and stub commands.
# Nothing outside a temporary folder is read or changed, and it does not need root.
#
#   tests/run.sh            run the tests
#   tests/run.sh --sample   print the audit of the invented server, as the project page shows it
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
R="$T/root"; B="$T/bin"; mkdir -p "$B" "$R"/{etc,boot/grub2,var/log/audit,proc,sys/firmware/efi,srv}

# ---- the files of a fresh server
cd "$R/etc" && mkdir -p dnf ssh/sshd_config.d security/limits.d selinux pam.d audit/rules.d modprobe.d sysctl.d
echo "Red Hat Enterprise Linux release 9.4 (Plow)" > redhat-release
printf '[main]\ngpgcheck=1\n' > dnf/dnf.conf
printf 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nMaxAuthTries 6\nLoginGraceTime 30\nBanner none\nMatch User backup\n    X11Forwarding no\n    AllowTcpForwarding yes\n' > ssh/sshd_config; chmod 600 ssh/sshd_config
printf 'UsePAM yes\nX11Forwarding yes\n' > ssh/sshd_config.d/50-redhat.conf
printf '#*  soft  core  0\n' > security/limits.conf
printf 'SELINUX=permissive\nSELINUXTYPE=targeted\n' > selinux/config
printf '#auth  required  pam_wheel.so use_uid\n' > pam.d/su
printf 'PASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n' > login.defs
printf '    umask 002\n' > bashrc; printf '    umask 002\n' > profile
printf 'root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\nbackup:x:990:990::/srv:/bin/bash\n' > passwd
printf 'root:*:19000:0:99999:7:::\n' > shadow; printf 'root:x:0:\n' > group; printf 'root:::\n' > gshadow
for f in passwd shadow group gshadow; do cp $f $f-; done
chmod 644 passwd group passwd- group-; chmod 000 shadow gshadow shadow-; chmod 640 gshadow-
printf '\\S\nKernel \\r on an \\m\n' > issue; cp issue issue.net; : > motd
echo "root=/dev/sda2 ro" > "$R/proc/cmdline"; echo "menu" > "$R/boot/grub2/grub.cfg"; chmod 644 "$R/boot/grub2/grub.cfg"
echo log > "$R/var/log/messages"; chmod 644 "$R/var/log/messages"

# ---- the state the stub commands answer from
S="$T/state"; mkdir -p "$S/sysctl" "$S/active"
for p in ip_forward=0 conf.all.send_redirects=1 conf.default.send_redirects=1 conf.all.accept_source_route=0 conf.default.accept_source_route=0 \
         conf.all.accept_redirects=1 conf.default.accept_redirects=1 conf.all.secure_redirects=1 conf.default.secure_redirects=1 conf.all.log_martians=0 \
         conf.default.log_martians=0 icmp_echo_ignore_broadcasts=1 icmp_ignore_bogus_error_responses=1 conf.all.rp_filter=1 conf.default.rp_filter=1 tcp_syncookies=1; do
  echo "${p#*=}" > "$S/sysctl/net.ipv4.${p%%=*}"; done
for p in all.accept_ra=1 default.accept_ra=1 all.accept_redirects=1 default.accept_redirects=1; do echo "${p#*=}" > "$S/sysctl/net.ipv6.conf.${p%%=*}"; done
echo 2 > "$S/sysctl/kernel.randomize_va_space"; echo Permissive > "$S/enforce"
touch "$S"/active/{firewalld,chronyd,rsyslog,auditd,cups,avahi-daemon,rpcbind}
stub() { { echo '#!/usr/bin/env bash'; echo "S='$S'; R='$R'"; cat; } > "$B/$1"; chmod +x "$B/$1"; }
stub rpm <<'X'
[[ "$1" == -E ]] && { echo 9; exit; }
case "$2" in aide) [[ -e "$S/aide" ]];; *) true;; esac
X
stub dnf <<'X'
[[ "$1" == check-update ]] && { printf 'kernel.x86_64 5.14 baseos\nopenssl.x86_64 3.0 baseos\n'; exit 100; }
[[ "$1" == install ]] && touch "$S/$3"; true
X
stub sysctl <<'X'
[[ "$1" == -n ]] && exec cat "$S/sysctl/$2"
echo "${2#*=}" > "$S/sysctl/${2%%=*}"
X
stub systemctl <<'X'
n="${*: -1}"
case "$1" in is-active|is-enabled) [[ -e "$S/active/$n" ]];; enable) touch "$S/active/$n";; *) rm -f "$S/active/$n";; esac
X
stub lsmod <<'X'
printf 'Module Size Used by\nusb_storage 81920 0\nvfat 20480 1\nxfs 1949696 2\n'
X
stub findmnt <<'X'
case "$2" in /tmp) echo "/tmp tmpfs tmpfs rw,nosuid,nodev";; /home) echo "/home /dev/sda3 xfs rw";; *) exit 1;; esac
X
stub df <<'X'
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/sda2 1 1 1 1%% %s\n' "$R"
X
stub sshd <<'X'
# what sshd -T prints: the first value of each setting, with the files of sshd_config.d where the line Include stands,
# and the default of sshd for a setting that no file names
{ while read -r k v; do if [[ "$k" == Include ]]; then cat "$R"/etc/ssh/sshd_config.d/*.conf; else echo "$k $v"; fi; done < "$R/etc/ssh/sshd_config" |
    awk 'tolower($1) == "match" {exit} {print}'
  printf '%s\n' 'loglevel INFO' 'maxsessions 10' 'maxstartups 10:30:100' 'clientaliveinterval 0' 'clientalivecountmax 3' 'hostbasedauthentication no' \
    'ignorerhosts yes' 'permitemptypasswords no' 'permituserenvironment no' 'allowtcpforwarding yes'
} | awk 'NF && !seen[tolower($1)]++ {print tolower($1), $2}'
X
stub update-crypto-policies <<<'echo DEFAULT'
stub getenforce <<<'cat "$S/enforce"'
stub setenforce <<<'echo Enforcing > "$S/enforce"'
stub sestatus <<<'echo "Loaded policy name:             targeted"'
stub nmcli <<<'echo disabled'
stub hostname <<<'echo sample-server'
for c in ps rmmod aide augenrules chown; do stub "$c" <<<'true'; done

# ---- the tool itself, with its paths led into the folder
sed -E -e "s#(^|[^A-Za-z0-9_.])/(etc|boot|proc|sys|var/log|var/backups|var/run)/#\1$R/\2/#g" -e "s#(^|[^A-Za-z0-9_./])/var/log([^/a-z])#\1$R/var/log\2#g" -e 's/\$EUID -ne 0/0 -ne 0/' "$HERE/hardhat.sh" > "$T/hardhat.sh"
sed -i -E "s#for part in .*; do#for part in /home /var /var/tmp /var/log /var/log/audit; do#" "$T/hardhat.sh"
hardhat() { PATH="$B:$PATH" bash "$T/hardhat.sh" "$@" 2>&1 | sed -e "s#$R##g" -e 's/\x1b\[[0-9;]*m//g'; }
mark() { (cd "$R" && find etc boot -type f -exec stat -c '%n %a' {} + | sort; find etc boot -type f -exec cksum {} + | sort) 2>/dev/null | cksum; }
number() { sed -nE "s/^  $1 +([0-9]+).*/\1/p" <<< "$2"; }

if [[ "${1:-}" == --sample ]]; then hardhat --audit; exit; fi
failed=0; ok() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; failed=1; fi; }

before="$(mark)"; orig="$(cat "$R/etc/ssh/sshd_config")"
A="$(hardhat --audit)"
ok "the audit reaches the last module and the summary" '[[ "$A" == *"11. Login banners"* && "$A" == *Summary* ]]'
ok "it makes 127 checks, and warns of the two banners that name the system" '[[ "$(number Results "$A")" == 129 ]]'
ok "the results add up" '[[ $(( $(number Passed "$A") + $(number Failed "$A") + $(number Warnings "$A") + $(number Skipped "$A") )) == 129 ]]'
ok "no message comes from the shell itself" '! grep -qE "unbound|syntax|command not found|unknown option|hardhat.sh: line" <<< "$A"'
ok "the audit changes no file" '[[ "$(mark)" == "$before" ]]'
ok "the audit leaves no copies behind" '[[ ! -e "$R/var/backups/hardhat" ]]'
ok "the log and the report are for root alone" '[[ "$(find "$R/var/log/hardhat" -type f | wc -l)" -ge 2 && -z "$(find "$R/var/log/hardhat" -perm /077)" ]]'
N="$(hardhat)"
ok "with no mode it reports and changes no file" '[[ "$N" == *"audit, nothing is changed"* && "$(mark)" == "$before" ]]'
ok "usb-storage is seen although the kernel writes usb_storage" 'grep -q "FAIL. CIS 1.1.1.8: Filesystem .usb-storage. is loaded" <<< "$A"'
ok "vfat is left alone on a UEFI machine" 'grep -q "SKIP. CIS 1.1.1.9: Filesystem .vfat." <<< "$A"'
ok "a commented line in pam.d/su does not count" 'grep -q "WARN. CIS 5.2.7" <<< "$A"'
ok "the umask is read as a number" 'grep -q "Default umask: 002" <<< "$A"'

D="$(hardhat --dry-run)"
ok "the dry run says what --fix would change" '[[ $(grep -c -- "--fix would change this" <<< "$D") -gt 20 ]]'
ok "the dry run changes no file" '[[ "$(mark)" == "$before" ]]'

F="$(hardhat --fix)"; C="$(find "$R/var/backups/hardhat" -name '*sshd_config' | head -1)"
ok "the fix reaches the summary with no message from the shell" '[[ "$F" == *Summary* ]] && ! grep -qE "unbound|unknown option|hardhat.sh: line|sed:" <<< "$F"'
ok "the copy of sshd_config is the file as it was" '[[ -n "$C" && "$(cat "$C")" == "$orig" ]]'
ok "login.defs was copied before its first change" 'grep -q 99999 "$R"/var/backups/hardhat/*/*login.defs'
ok "root login over SSH is off" 'grep -q "^PermitRootLogin no$" "$R/etc/ssh/sshd_config"'
ok "a setting of sshd_config.d is seen, and the fix gets in front of it" 'grep -q "SSH X11Forwarding = .yes." <<< "$A" && [[ "$(PATH="$B:$PATH" sshd -T | grep x11forwarding)" == "x11forwarding no" ]]'
ok "a stricter value stays as it was" 'grep -q "^LoginGraceTime 30$" "$R/etc/ssh/sshd_config"'
ok "what stands in a Match block stays there" 'sed -n "/^Match/,\$p" "$R/etc/ssh/sshd_config" | grep -q "AllowTcpForwarding yes"'
ok "a value with slashes is written whole" 'grep -q "^Banner .*/etc/issue.net$" "$R/etc/ssh/sshd_config"'
ok "vfat is not blocked" '! grep -q vfat "$R/etc/modprobe.d/hardhat.conf"'

A2="$(hardhat --audit)"
ok "a second audit finds fewer failures ($(number Failed "$A") then $(number Failed "$A2"))" '[[ $(number Failed "$A2") -lt $(number Failed "$A") ]]'
O="$(hardhat --audit --module ssh)"
ok "one module can run alone" '[[ "$O" == *"6. SSH server"* && "$O" != *"5. Network"* && "$(number Results "$O")" == 19 ]]'
exit $failed
