#!/usr/bin/env bash
# HardHat: hardening checks for Red Hat Enterprise Linux 8 and 9 and the systems built from it.
# Reads the system against the CIS Benchmark, writes a report and, with --fix, closes what it can.
# The section numbers are those of the CIS Red Hat Enterprise Linux 9 Benchmark, version 2.0.0.
#
# Ali AlEnezi, https://github.com/SiteQ8/HardHat, MIT licence
#
# Only -u is set, on purpose. A check that finds nothing ends in an error, and the audit has to go on. With
# pipefail, "lsmod | grep -q" can fail although it found its line, because grep closes the pipe early.
set -u

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

VERSION="2.2.0"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="/var/log/hardhat"
LOG_FILE="${LOG_DIR}/hardhat-${STAMP}.log"
REPORT_FILE="${LOG_DIR}/hardhat-report-${STAMP}.html"
BACKUP_DIR="/var/backups/hardhat/${STAMP}"
PASS_COUNT=0; FAIL_COUNT=0; WARN_COUNT=0; SKIP_COUNT=0; TOTAL_COUNT=0
DRY_RUN=false
AUDIT_ONLY=true       # nothing is changed until --fix says so
PROFILE="level1"  # a label for the report: level1, level2 or stig
MODULES=()
RHEL_VERSION=""

banner() {
    echo -e "\n  ${BOLD}HardHat ${VERSION}${NC}, hardening checks for Red Hat Enterprise Linux\n"
}

# ---- what is printed also goes to the log
say() { echo -e "$*" | tee -a "$LOG_FILE" 2>/dev/null; }
log_pass() { PASS_COUNT=$((PASS_COUNT + 1)); TOTAL_COUNT=$((TOTAL_COUNT + 1)); say "  ${GREEN}[PASS]${NC} $*"; }
log_fail() { FAIL_COUNT=$((FAIL_COUNT + 1)); TOTAL_COUNT=$((TOTAL_COUNT + 1)); say "  ${RED}[FAIL]${NC} $*"; }
log_warn() { WARN_COUNT=$((WARN_COUNT + 1)); TOTAL_COUNT=$((TOTAL_COUNT + 1)); say "  ${YELLOW}[WARN]${NC} $*"; }
log_skip() { SKIP_COUNT=$((SKIP_COUNT + 1)); TOTAL_COUNT=$((TOTAL_COUNT + 1)); say "  ${DIM}[SKIP]${NC} $*"; }
log_info() { say "  ${CYAN}[INFO]${NC} $*"; }
log_section() { echo ""; say "${BLUE}${BOLD}$*${NC}"; }

# Bash keeps these lists in no order, and a report should read the same every time.
in_order() { printf '%s\n' "$@" | sort; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}HardHat has to run as root.${NC}"
        exit 1
    fi
}

detect_rhel() {
    if [[ -f /etc/redhat-release ]]; then
        RHEL_VERSION=$(rpm -E '%{rhel}' 2>/dev/null || echo "unknown")
        log_info "Release: ${RHEL_VERSION}"
    else
        echo -e "${RED}HardHat is for Red Hat Enterprise Linux, CentOS Stream, Rocky Linux and AlmaLinux.${NC}"
        exit 1
    fi
}

# Copies a file before its first change in this run. Later calls leave the copy alone.
backup_file() {
    local file="$1" copy
    copy="${BACKUP_DIR}/$(echo "$file" | tr '/' '_')"
    if [[ -f "$file" && ! -e "$copy" ]]; then
        mkdir -p "$BACKUP_DIR"
        cp -a "$file" "$copy" 2>/dev/null
    fi
}

# True when HardHat may change the system. A dry run says that there is a fix and leaves it.
apply_fix() {
    if $DRY_RUN; then
        log_info "      --fix would change this"
        return 1
    fi
    ! $AUDIT_ONLY
}

# ---- 1. Filesystem configuration, CIS 1.1
mod_filesystem() {
    log_section "1. Filesystem, CIS 1.1"

    # 1.1.1: filesystems that are not used, in the order of the benchmark. vfat has no number of its own there
    local unused_fs=("cramfs" "freevxfs" "hfs" "hfsplus" "jffs2" "squashfs" "udf" "usb-storage" "vfat")
    local fs id=0
    for fs in "${unused_fs[@]}"; do
        id=$((id + 1))
        # the EFI partition is vfat, so blocking it would stop a UEFI machine from booting
        if [[ "$fs" == "vfat" && -d /sys/firmware/efi ]]; then
            log_skip "CIS 1.1.1.${id}: Filesystem 'vfat' is needed by the EFI partition"
            continue
        fi
        # the kernel lists usb-storage as usb_storage
        if lsmod | grep -q "^${fs//-/_} " 2>/dev/null; then
            log_fail "CIS 1.1.1.${id}: Filesystem '${fs}' is loaded"
            if apply_fix; then
                backup_file "/etc/modprobe.d/hardhat.conf"
                echo "install ${fs} /bin/true" >> /etc/modprobe.d/hardhat.conf
                echo "blacklist ${fs}" >> /etc/modprobe.d/hardhat.conf
                rmmod "$fs" 2>/dev/null || true
                log_info "Disabled and blacklisted ${fs}"
            fi
        else
            log_pass "CIS 1.1.1.${id}: Filesystem '${fs}' is not loaded"
        fi
    done

    # 1.1.2.1: /tmp and its mount options
    if findmnt -n /tmp &>/dev/null; then
        log_pass "CIS 1.1.2.1.1: /tmp is a separate partition"
    else
        log_fail "CIS 1.1.2.1.1: /tmp is not a separate partition"
    fi
    if findmnt -n /tmp 2>/dev/null | grep -q "nodev"; then
        log_pass "CIS 1.1.2.1.2: /tmp has nodev option"
    else
        log_fail "CIS 1.1.2.1.2: /tmp missing nodev option"
    fi
    if findmnt -n /tmp 2>/dev/null | grep -q "nosuid"; then
        log_pass "CIS 1.1.2.1.3: /tmp has nosuid option"
    else
        log_fail "CIS 1.1.2.1.3: /tmp missing nosuid option"
    fi
    if findmnt -n /tmp 2>/dev/null | grep -q "noexec"; then
        log_pass "CIS 1.1.2.1.4: /tmp has noexec option"
    else
        log_fail "CIS 1.1.2.1.4: /tmp missing noexec option"
    fi

    # 1.1.2.3 to 1.1.2.7: partitions of their own, in the order of the benchmark
    local part
    id=2
    for part in /home /var /var/tmp /var/log /var/log/audit; do
        id=$((id + 1))
        if findmnt -n "$part" &>/dev/null; then
            log_pass "CIS 1.1.2.${id}.1: ${part} is a separate partition"
        else
            log_warn "CIS 1.1.2.${id}.1: ${part} is not a separate partition"
        fi
    done

    # 7.1.11: sticky bit on world-writable directories
    local sticky_issues
    sticky_issues=$(df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null | head -5)
    if [[ -z "$sticky_issues" ]]; then
        log_pass "CIS 7.1.11: Sticky bit set on all world-writable dirs"
    else
        log_fail "CIS 7.1.11: World-writable dirs without sticky bit found"
        if apply_fix; then
            df --local -P | awk '{if (NR!=1) print $6}' | xargs -I@ find @ -xdev -type d -perm -0002 ! -perm -1000 -exec chmod a+t {} + 2>/dev/null
            log_info "Applied sticky bit to world-writable directories"
        fi
    fi
}

# ---- 2. Software updates & package integrity, CIS 1.2 and 6.1
mod_packages() {
    log_section "2. Packages, CIS 1.2 and 6.1"

    # 1.2.1.1: GPG keys configured
    if rpm -q gpg-pubkey &>/dev/null; then
        log_pass "CIS 1.2.1.1: GPG keys are configured for package manager"
    else
        log_fail "CIS 1.2.1.1: No GPG keys configured"
    fi

    # 1.2.1.2: gpgcheck enabled
    if grep -q "^gpgcheck=1" /etc/yum.conf 2>/dev/null || grep -q "^gpgcheck=1" /etc/dnf/dnf.conf 2>/dev/null; then
        log_pass "CIS 1.2.1.2: gpgcheck is globally enabled"
    else
        log_fail "CIS 1.2.1.2: gpgcheck is not globally enabled"
        if apply_fix; then
            if [[ -f /etc/dnf/dnf.conf ]]; then
                backup_file /etc/dnf/dnf.conf
                sed -i 's/^gpgcheck=.*/gpgcheck=1/' /etc/dnf/dnf.conf
                grep -q "^gpgcheck" /etc/dnf/dnf.conf || echo "gpgcheck=1" >> /etc/dnf/dnf.conf
            fi
            log_info "Enabled gpgcheck in package manager"
        fi
    fi

    # 1.2.2.1: Check for available updates
    local updates_count
    updates_count=$(dnf check-update --quiet 2>/dev/null | grep -c "^[a-zA-Z]" || true)
    if [[ "$updates_count" -eq 0 ]]; then
        log_pass "CIS 1.2.2.1: System is up to date (no pending updates)"
    else
        log_warn "CIS 1.2.2.1: ${updates_count} package updates available"
    fi

    # 6.1.1: AIDE installed
    if rpm -q aide &>/dev/null; then
        log_pass "CIS 6.1.1: AIDE (file integrity) is installed"
    else
        log_fail "CIS 6.1.1: AIDE is not installed"
        if apply_fix; then
            # aide --init writes a new database, and aide --check reads the one without "new" in its name
            if dnf install -y aide &>/dev/null && aide --init &>/dev/null && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz 2>/dev/null; then
                log_info "Installed AIDE and made its first database"
            else
                log_info "AIDE could not be set up"
            fi
        fi
    fi
}

# ---- 3. Boot loader, core dumps and address randomisation, CIS 1.4 to 1.5
mod_boot() {
    log_section "3. Boot and processes, CIS 1.4 to 1.5"

    # 1.4.1: Bootloader password
    if grep -qs "^GRUB2_PASSWORD" /boot/grub2/user.cfg /boot/efi/EFI/*/user.cfg || grep -qs "^set superusers" /boot/grub2/grub.cfg; then
        log_pass "CIS 1.4.1: GRUB2 bootloader password is set"
    else
        log_fail "CIS 1.4.1: GRUB2 bootloader password is not set"
    fi

    # 1.4.2: Boot loader config permissions
    local grub_cfg="/boot/grub2/grub.cfg"
    if [[ -f "$grub_cfg" ]]; then
        local perms
        perms=$(stat -c "%a" "$grub_cfg" 2>/dev/null)
        if [[ "$perms" == "600" ]] || [[ "$perms" == "400" ]]; then
            log_pass "CIS 1.4.2: GRUB config permissions: ${perms}"
        else
            log_fail "CIS 1.4.2: GRUB config permissions too open: ${perms}"
            if apply_fix; then
                chmod 600 "$grub_cfg"
                chown root:root "$grub_cfg"
                log_info "Set GRUB config to 600 root:root"
            fi
        fi
    fi

    # core dumps restricted. The benchmark asks for it in coredump.conf (1.5.4), this is the limit of the session
    if grep -rqE '^\s*\*\s+hard\s+core\s+0' /etc/security/limits.conf /etc/security/limits.d/ 2>/dev/null; then
        log_pass "CIS 1.5.4: Core dumps are restricted"
    else
        log_fail "CIS 1.5.4: Core dumps are not restricted"
        if apply_fix; then
            backup_file /etc/security/limits.conf
            echo "* hard core 0" >> /etc/security/limits.conf
            log_info "Restricted core dumps in limits.conf"
        fi
    fi

    # 1.5.1: ASLR enabled
    local aslr
    aslr=$(sysctl -n kernel.randomize_va_space 2>/dev/null)
    if [[ "$aslr" == "2" ]]; then
        log_pass "CIS 1.5.1: ASLR is fully enabled (${aslr})"
    else
        log_fail "CIS 1.5.1: ASLR is not fully enabled (${aslr})"
        if apply_fix; then
            sysctl -w kernel.randomize_va_space=2 &>/dev/null
            echo "kernel.randomize_va_space = 2" >> /etc/sysctl.d/99-hardhat.conf
            log_info "Enabled ASLR"
        fi
    fi
}

# ---- 4. Mandatory access control (SELinux), CIS 1.3
mod_selinux() {
    log_section "4. SELinux, CIS 1.3"

    # 1.3.1.1: SELinux installed
    if rpm -q libselinux &>/dev/null; then
        log_pass "CIS 1.3.1.1: SELinux is installed"
    else
        log_fail "CIS 1.3.1.1: SELinux is not installed"
    fi

    # 1.3.1.2: SELinux not disabled in bootloader
    if ! grep -q "selinux=0" /proc/cmdline 2>/dev/null && ! grep -q "enforcing=0" /proc/cmdline 2>/dev/null; then
        log_pass "CIS 1.3.1.2: SELinux not disabled in bootloader"
    else
        log_fail "CIS 1.3.1.2: SELinux is disabled via bootloader"
    fi

    # 1.3.1.3: SELinux policy
    local policy
    policy=$(sestatus 2>/dev/null | grep "Loaded policy" | awk '{print $NF}')
    if [[ "$policy" == "targeted" ]] || [[ "$policy" == "mls" ]]; then
        log_pass "CIS 1.3.1.3: SELinux policy: ${policy}"
    else
        log_fail "CIS 1.3.1.3: SELinux policy not set to targeted/mls"
    fi

    # 1.3.1.5: SELinux mode
    local mode
    mode=$(getenforce 2>/dev/null)
    if [[ "$mode" == "Enforcing" ]]; then
        log_pass "CIS 1.3.1.5: SELinux mode: Enforcing"
    elif [[ "$mode" == "Permissive" ]]; then
        log_warn "CIS 1.3.1.5: SELinux mode: Permissive (should be Enforcing)"
        if apply_fix; then
            setenforce 1 2>/dev/null
            backup_file /etc/selinux/config
            sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
            log_info "Set SELinux to Enforcing"
        fi
    else
        log_fail "CIS 1.3.1.5: SELinux mode: ${mode} (Disabled)"
    fi

    # Unconfined services
    local unconfined
    # shellcheck disable=SC2009  # pgrep does not show the SELinux context
    unconfined=$(ps -eZ 2>/dev/null | grep -c "unconfined_service_t" || true)
    if [[ "$unconfined" -eq 0 ]]; then
        log_pass "CIS 1.3.1.6: No unconfined services running"
    else
        log_warn "CIS 1.3.1.6: ${unconfined} unconfined service(s) detected"
    fi
}

# ---- 5. Network configuration, CIS 3.1 to 3.3 and 4.1
mod_network() {
    log_section "5. Network, CIS 3.1 to 3.3 and 4.1"

    # Kernel network parameters
    local -A net_params=(
        ["net.ipv4.ip_forward"]="0"
        ["net.ipv4.conf.all.send_redirects"]="0"
        ["net.ipv4.conf.default.send_redirects"]="0"
        ["net.ipv4.conf.all.accept_source_route"]="0"
        ["net.ipv4.conf.default.accept_source_route"]="0"
        ["net.ipv4.conf.all.accept_redirects"]="0"
        ["net.ipv4.conf.default.accept_redirects"]="0"
        ["net.ipv4.conf.all.secure_redirects"]="0"
        ["net.ipv4.conf.default.secure_redirects"]="0"
        ["net.ipv4.conf.all.log_martians"]="1"
        ["net.ipv4.conf.default.log_martians"]="1"
        ["net.ipv4.icmp_echo_ignore_broadcasts"]="1"
        ["net.ipv4.icmp_ignore_bogus_error_responses"]="1"
        ["net.ipv4.conf.all.rp_filter"]="1"
        ["net.ipv4.conf.default.rp_filter"]="1"
        ["net.ipv4.tcp_syncookies"]="1"
        ["net.ipv6.conf.all.accept_ra"]="0"
        ["net.ipv6.conf.default.accept_ra"]="0"
        ["net.ipv6.conf.all.accept_redirects"]="0"
        ["net.ipv6.conf.default.accept_redirects"]="0"
    )

    local param expected actual id
    for param in $(in_order "${!net_params[@]}"); do
        expected="${net_params[$param]}"
        case "$param" in
            *ip_forward) id=1 ;;
            *send_redirects) id=2 ;;
            *bogus_error_responses) id=3 ;;
            *ignore_broadcasts) id=4 ;;
            *accept_redirects) id=5 ;;
            *secure_redirects) id=6 ;;
            *rp_filter) id=7 ;;
            *accept_source_route) id=8 ;;
            *log_martians) id=9 ;;
            *tcp_syncookies) id=10 ;;
            *accept_ra) id=11 ;;
        esac
        actual=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
        if [[ "$actual" == "$expected" ]]; then
            log_pass "CIS 3.3.${id}: ${param} = ${actual}"
        else
            log_fail "CIS 3.3.${id}: ${param} = ${actual} (expected: ${expected})"
            if apply_fix; then
                sysctl -w "${param}=${expected}" &>/dev/null
                echo "${param} = ${expected}" >> /etc/sysctl.d/99-hardhat.conf
            fi
        fi
    done

    # 4.1.2: one firewall
    if systemctl is-active firewalld &>/dev/null; then
        log_pass "CIS 4.1.2: firewalld is active"
    elif systemctl is-active nftables &>/dev/null; then
        log_pass "CIS 4.1.2: nftables is active"
    elif systemctl is-active iptables &>/dev/null; then
        log_pass "CIS 4.1.2: iptables is active"
    else
        log_fail "CIS 4.1.2: No firewall service is active"
        if apply_fix; then
            systemctl enable --now firewalld &>/dev/null
            log_info "Enabled and started firewalld"
        fi
    fi

    # Wireless
    if nmcli radio wifi 2>/dev/null | grep -q "disabled"; then
        log_pass "CIS 3.1.2: Wireless interfaces are disabled"
    else
        log_warn "CIS 3.1.2: Wireless interfaces may be enabled"
    fi

    # 3.2: uncommon network protocols, in the order of the benchmark
    local uncommon_protos=("dccp" "tipc" "rds" "sctp") proto
    id=0
    for proto in "${uncommon_protos[@]}"; do
        id=$((id + 1))
        if lsmod | grep -q "^${proto} " 2>/dev/null; then
            log_fail "CIS 3.2.${id}: Uncommon protocol '${proto}' is loaded"
            if apply_fix; then
                echo "install ${proto} /bin/true" >> /etc/modprobe.d/hardhat.conf
                echo "blacklist ${proto}" >> /etc/modprobe.d/hardhat.conf
            fi
        else
            log_pass "CIS 3.2.${id}: Protocol '${proto}' is not loaded"
        fi
    done
}

# ---- 6. SSH server hardening, CIS 1.6 and 5.1

# A setting of sshd as it is in force. sshd takes the first value it meets, and on release 9 it reads the files of
# sshd_config.d before the rest of sshd_config, so that file alone can say something else. sshd -T prints the outcome.
# Where it gives none, the lines of sshd_config above the first Match block answer.
sshd_value() {
    local found
    found=$(awk -v k="${1,,}" 'tolower($1) == k {print $2; exit}' <<< "$SSHD_IN_FORCE")
    [[ -n "$found" ]] || found=$(awk -v k="${1,,}" 'tolower($1) == "match" {exit} tolower($1) == k {print $2; exit}' "$2" 2>/dev/null)
    echo "$found"
}

# Writes a setting at the top of the file, where nothing that is read later can undo it and no Match block can take it
# for its own, and takes out the line that stood for the whole server before.
sshd_write() {
    local kept
    kept=$(awk -v k="${1,,}" 'tolower($1) == "match" {inside = 1} inside || tolower($1) != k' "$3")
    printf '%s %s\n%s\n' "$1" "$2" "$kept" > "$3"
}

# True when the value is the wanted one or a stricter one, so that --fix never loosens a server.
sshd_good() {
    local now="${2,,}" want="${3,,}" start rate full
    case "$1" in
        MaxAuthTries|MaxSessions|LoginGraceTime|ClientAliveInterval|ClientAliveCountMax)
            [[ "$now" =~ ^([0-9]+)m$ ]] && now=$((BASH_REMATCH[1] * 60))
            now="${now%s}"
            [[ "$now" =~ ^[0-9]+$ ]] && ((now > 0 && now <= want)) ;;
        MaxStartups)
            IFS=: read -r start rate full <<< "$now"
            [[ "$start$rate$full" =~ ^[0-9]+$ ]] && ((start <= 10 && ${rate:-100} >= 30 && ${full:-start} <= 60)) ;;
        LogLevel) [[ "$now" == "info" || "$now" == "verbose" ]] ;;
        Banner) [[ -n "$now" && "$now" != "none" ]] ;;
        *) [[ "$now" == "$want" ]] ;;
    esac
}

mod_ssh() {
    log_section "6. SSH server, CIS 1.6 and 5.1"

    local sshd_cfg="/etc/ssh/sshd_config"
    [[ -f "$sshd_cfg" ]] || { log_skip "sshd_config not found"; return; }

    if ! $AUDIT_ONLY && ! $DRY_RUN; then backup_file "$sshd_cfg"; fi
    SSHD_IN_FORCE=$(sshd -T 2>/dev/null)

    # name, value and number in section 5.1
    local -A ssh_params=(
        ["LogLevel"]="INFO 15"
        ["MaxAuthTries"]="4 16"
        ["IgnoreRhosts"]="yes 13"
        ["HostbasedAuthentication"]="no 12"
        ["PermitRootLogin"]="no 20"
        ["PermitEmptyPasswords"]="no 19"
        ["PermitUserEnvironment"]="no 21"
        ["ClientAliveInterval"]="300 9"
        ["ClientAliveCountMax"]="3 9"
        ["LoginGraceTime"]="60 14"
        ["MaxStartups"]="10:30:60 17"
        ["MaxSessions"]="10 18"
        ["Banner"]="/etc/issue.net 8"
        ["X11Forwarding"]="no 10"
        ["AllowTcpForwarding"]="no 10"
        ["UsePAM"]="yes 22"
    )

    local param expected id actual
    for param in $(in_order "${!ssh_params[@]}"); do
        read -r expected id <<< "${ssh_params[$param]}"
        actual=$(sshd_value "$param" "$sshd_cfg")
        if sshd_good "$param" "$actual" "$expected"; then
            log_pass "CIS 5.1.${id}: SSH ${param} = ${actual}"
        else
            log_fail "CIS 5.1.${id}: SSH ${param} = '${actual:-not set}' (expected: ${expected})"
            if apply_fix; then sshd_write "$param" "$expected" "$sshd_cfg"; fi
        fi
    done

    # 5.1.1: permissions of the configuration
    local sshd_perms
    sshd_perms=$(stat -c "%a" "$sshd_cfg" 2>/dev/null)
    if [[ "$sshd_perms" == "600" ]]; then
        log_pass "CIS 5.1.1: sshd_config permissions: ${sshd_perms}"
    else
        log_fail "CIS 5.1.1: sshd_config permissions: ${sshd_perms} (expected 600)"
        if apply_fix; then chmod 600 "$sshd_cfg"; fi
    fi

    # 1.6: the crypto policy of the system sets the ciphers and MACs of sshd, and wins over a line in sshd_config
    local policy
    policy=$(update-crypto-policies --show 2>/dev/null)
    if [[ -z "$policy" ]]; then
        log_warn "CIS 1.6.1: SSH ciphers and MACs: the crypto policy of the system could not be read"
    elif [[ "$policy" == LEGACY* ]]; then
        log_fail "CIS 1.6.1: SSH ciphers and MACs: the crypto policy is ${policy}, which allows weak ones"
    else
        log_pass "CIS 1.6.1: SSH ciphers and MACs: set by the crypto policy ${policy}"
    fi
    if grep -qsE '^\s*CRYPTO_POLICY\s*=' /etc/sysconfig/sshd; then
        log_warn "CIS 1.6.2: SSH leaves the crypto policy of the system, in /etc/sysconfig/sshd"
    else
        log_pass "CIS 1.6.2: SSH follows the crypto policy of the system"
    fi
}

# ---- 7. User accounts & authentication, CIS 5.2, 5.4 and 7.2
mod_accounts() {
    log_section "7. Accounts, CIS 5.2, 5.4 and 7.2"

    # 5.4.1: Password expiration
    local max_days min_days warn_days
    max_days=$(grep "^PASS_MAX_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
    min_days=$(grep "^PASS_MIN_DAYS" /etc/login.defs 2>/dev/null | awk '{print $2}')
    warn_days=$(grep "^PASS_WARN_AGE" /etc/login.defs 2>/dev/null | awk '{print $2}')

    if [[ "${max_days:-99999}" -le 365 ]]; then
        log_pass "CIS 5.4.1.1: PASS_MAX_DAYS: ${max_days}"
    else
        log_fail "CIS 5.4.1.1: PASS_MAX_DAYS: ${max_days:-not set} (should be 365 or less)"
        if apply_fix; then
            backup_file /etc/login.defs
            sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t365/' /etc/login.defs
        fi
    fi

    if [[ "${min_days:-0}" -ge 1 ]]; then
        log_pass "CIS 5.4.1.2: PASS_MIN_DAYS: ${min_days}"
    else
        log_fail "CIS 5.4.1.2: PASS_MIN_DAYS: ${min_days:-0} (should be 1 or more)"
        if apply_fix; then
            backup_file /etc/login.defs
            sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS\t1/' /etc/login.defs
        fi
    fi

    if [[ "${warn_days:-0}" -ge 7 ]]; then
        log_pass "CIS 5.4.1.3: PASS_WARN_AGE: ${warn_days}"
    else
        log_fail "CIS 5.4.1.3: PASS_WARN_AGE: ${warn_days:-0} (should be 7 or more)"
        if apply_fix; then
            backup_file /etc/login.defs
            sed -i 's/^PASS_WARN_AGE.*/PASS_WARN_AGE\t7/' /etc/login.defs
        fi
    fi

    # 5.4.2.7: system accounts without a shell. sync, shutdown and halt come with a command in its place
    local sys_accounts
    sys_accounts=$(awk -F: '($3 < 1000 && $1 !~ /^(root|sync|shutdown|halt)$/ && $7 != "/sbin/nologin" && $7 != "/bin/false" && $7 != "/usr/sbin/nologin") {print $1}' /etc/passwd 2>/dev/null | paste -sd ' ')
    if [[ -z "$sys_accounts" ]]; then
        log_pass "CIS 5.4.2.7: All system accounts have nologin shell"
    else
        log_fail "CIS 5.4.2.7: System accounts with login shell: ${sys_accounts}"
    fi

    # 5.4.2.2: group of root
    if [[ "$(grep "^root:" /etc/passwd | cut -d: -f4)" == "0" ]]; then
        log_pass "CIS 5.4.2.2: Default group for root is GID 0"
    else
        log_fail "CIS 5.4.2.2: Root default group is not GID 0"
    fi

    # 5.4.3.3: default umask of the users
    local umask_val
    umask_val=$(grep -hE "^\s*umask\s+[0-9]+" /etc/profile.d/*.sh /etc/bashrc /etc/profile 2>/dev/null | awk '{print $2}' | head -1)
    if [[ "$umask_val" =~ ^0?0[2367]7$ ]]; then
        log_pass "CIS 5.4.3.3: Default umask: ${umask_val}"
    else
        log_fail "CIS 5.4.3.3: Default umask: ${umask_val:-not set} (should be 027 or 077)"
    fi

    # 5.4.1.4: hash of new passwords
    local method
    method=$(awk '$1 == "ENCRYPT_METHOD" {print $2}' /etc/login.defs 2>/dev/null | tail -1)
    if [[ "${method^^}" == "SHA512" || "${method^^}" == "YESCRYPT" ]]; then
        log_pass "CIS 5.4.1.4: Hash of new passwords: ${method}"
    else
        log_warn "CIS 5.4.1.4: Hash of new passwords: ${method:-not set} (should be SHA512 or YESCRYPT)"
    fi

    # 5.2.7: su restricted
    if grep -qE '^\s*auth\s+(required|requisite)\s+pam_wheel\.so' /etc/pam.d/su 2>/dev/null; then
        log_pass "CIS 5.2.7: Access to su is restricted via pam_wheel"
    else
        log_warn "CIS 5.2.7: su access not restricted to wheel group"
    fi

    # UID 0 accounts
    local uid0
    uid0=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd)
    if [[ -z "$uid0" ]]; then
        log_pass "CIS 5.4.2.1: Only root has UID 0"
    else
        log_fail "CIS 5.4.2.1: Non-root accounts with UID 0: ${uid0}"
    fi

    # Empty passwords
    local empty_pw
    empty_pw=$(awk -F: '($2 == "" ) {print $1}' /etc/shadow 2>/dev/null)
    if [[ -z "$empty_pw" ]]; then
        log_pass "CIS 7.2.2: No accounts with empty passwords"
    else
        log_fail "CIS 7.2.2: Accounts with empty passwords: ${empty_pw}"
    fi
}

# ---- 8. Audit & logging, CIS 6.2 to 6.3
mod_logging() {
    log_section "8. Audit and logging, CIS 6.2 to 6.3"

    # 6.3.1.1: auditd installed
    if rpm -q audit &>/dev/null; then
        log_pass "CIS 6.3.1.1: auditd is installed"
    else
        log_fail "CIS 6.3.1.1: auditd is not installed"
        if apply_fix; then
            dnf install -y audit audit-libs &>/dev/null
        fi
    fi

    # 6.3.1.4: auditd enabled
    if systemctl is-enabled auditd &>/dev/null; then
        log_pass "CIS 6.3.1.4: auditd is enabled"
    else
        log_fail "CIS 6.3.1.4: auditd is not enabled"
        if apply_fix; then
            systemctl enable --now auditd &>/dev/null
        fi
    fi

    # 6.3.3: audit rules for key events
    local audit_rules=(
        "-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change"
        "-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale"
        "-w /etc/group -p wa -k identity"
        "-w /etc/passwd -p wa -k identity"
        "-w /etc/shadow -p wa -k identity"
        "-w /etc/sudoers -p wa -k scope"
        "-w /var/log/lastlog -p wa -k logins"
        "-w /var/run/faillock -p wa -k logins"
        "-w /etc/selinux/ -p wa -k MAC-policy"
        "-w /var/log/audit/ -p wa -k audit-logs"
    )

    if [[ -f /etc/audit/rules.d/hardhat.rules ]]; then
        log_pass "CIS 6.3.3: HardHat audit rules file exists"
    else
        log_warn "CIS 6.3.3: HardHat audit rules not yet deployed"
        if apply_fix; then
            printf '%s\n' "${audit_rules[@]}" > /etc/audit/rules.d/hardhat.rules
            augenrules --load &>/dev/null 2>&1
            log_info "Deployed HardHat audit rules"
        fi
    fi

    # 6.2.3: rsyslog installed and running
    if rpm -q rsyslog &>/dev/null && systemctl is-active rsyslog &>/dev/null; then
        log_pass "CIS 6.2.3: rsyslog is installed and active"
    else
        log_fail "CIS 6.2.3: rsyslog is not active"
    fi

    # 6.2.4.1: log file permissions
    local bad_perms
    bad_perms=$(find /var/log -type f -perm /037 2>/dev/null | wc -l)
    if [[ "$bad_perms" -eq 0 ]]; then
        log_pass "CIS 6.2.4.1: Log file permissions are appropriate"
    else
        log_warn "CIS 6.2.4.1: log files with loose permissions: ${bad_perms}"
    fi
}

# ---- 9. Services, CIS 2.1 and 2.3
mod_services() {
    log_section "9. Services, CIS 2.1 and 2.3"

    # name and number in section 2.1. The last four have none of their own in this edition
    local unnecessary_services=(
        "autofs .1" "avahi-daemon .2" "dhcpd .3" "named .4" "smb .6" "vsftpd .7"
        "dovecot .8" "nfs-server .9" "ypserv .10" "cups .11" "rpcbind .12" "snmpd .14"
        "telnet.socket .15" "tftp.socket .16" "squid .17" "httpd .18" "xinetd .19"
        "slapd" "rsh.socket" "rlogin.socket" "rexec.socket"
    )

    local entry svc id
    for entry in "${unnecessary_services[@]}"; do
        read -r svc id <<< "$entry"
        if systemctl is-active "$svc" &>/dev/null; then
            log_fail "CIS 2.1${id}: Service '${svc}' is running (should be disabled)"
            if apply_fix; then
                systemctl stop "$svc" &>/dev/null
                systemctl disable "$svc" &>/dev/null
                systemctl mask "$svc" &>/dev/null
                log_info "Stopped, disabled, and masked ${svc}"
            fi
        else
            log_pass "CIS 2.1${id}: Service '${svc}' is not running"
        fi
    done

    # NTP
    if systemctl is-active chronyd &>/dev/null || systemctl is-active ntpd &>/dev/null; then
        log_pass "CIS 2.3.1: Time synchronisation is active"
    else
        log_fail "CIS 2.3.1: No time synchronisation service active"
    fi
}

# ---- 10. File permissions & integrity, CIS 7.1
mod_permissions() {
    log_section "10. File permissions, CIS 7.1"

    local -A critical_files=(
        ["/etc/passwd"]="644 1"
        ["/etc/shadow"]="000 5"
        ["/etc/group"]="644 3"
        ["/etc/gshadow"]="000 7"
        ["/etc/passwd-"]="644 2"
        ["/etc/shadow-"]="000 6"
        ["/etc/group-"]="644 4"
        ["/etc/gshadow-"]="000 8"
    )

    local file expected id actual
    for file in $(in_order "${!critical_files[@]}"); do
        if [[ ! -f "$file" ]]; then
            log_skip "File ${file} not found"
            continue
        fi
        read -r expected id <<< "${critical_files[$file]}"
        actual=$(stat -c "%a" "$file" 2>/dev/null)
        # no bit beyond the expected ones. As plain numbers 622 would pass for less than 644
        if (((8#$actual & ~8#$expected) == 0)); then
            log_pass "CIS 7.1.${id}: ${file} permissions: ${actual}"
        else
            log_fail "CIS 7.1.${id}: ${file} permissions: ${actual} (expected: ${expected})"
            if apply_fix; then
                chmod "$expected" "$file"
                chown root:root "$file" 2>/dev/null
            fi
        fi
    done

    # World-writable files
    local ww_count
    ww_count=$(df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -type f -perm -0002 2>/dev/null | wc -l)
    if [[ "$ww_count" -eq 0 ]]; then
        log_pass "CIS 7.1.11: No world-writable files found"
    else
        log_warn "CIS 7.1.11: ${ww_count} world-writable file(s) found"
    fi

    # Unowned files
    local unowned
    unowned=$(df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -nouser 2>/dev/null | wc -l)
    if [[ "$unowned" -eq 0 ]]; then
        log_pass "CIS 7.1.12: No unowned files found"
    else
        log_warn "CIS 7.1.12: ${unowned} unowned file(s) found"
    fi

    # SUID/SGID audit
    local suid_count
    suid_count=$(df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | wc -l)
    log_info "Files with SUID or SGID: ${suid_count}, look for any you do not know"
}

# ---- 11. Login warning banners, CIS 1.7
mod_banners() {
    log_section "11. Login banners, CIS 1.7"

    local banner_text="Authorized users only. All activity may be monitored and reported."

    local file id=0
    for file in /etc/motd /etc/issue /etc/issue.net; do
        id=$((id + 1))
        if [[ -f "$file" ]] && [[ -s "$file" ]]; then
            log_pass "CIS 1.7.${id}: ${file} exists and is not empty"
        else
            log_fail "CIS 1.7.${id}: ${file} is missing or empty"
            if apply_fix; then
                echo "$banner_text" > "$file"
                chmod 644 "$file"
                chown root:root "$file"
                log_info "Created warning banner in ${file}"
            fi
        fi

        # Check for OS info leakage
        if grep -qEi "(\\\\v|\\\\r|\\\\m|\\\\s|centos|red.hat|rocky|alma)" "$file" 2>/dev/null; then
            log_warn "CIS 1.7.${id}: ${file} names the operating system"
        fi
    done
}

generate_report() {
    local score=0
    [[ $TOTAL_COUNT -gt 0 ]] && score=$((PASS_COUNT * 100 / TOTAL_COUNT))

    cat > "$REPORT_FILE" << HTMLEOF
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>HardHat report, $(hostname)</title>
<style>
body{max-width:960px;margin:0 auto;padding:40px 24px;background:#fff;color:#10161c;font:16px/1.6 system-ui,sans-serif}
h1{margin:0 0 4px;font-size:28px}h2{margin:36px 0 12px;font-size:19px}p{margin:0;color:#47535f}
dl{display:grid;grid-template-columns:repeat(6,1fr);margin:28px 0 0;border:1px solid #d7dde3}
dl div{padding:12px 16px;border-inline-end:1px solid #d7dde3}dl div:last-child{border:0}dt{color:#47535f;font-size:14px}dd{margin:0;font-size:24px;font-weight:600}
.f{color:#a8241b}.p{color:#1b6847}.w{color:#80580d}
pre{margin:0;padding:20px;border:1px solid #d7dde3;font:13px/1.7 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
@media (max-width:640px){body{padding:24px 16px}dl{grid-template-columns:repeat(3,1fr)}dl div{padding:10px 12px}dl div:nth-child(3){border-inline-end:0}dl div:nth-child(-n+3){border-bottom:1px solid #d7dde3}pre{padding:14px;font-size:12px}}
</style></head>
<body><h1>HardHat report</h1>
<p>$(hostname), release ${RHEL_VERSION}, profile ${PROFILE}, $(date)</p>
<dl><div><dt>Passed</dt><dd class="p">${PASS_COUNT}</dd></div><div><dt>Failed</dt><dd class="f">${FAIL_COUNT}</dd></div>
<div><dt>Warnings</dt><dd class="w">${WARN_COUNT}</dd></div><div><dt>Skipped</dt><dd>${SKIP_COUNT}</dd></div>
<div><dt>Results</dt><dd>${TOTAL_COUNT}</dd></div><div><dt>Passed, of all</dt><dd>${score}%</dd></div></dl>
<h2>Every result</h2><pre>$(sed 's/\x1b\[[0-9;]*m//g; s/&/\&amp;/g; s/</\&lt;/g' "$LOG_FILE" 2>/dev/null)</pre>
</body></html>
HTMLEOF
}

print_summary() {
    local score=0 colour="$RED"
    [[ $TOTAL_COUNT -gt 0 ]] && score=$((PASS_COUNT * 100 / TOTAL_COUNT))
    [[ $score -ge 60 ]] && colour="$YELLOW"
    [[ $score -ge 80 ]] && colour="$GREEN"

    echo ""
    echo -e "${BOLD}Summary${NC}"
    echo -e "  ${GREEN}Passed${NC}    ${PASS_COUNT}"
    echo -e "  ${RED}Failed${NC}    ${FAIL_COUNT}"
    echo -e "  ${YELLOW}Warnings${NC}  ${WARN_COUNT}"
    echo -e "  ${DIM}Skipped${NC}   ${SKIP_COUNT}"
    echo -e "  Results   ${TOTAL_COUNT}, of which ${colour}${BOLD}${score}%${NC} passed"
    echo ""
    echo "  Log     ${LOG_FILE}"
    echo "  Report  ${REPORT_FILE}"
    if [[ -d "$BACKUP_DIR" ]]; then echo "  Copies  ${BACKUP_DIR}"; fi
    echo ""
}

usage() {
    cat << 'USAGE'
Usage: hardhat.sh [options]

  --audit           report only, change nothing; this is what runs when no mode is given
  --dry-run         report, and say which findings --fix would change
  --fix             report and change what can be changed
  --module LIST     only these modules, separated by commas: filesystem, packages, boot, selinux,
                    network, ssh, accounts, logging, services, permissions, banners
  --profile NAME    a label for the report: level1, level2 or stig; the checks stay the same
  --version         print the version
  --help            print this help

Every run writes a log and an HTML report to /var/log/hardhat.

  sudo ./hardhat.sh --audit
  sudo ./hardhat.sh --dry-run --module ssh,network
USAGE
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --audit) AUDIT_ONLY=true; shift ;;
            --fix) AUDIT_ONLY=false; shift ;;
            --dry-run) DRY_RUN=true; shift ;;
            --profile) PROFILE="${2:?--profile needs a name}"; shift 2 ;;
            --module) IFS=',' read -ra MODULES <<< "${2:?--module needs a list}"; shift 2 ;;
            --report) shift ;;  # a report is written every time; kept for older command lines
            --version) echo "HardHat ${VERSION}"; exit 0 ;;
            --help|-h) usage; exit 0 ;;
            *) echo "Unknown option: $1"; usage; exit 1 ;;
        esac
    done
}

main() {
    parse_args "$@"
    banner
    check_root
    # The report lists the weak points of the server, so root alone may read it.
    mkdir -p "$LOG_DIR"; chmod 700 "$LOG_DIR"
    (umask 077; : > "$LOG_FILE"; : > "$REPORT_FILE")
    detect_rhel

    local mode="audit, nothing is changed"
    if ! $AUDIT_ONLY; then mode="audit and fix"; fi
    if $DRY_RUN; then mode="dry run, nothing is changed"; fi
    log_info "Mode: ${mode}"

    local all_modules=("filesystem" "packages" "boot" "selinux" "network" "ssh" "accounts" "logging" "services" "permissions" "banners")

    if [[ ${#MODULES[@]} -gt 0 ]]; then
        for mod in "${MODULES[@]}"; do
            case "$mod" in
                filesystem)  mod_filesystem ;;
                packages)    mod_packages ;;
                boot)        mod_boot ;;
                selinux)     mod_selinux ;;
                network)     mod_network ;;
                ssh)         mod_ssh ;;
                accounts)    mod_accounts ;;
                logging)     mod_logging ;;
                services)    mod_services ;;
                permissions) mod_permissions ;;
                banners)     mod_banners ;;
                *) log_warn "Unknown module: ${mod}" ;;
            esac
        done
    else
        for mod in "${all_modules[@]}"; do
            "mod_${mod}"
        done
    fi

    generate_report
    print_summary
}

main "$@"
