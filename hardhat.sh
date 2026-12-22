#!/usr/bin/env bash
# HardHat: hardening checks for Red Hat Enterprise Linux 8 and 9 and the systems built from it.
# Reads the system against the CIS Benchmark, writes a report and, with --fix, closes what it can.
#
# Ali AlEnezi, https://github.com/SiteQ8/HardHat, MIT licence
#
# Only -u is set, on purpose. A check that finds nothing ends in an error, and the audit has to go on. With
# pipefail, "lsmod | grep -q" can fail although it found its line, because grep closes the pipe early.
set -u

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

VERSION="2.1.0"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="/var/log/hardhat"
LOG_FILE="${LOG_DIR}/hardhat-${STAMP}.log"
REPORT_FILE="${LOG_DIR}/hardhat-report-${STAMP}.html"
BACKUP_DIR="/var/backups/hardhat/${STAMP}"
PASS_COUNT=0; FAIL_COUNT=0; WARN_COUNT=0; SKIP_COUNT=0; TOTAL_COUNT=0
DRY_RUN=false
AUDIT_ONLY=false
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

    # 1.1.1: Disable unused filesystems
    local unused_fs=("cramfs" "freevxfs" "jffs2" "hfs" "hfsplus" "squashfs" "udf" "vfat" "usb-storage")
    for fs in "${unused_fs[@]}"; do
        # the EFI partition is vfat, so blocking it would stop a UEFI machine from booting
        if [[ "$fs" == "vfat" && -d /sys/firmware/efi ]]; then
            log_skip "CIS 1.1.1: Filesystem 'vfat' is needed by the EFI partition"
            continue
        fi
        # the kernel lists usb-storage as usb_storage
        if lsmod | grep -q "^${fs//-/_} " 2>/dev/null; then
            log_fail "CIS 1.1.1: Filesystem '${fs}' is loaded"
            if apply_fix; then
                backup_file "/etc/modprobe.d/hardhat.conf"
                echo "install ${fs} /bin/true" >> /etc/modprobe.d/hardhat.conf
                echo "blacklist ${fs}" >> /etc/modprobe.d/hardhat.conf
                rmmod "$fs" 2>/dev/null || true
                log_info "Disabled and blacklisted ${fs}"
            fi
        else
            log_pass "CIS 1.1.1: Filesystem '${fs}' is not loaded"
        fi
    done

    # 1.1.2: /tmp partition
    if findmnt -n /tmp &>/dev/null; then
        log_pass "CIS 1.1.2: /tmp is a separate partition"
    else
        log_fail "CIS 1.1.2: /tmp is not a separate partition"
    fi

    # 1.1.3-5: /tmp mount options
    if findmnt -n /tmp 2>/dev/null | grep -q "nodev"; then
        log_pass "CIS 1.1.3: /tmp has nodev option"
    else
        log_fail "CIS 1.1.3: /tmp missing nodev option"
    fi
    if findmnt -n /tmp 2>/dev/null | grep -q "nosuid"; then
        log_pass "CIS 1.1.4: /tmp has nosuid option"
    else
        log_fail "CIS 1.1.4: /tmp missing nosuid option"
    fi
    if findmnt -n /tmp 2>/dev/null | grep -q "noexec"; then
        log_pass "CIS 1.1.5: /tmp has noexec option"
    else
        log_fail "CIS 1.1.5: /tmp missing noexec option"
    fi

    # 1.1.6-8: /var, /var/tmp, /var/log partitions
    for part in /var /var/tmp /var/log /var/log/audit /home; do
        if findmnt -n "$part" &>/dev/null; then
            log_pass "CIS 1.1.x: ${part} is a separate partition"
        else
            log_warn "CIS 1.1.x: ${part} is not a separate partition"
        fi
    done

    # 1.1.21: Sticky bit on world-writable directories
    local sticky_issues
    sticky_issues=$(df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -type d \( -perm -0002 -a ! -perm -1000 \) 2>/dev/null | head -5)
    if [[ -z "$sticky_issues" ]]; then
        log_pass "CIS 1.1.21: Sticky bit set on all world-writable dirs"
    else
        log_fail "CIS 1.1.21: World-writable dirs without sticky bit found"
        if apply_fix; then
            df --local -P | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -type d -perm -0002 2>/dev/null | xargs chmod a+t 2>/dev/null
            log_info "Applied sticky bit to world-writable directories"
        fi
    fi
}

# ---- 2. Software updates & package integrity, CIS 1.2 to 1.3
mod_packages() {
    log_section "2. Packages, CIS 1.2 to 1.3"

    # 1.2.1: GPG keys configured
    if rpm -q gpg-pubkey &>/dev/null; then
        log_pass "CIS 1.2.1: GPG keys are configured for package manager"
    else
        log_fail "CIS 1.2.1: No GPG keys configured"
    fi

    # 1.2.2: gpgcheck enabled
    if grep -q "^gpgcheck=1" /etc/yum.conf 2>/dev/null || grep -q "^gpgcheck=1" /etc/dnf/dnf.conf 2>/dev/null; then
        log_pass "CIS 1.2.2: gpgcheck is globally enabled"
    else
        log_fail "CIS 1.2.2: gpgcheck is not globally enabled"
        if apply_fix; then
            if [[ -f /etc/dnf/dnf.conf ]]; then
                backup_file /etc/dnf/dnf.conf
                sed -i 's/^gpgcheck=.*/gpgcheck=1/' /etc/dnf/dnf.conf
                grep -q "^gpgcheck" /etc/dnf/dnf.conf || echo "gpgcheck=1" >> /etc/dnf/dnf.conf
            fi
            log_info "Enabled gpgcheck in package manager"
        fi
    fi

    # 1.2.3: Check for available updates
    local updates_count
    updates_count=$(dnf check-update --quiet 2>/dev/null | grep -c "^[a-zA-Z]" || true)
    if [[ "$updates_count" -eq 0 ]]; then
        log_pass "CIS 1.2.3: System is up to date (no pending updates)"
    else
        log_warn "CIS 1.2.3: ${updates_count} package updates available"
    fi

    # 1.3.1: AIDE installed
    if rpm -q aide &>/dev/null; then
        log_pass "CIS 1.3.1: AIDE (file integrity) is installed"
    else
        log_fail "CIS 1.3.1: AIDE is not installed"
        if apply_fix; then
            dnf install -y aide &>/dev/null && aide --init &>/dev/null
            log_info "Installed and initialized AIDE"
        fi
    fi
}

# ---- 3. Boot settings & secure boot, CIS 1.4 to 1.5
mod_boot() {
    log_section "3. Boot and processes, CIS 1.4 to 1.5"

    # 1.4.1: Bootloader password
    if grep -q "^GRUB2_PASSWORD" /boot/grub2/user.cfg 2>/dev/null || grep -q "^set superusers" /boot/grub2/grub.cfg 2>/dev/null; then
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

    # 1.5.1: core dumps restricted
    if grep -rqE '^\s*\*\s+hard\s+core\s+0' /etc/security/limits.conf /etc/security/limits.d/ 2>/dev/null; then
        log_pass "CIS 1.5.1: Core dumps are restricted"
    else
        log_fail "CIS 1.5.1: Core dumps are not restricted"
        if apply_fix; then
            backup_file /etc/security/limits.conf
            echo "* hard core 0" >> /etc/security/limits.conf
            log_info "Restricted core dumps in limits.conf"
        fi
    fi

    # 1.5.3: ASLR enabled
    local aslr
    aslr=$(sysctl -n kernel.randomize_va_space 2>/dev/null)
    if [[ "$aslr" == "2" ]]; then
        log_pass "CIS 1.5.3: ASLR is fully enabled (${aslr})"
    else
        log_fail "CIS 1.5.3: ASLR is not fully enabled (${aslr})"
        if apply_fix; then
            sysctl -w kernel.randomize_va_space=2 &>/dev/null
            echo "kernel.randomize_va_space = 2" >> /etc/sysctl.d/99-hardhat.conf
            log_info "Enabled ASLR"
        fi
    fi
}

# ---- 4. Mandatory access control (SELinux), CIS 1.6
mod_selinux() {
    log_section "4. SELinux, CIS 1.6"

    # 1.6.1.1: SELinux installed
    if rpm -q libselinux &>/dev/null; then
        log_pass "CIS 1.6.1.1: SELinux is installed"
    else
        log_fail "CIS 1.6.1.1: SELinux is not installed"
    fi

    # 1.6.1.2: SELinux not disabled in bootloader
    if ! grep -q "selinux=0" /proc/cmdline 2>/dev/null && ! grep -q "enforcing=0" /proc/cmdline 2>/dev/null; then
        log_pass "CIS 1.6.1.2: SELinux not disabled in bootloader"
    else
        log_fail "CIS 1.6.1.2: SELinux is disabled via bootloader"
    fi

    # 1.6.1.3: SELinux policy
    local policy
    policy=$(sestatus 2>/dev/null | grep "Loaded policy" | awk '{print $NF}')
    if [[ "$policy" == "targeted" ]] || [[ "$policy" == "mls" ]]; then
        log_pass "CIS 1.6.1.3: SELinux policy: ${policy}"
    else
        log_fail "CIS 1.6.1.3: SELinux policy not set to targeted/mls"
    fi

    # 1.6.1.4: SELinux mode
    local mode
    mode=$(getenforce 2>/dev/null)
    if [[ "$mode" == "Enforcing" ]]; then
        log_pass "CIS 1.6.1.4: SELinux mode: Enforcing"
    elif [[ "$mode" == "Permissive" ]]; then
        log_warn "CIS 1.6.1.4: SELinux mode: Permissive (should be Enforcing)"
        if apply_fix; then
            setenforce 1 2>/dev/null
            backup_file /etc/selinux/config
            sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
            log_info "Set SELinux to Enforcing"
        fi
    else
        log_fail "CIS 1.6.1.4: SELinux mode: ${mode} (Disabled)"
    fi

    # Unconfined services
    local unconfined
    unconfined=$(ps -eZ 2>/dev/null | grep -c "unconfined_service_t" || true)
    if [[ "$unconfined" -eq 0 ]]; then
        log_pass "CIS 1.6.1.6: No unconfined services running"
    else
        log_warn "CIS 1.6.1.6: ${unconfined} unconfined service(s) detected"
    fi
}

# ---- 5. Network configuration, CIS 3.1 to 3.5
mod_network() {
    log_section "5. Network, CIS 3.1 to 3.5"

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

    for param in $(in_order "${!net_params[@]}"); do
        local expected="${net_params[$param]}"
        local actual
        actual=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
        if [[ "$actual" == "$expected" ]]; then
            log_pass "CIS 3.x: ${param} = ${actual}"
        else
            log_fail "CIS 3.x: ${param} = ${actual} (expected: ${expected})"
            if apply_fix; then
                sysctl -w "${param}=${expected}" &>/dev/null
                echo "${param} = ${expected}" >> /etc/sysctl.d/99-hardhat.conf
            fi
        fi
    done

    # 3.4: Firewall
    if systemctl is-active firewalld &>/dev/null; then
        log_pass "CIS 3.4.1: firewalld is active"
    elif systemctl is-active nftables &>/dev/null; then
        log_pass "CIS 3.4.1: nftables is active"
    elif systemctl is-active iptables &>/dev/null; then
        log_pass "CIS 3.4.1: iptables is active"
    else
        log_fail "CIS 3.4.1: No firewall service is active"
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

    # Uncommon network protocols
    local uncommon_protos=("dccp" "sctp" "rds" "tipc")
    for proto in "${uncommon_protos[@]}"; do
        if lsmod | grep -q "^${proto} " 2>/dev/null; then
            log_fail "CIS 3.5.x: Uncommon protocol '${proto}' is loaded"
            if apply_fix; then
                echo "install ${proto} /bin/true" >> /etc/modprobe.d/hardhat.conf
                echo "blacklist ${proto}" >> /etc/modprobe.d/hardhat.conf
            fi
        else
            log_pass "CIS 3.5.x: Protocol '${proto}' is not loaded"
        fi
    done
}

# ---- 6. SSH server hardening, CIS 5.2
mod_ssh() {
    log_section "6. SSH server, CIS 5.2"

    local sshd_cfg="/etc/ssh/sshd_config"
    [[ -f "$sshd_cfg" ]] || { log_skip "sshd_config not found"; return; }

    if ! $AUDIT_ONLY && ! $DRY_RUN; then backup_file "$sshd_cfg"; fi

    # SSH checks
    local -A ssh_params=(
        ["LogLevel"]="INFO"
        ["MaxAuthTries"]="4"
        ["IgnoreRhosts"]="yes"
        ["HostbasedAuthentication"]="no"
        ["PermitRootLogin"]="no"
        ["PermitEmptyPasswords"]="no"
        ["PermitUserEnvironment"]="no"
        ["ClientAliveInterval"]="300"
        ["ClientAliveCountMax"]="3"
        ["LoginGraceTime"]="60"
        ["MaxStartups"]="10:30:60"
        ["MaxSessions"]="10"
        ["Banner"]="/etc/issue.net"
        ["X11Forwarding"]="no"
        ["AllowTcpForwarding"]="no"
        ["UsePAM"]="yes"
    )

    for param in $(in_order "${!ssh_params[@]}"); do
        local expected="${ssh_params[$param]}"
        local actual
        actual=$(grep -i "^${param}" "$sshd_cfg" 2>/dev/null | awk '{print $2}' | head -1)
        if [[ "${actual,,}" == "${expected,,}" ]]; then
            log_pass "CIS 5.2.x: SSH ${param} = ${actual}"
        else
            log_fail "CIS 5.2.x: SSH ${param} = '${actual:-not set}' (expected: ${expected})"
            if apply_fix; then
                if grep -qi "^${param}" "$sshd_cfg"; then
                    sed -i "s|^${param}.*|${param} ${expected}|I" "$sshd_cfg"
                else
                    echo "${param} ${expected}" >> "$sshd_cfg"
                fi
            fi
        fi
    done

    # SSH key permissions
    if [[ -f "$sshd_cfg" ]]; then
        local sshd_perms
        sshd_perms=$(stat -c "%a" "$sshd_cfg" 2>/dev/null)
        if [[ "$sshd_perms" == "600" ]]; then
            log_pass "CIS 5.2.1: sshd_config permissions: ${sshd_perms}"
        else
            log_fail "CIS 5.2.1: sshd_config permissions: ${sshd_perms} (expected 600)"
            if apply_fix; then chmod 600 "$sshd_cfg"; fi
        fi
    fi

    # Approved ciphers (CIS 5.2.13)
    local strong_ciphers="aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr"
    if grep -qi "^Ciphers" "$sshd_cfg" 2>/dev/null; then
        log_pass "CIS 5.2.13: SSH Ciphers are configured"
    else
        log_warn "CIS 5.2.13: SSH Ciphers not explicitly configured"
        if apply_fix; then
            echo "Ciphers ${strong_ciphers}" >> "$sshd_cfg"
            log_info "Set strong SSH ciphers"
        fi
    fi

    # Approved MACs (CIS 5.2.14)
    local strong_macs="hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
    if grep -qi "^MACs" "$sshd_cfg" 2>/dev/null; then
        log_pass "CIS 5.2.14: SSH MACs are configured"
    else
        log_warn "CIS 5.2.14: SSH MACs not explicitly configured"
        if apply_fix; then
            echo "MACs ${strong_macs}" >> "$sshd_cfg"
        fi
    fi
}

# ---- 7. User accounts & authentication, CIS 5.3 to 5.6
mod_accounts() {
    log_section "7. Accounts, CIS 5.3 to 5.6"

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

    # 5.4.2: System accounts secured
    local sys_accounts
    sys_accounts=$(awk -F: '($3 < 1000 && $1 != "root" && $7 != "/sbin/nologin" && $7 != "/bin/false" && $7 != "/usr/sbin/nologin") {print $1}' /etc/passwd 2>/dev/null)
    if [[ -z "$sys_accounts" ]]; then
        log_pass "CIS 5.4.2: All system accounts have nologin shell"
    else
        log_fail "CIS 5.4.2: System accounts with login shell: ${sys_accounts}"
    fi

    # 5.4.3: Default group for root
    if [[ "$(grep "^root:" /etc/passwd | cut -d: -f4)" == "0" ]]; then
        log_pass "CIS 5.4.3: Default group for root is GID 0"
    else
        log_fail "CIS 5.4.3: Root default group is not GID 0"
    fi

    # 5.4.4: Default user umask
    local umask_val
    umask_val=$(grep -hE "^\s*umask\s+[0-9]+" /etc/bashrc /etc/profile 2>/dev/null | awk '{print $2}' | head -1)
    if [[ "$umask_val" == "027" ]] || [[ "$umask_val" == "077" ]]; then
        log_pass "CIS 5.4.4: Default umask: ${umask_val}"
    else
        log_fail "CIS 5.4.4: Default umask: ${umask_val:-not set} (should be 027 or 077)"
    fi

    # 5.5.2: Root login restricted to console
    if [[ -f /etc/securetty ]]; then
        log_pass "CIS 5.5.2: /etc/securetty exists (root console restricted)"
    else
        log_warn "CIS 5.5.2: /etc/securetty not found"
    fi

    # 5.6: su restricted
    if grep -qE '^\s*auth\s+(required|requisite)\s+pam_wheel\.so' /etc/pam.d/su 2>/dev/null; then
        log_pass "CIS 5.6: Access to su is restricted via pam_wheel"
    else
        log_warn "CIS 5.6: su access not restricted to wheel group"
    fi

    # UID 0 accounts
    local uid0
    uid0=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd)
    if [[ -z "$uid0" ]]; then
        log_pass "NIST: Only root has UID 0"
    else
        log_fail "NIST: Non-root accounts with UID 0: ${uid0}"
    fi

    # Empty passwords
    local empty_pw
    empty_pw=$(awk -F: '($2 == "" ) {print $1}' /etc/shadow 2>/dev/null)
    if [[ -z "$empty_pw" ]]; then
        log_pass "NIST: No accounts with empty passwords"
    else
        log_fail "NIST: Accounts with empty passwords: ${empty_pw}"
    fi
}

# ---- 8. Audit & logging, CIS 4.1 to 4.2
mod_logging() {
    log_section "8. Audit and logging, CIS 4.1 to 4.2"

    # 4.1.1.1: auditd installed
    if rpm -q audit &>/dev/null; then
        log_pass "CIS 4.1.1.1: auditd is installed"
    else
        log_fail "CIS 4.1.1.1: auditd is not installed"
        if apply_fix; then
            dnf install -y audit audit-libs &>/dev/null
        fi
    fi

    # 4.1.1.2: auditd enabled
    if systemctl is-enabled auditd &>/dev/null; then
        log_pass "CIS 4.1.1.2: auditd is enabled"
    else
        log_fail "CIS 4.1.1.2: auditd is not enabled"
        if apply_fix; then
            systemctl enable --now auditd &>/dev/null
        fi
    fi

    # 4.1.3: Audit rules for key events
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
        log_pass "CIS 4.1.3+: HardHat audit rules file exists"
    else
        log_warn "CIS 4.1.3+: HardHat audit rules not yet deployed"
        if apply_fix; then
            printf '%s\n' "${audit_rules[@]}" > /etc/audit/rules.d/hardhat.rules
            augenrules --load &>/dev/null 2>&1
            log_info "Deployed HardHat audit rules"
        fi
    fi

    # 4.2.1: rsyslog installed and running
    if rpm -q rsyslog &>/dev/null && systemctl is-active rsyslog &>/dev/null; then
        log_pass "CIS 4.2.1: rsyslog is installed and active"
    else
        log_fail "CIS 4.2.1: rsyslog is not active"
    fi

    # 4.2.1.4: Log file permissions
    local bad_perms
    bad_perms=$(find /var/log -type f -perm /037 2>/dev/null | wc -l)
    if [[ "$bad_perms" -eq 0 ]]; then
        log_pass "CIS 4.2.1.4: Log file permissions are appropriate"
    else
        log_warn "CIS 4.2.1.4: ${bad_perms} log files with loose permissions"
    fi
}

# ---- 9. Services, CIS 2.1 to 2.2
mod_services() {
    log_section "9. Services, CIS 2.1 to 2.2"

    local unnecessary_services=(
        "autofs" "avahi-daemon" "cups" "dhcpd" "dovecot" "httpd"
        "named" "nfs-server" "rpcbind" "slapd" "smb" "squid"
        "snmpd" "vsftpd" "xinetd" "ypserv" "telnet.socket"
        "rsh.socket" "rlogin.socket" "rexec.socket" "tftp.socket"
    )

    for svc in "${unnecessary_services[@]}"; do
        if systemctl is-active "$svc" &>/dev/null; then
            log_fail "CIS 2.x: Service '${svc}' is running (should be disabled)"
            if apply_fix; then
                systemctl stop "$svc" &>/dev/null
                systemctl disable "$svc" &>/dev/null
                systemctl mask "$svc" &>/dev/null
                log_info "Stopped, disabled, and masked ${svc}"
            fi
        else
            log_pass "CIS 2.x: Service '${svc}' is not running"
        fi
    done

    # NTP
    if systemctl is-active chronyd &>/dev/null || systemctl is-active ntpd &>/dev/null; then
        log_pass "CIS 2.2.1.1: Time synchronization is active"
    else
        log_fail "CIS 2.2.1.1: No time synchronization service active"
    fi
}

# ---- 10. File permissions & integrity, CIS 6.1 to 6.2
mod_permissions() {
    log_section "10. File permissions, CIS 6.1 to 6.2"

    local -A critical_files=(
        ["/etc/passwd"]="644"
        ["/etc/shadow"]="000"
        ["/etc/group"]="644"
        ["/etc/gshadow"]="000"
        ["/etc/passwd-"]="644"
        ["/etc/shadow-"]="000"
        ["/etc/group-"]="644"
        ["/etc/gshadow-"]="000"
    )

    for file in $(in_order "${!critical_files[@]}"); do
        if [[ ! -f "$file" ]]; then
            log_skip "File ${file} not found"
            continue
        fi
        local expected="${critical_files[$file]}"
        local actual
        actual=$(stat -c "%a" "$file" 2>/dev/null)
        if [[ "$actual" == "$expected" ]] || [[ "$actual" -le "$expected" ]]; then
            log_pass "CIS 6.1.x: ${file} permissions: ${actual}"
        else
            log_fail "CIS 6.1.x: ${file} permissions: ${actual} (expected: ${expected})"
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
        log_pass "CIS 6.1.10: No world-writable files found"
    else
        log_warn "CIS 6.1.10: ${ww_count} world-writable file(s) found"
    fi

    # Unowned files
    local unowned
    unowned=$(df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | xargs -I{} find {} -xdev -nouser 2>/dev/null | wc -l)
    if [[ "$unowned" -eq 0 ]]; then
        log_pass "CIS 6.1.11: No unowned files found"
    else
        log_warn "CIS 6.1.11: ${unowned} unowned file(s) found"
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

    for file in /etc/motd /etc/issue /etc/issue.net; do
        if [[ -f "$file" ]] && [[ -s "$file" ]]; then
            log_pass "CIS 1.7.x: ${file} exists and is not empty"
        else
            log_fail "CIS 1.7.x: ${file} is missing or empty"
            if apply_fix; then
                echo "$banner_text" > "$file"
                chmod 644 "$file"
                chown root:root "$file"
                log_info "Created warning banner in ${file}"
            fi
        fi

        # Check for OS info leakage
        if grep -qEi "(\\\\v|\\\\r|\\\\m|\\\\s|centos|red.hat|rocky|alma)" "$file" 2>/dev/null; then
            log_warn "CIS 1.7.x: ${file} names the operating system"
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
body{max-width:960px;margin:0 auto;padding:40px 24px;background:#fff;color:#231616;font:16px/1.6 system-ui,sans-serif}
h1{margin:0 0 4px;font-size:28px}h2{margin:36px 0 12px;font-size:19px}p{margin:0;color:#6b5a58}
dl{display:grid;grid-template-columns:repeat(6,1fr);margin:28px 0 0;border:1px solid #ddd2cf}
dl div{padding:12px 16px;border-inline-end:1px solid #ddd2cf}dl div:last-child{border:0}dt{color:#6b5a58;font-size:14px}dd{margin:0;font-size:24px;font-weight:600}
.f{color:#a51d1d}.p{color:#1f6b3a}.w{color:#8a5a00}
pre{margin:0;padding:20px;border:1px solid #ddd2cf;font:13px/1.7 ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
</style></head>
<body><h1>HardHat report</h1>
<p>$(hostname), release ${RHEL_VERSION}, profile ${PROFILE}, $(date)</p>
<dl><div><dt>Passed</dt><dd class="p">${PASS_COUNT}</dd></div><div><dt>Failed</dt><dd class="f">${FAIL_COUNT}</dd></div>
<div><dt>Warnings</dt><dd class="w">${WARN_COUNT}</dd></div><div><dt>Skipped</dt><dd>${SKIP_COUNT}</dd></div>
<div><dt>Checks</dt><dd>${TOTAL_COUNT}</dd></div><div><dt>Passed, of all</dt><dd>${score}%</dd></div></dl>
<h2>Every check</h2><pre>$(sed 's/\x1b\[[0-9;]*m//g; s/&/\&amp;/g; s/</\&lt;/g' "$LOG_FILE" 2>/dev/null)</pre>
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
    echo -e "  Checks    ${TOTAL_COUNT}, of which ${colour}${BOLD}${score}%${NC} passed"
    echo ""
    echo "  Log     ${LOG_FILE}"
    echo "  Report  ${REPORT_FILE}"
    if [[ -d "$BACKUP_DIR" ]]; then echo "  Copies  ${BACKUP_DIR}"; fi
    echo ""
}

usage() {
    cat << 'USAGE'
Usage: hardhat.sh [options]

  --audit           report only, change nothing
  --dry-run         report, and say which findings --fix would change
  --fix             report and change what can be changed; this is what runs when no mode is given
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
    mkdir -p "$LOG_DIR"
    detect_rhel

    local mode="audit and fix"
    if $DRY_RUN; then mode="dry run, nothing is changed"; fi
    if $AUDIT_ONLY; then mode="audit, nothing is changed"; fi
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
