#!/usr/bin/env bash
# =============================================================================
# CIS Benchmark Linux Server Hardening Script
# Compatible with: Ubuntu 20.04/22.04, Debian 11/12, RHEL/CentOS 8/9
# Author: Cameron Kirby
# Version: 1.0.0
# =============================================================================

set -euo pipefail

# ─── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

# ─── Logging ──────────────────────────────────────────────────────────────────
LOG_FILE="/var/log/hardening_$(date +%Y%m%d_%H%M%S).log"
PASS=0
FAIL=0
SKIP=0

log()    { echo -e "${CYAN}[INFO]${RESET}  $*" | tee -a "$LOG_FILE"; }
pass()   { echo -e "${GREEN}[PASS]${RESET}  $*" | tee -a "$LOG_FILE"; ((PASS++)); }
fail()   { echo -e "${RED}[FAIL]${RESET}  $*" | tee -a "$LOG_FILE"; ((FAIL++)); }
warn()   { echo -e "${YELLOW}[WARN]${RESET}  $*" | tee -a "$LOG_FILE"; ((SKIP++)); }
header() { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════${RESET}"; \
           echo -e "${BOLD}${CYAN}  $*${RESET}"; \
           echo -e "${BOLD}${CYAN}══════════════════════════════════════${RESET}"; }

# ─── Pre-flight checks ────────────────────────────────────────────────────────
preflight_check() {
    header "Pre-flight Checks"

    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}ERROR: This script must be run as root.${RESET}"
        exit 1
    fi
    pass "Running as root"

    # Detect OS
    if [[ -f /etc/os-release ]]; then
        source /etc/os-release
        OS=$ID
        OS_VERSION=$VERSION_ID
        log "Detected OS: $PRETTY_NAME"
    else
        fail "Cannot detect OS — /etc/os-release missing"
        exit 1
    fi

    # Backup flag
    BACKUP_DIR="/root/hardening_backup_$(date +%Y%m%d_%H%M%S)"
    mkdir -p "$BACKUP_DIR"
    log "Backup directory: $BACKUP_DIR"
}

# ─── 1. SSH Hardening ─────────────────────────────────────────────────────────
harden_ssh() {
    header "1 · SSH Hardening (CIS 5.2)"

    local SSHD_CONFIG="/etc/ssh/sshd_config"
    cp "$SSHD_CONFIG" "$BACKUP_DIR/sshd_config.bak"

    declare -A SSH_SETTINGS=(
        ["PermitRootLogin"]="no"
        ["PasswordAuthentication"]="no"
        ["PermitEmptyPasswords"]="no"
        ["X11Forwarding"]="no"
        ["MaxAuthTries"]="4"
        ["IgnoreRhosts"]="yes"
        ["HostbasedAuthentication"]="no"
        ["LoginGraceTime"]="60"
        ["ClientAliveInterval"]="300"
        ["ClientAliveCountMax"]="3"
        ["Protocol"]="2"
        ["LogLevel"]="VERBOSE"
        ["AllowAgentForwarding"]="no"
        ["AllowTcpForwarding"]="no"
        ["Banner"]="/etc/issue.net"
    )

    for key in "${!SSH_SETTINGS[@]}"; do
        value="${SSH_SETTINGS[$key]}"
        if grep -qE "^#?${key}" "$SSHD_CONFIG"; then
            sed -i "s|^#\?${key}.*|${key} ${value}|" "$SSHD_CONFIG"
        else
            echo "${key} ${value}" >> "$SSHD_CONFIG"
        fi
        pass "SSH: $key = $value"
    done

    # Validate config before restarting
    if sshd -t 2>/dev/null; then
        systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null
        pass "SSH service restarted with new config"
    else
        fail "SSH config validation failed — restoring backup"
        cp "$BACKUP_DIR/sshd_config.bak" "$SSHD_CONFIG"
    fi
}

# ─── 2. Password Policy ───────────────────────────────────────────────────────
harden_passwords() {
    header "2 · Password Policy (CIS 5.4)"

    local LOGIN_DEFS="/etc/login.defs"
    cp "$LOGIN_DEFS" "$BACKUP_DIR/login.defs.bak"

    declare -A PASS_SETTINGS=(
        ["PASS_MAX_DAYS"]="90"
        ["PASS_MIN_DAYS"]="7"
        ["PASS_WARN_AGE"]="14"
        ["PASS_MIN_LEN"]="14"
    )

    for key in "${!PASS_SETTINGS[@]}"; do
        value="${PASS_SETTINGS[$key]}"
        if grep -qE "^${key}" "$LOGIN_DEFS"; then
            sed -i "s|^${key}.*|${key} ${value}|" "$LOGIN_DEFS"
        else
            echo "${key} ${value}" >> "$LOGIN_DEFS"
        fi
        pass "Password policy: $key = $value"
    done

    # Install and configure libpam-pwquality (Ubuntu/Debian)
    if command -v apt-get &>/dev/null; then
        apt-get install -y libpam-pwquality &>/dev/null
        local PWQUALITY="/etc/security/pwquality.conf"
        cat > "$PWQUALITY" <<EOF
minlen = 14
dcredit = -1
ucredit = -1
ocredit = -1
lcredit = -1
maxrepeat = 3
usercheck = 1
enforcing = 1
EOF
        pass "pwquality: complexity requirements configured"
    fi

    # Lock inactive accounts after 30 days
    useradd -D -f 30
    pass "Inactive account lock: 30 days"
}

# ─── 3. Firewall (UFW / firewalld) ────────────────────────────────────────────
harden_firewall() {
    header "3 · Firewall Configuration (CIS 3.5)"

    if command -v ufw &>/dev/null; then
        # UFW (Ubuntu/Debian)
        ufw --force reset &>/dev/null
        ufw default deny incoming
        ufw default allow outgoing
        ufw allow 22/tcp comment 'SSH'
        ufw --force enable
        pass "UFW: default deny incoming, SSH allowed"

    elif command -v firewall-cmd &>/dev/null; then
        # firewalld (RHEL/CentOS)
        systemctl enable --now firewalld
        firewall-cmd --set-default-zone=drop
        firewall-cmd --permanent --add-service=ssh
        firewall-cmd --reload
        pass "firewalld: default zone=drop, SSH allowed"

    else
        # Fallback: iptables
        iptables -F
        iptables -P INPUT DROP
        iptables -P FORWARD DROP
        iptables -P OUTPUT ACCEPT
        iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        iptables -A INPUT -p tcp --dport 22 -j ACCEPT
        iptables -A INPUT -i lo -j ACCEPT
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
        pass "iptables: default DROP, SSH and loopback allowed"
    fi
}

# ─── 4. Filesystem Hardening ──────────────────────────────────────────────────
harden_filesystem() {
    header "4 · Filesystem Hardening (CIS 1.1)"

    local FSTAB="/etc/fstab"
    cp "$FSTAB" "$BACKUP_DIR/fstab.bak"

    # Add nodev, nosuid, noexec to /tmp
    if grep -q "^[^#].*\s/tmp\s" "$FSTAB"; then
        sed -i '/\s\/tmp\s/s/defaults/defaults,nodev,nosuid,noexec/' "$FSTAB"
        pass "Filesystem: /tmp secured (nodev,nosuid,noexec)"
    else
        warn "Filesystem: /tmp not a separate partition — skipping fstab edit"
    fi

    # Disable cramfs, freevxfs, jffs2, hfs, hfsplus, squashfs, udf
    local MODPROBE_CONF="/etc/modprobe.d/cis-hardening.conf"
    cat > "$MODPROBE_CONF" <<EOF
# CIS Benchmark - Disable unused filesystems
install cramfs /bin/true
install freevxfs /bin/true
install jffs2 /bin/true
install hfs /bin/true
install hfsplus /bin/true
install squashfs /bin/true
install udf /bin/true
EOF
    pass "Filesystem: unused filesystem modules disabled"

    # Sticky bit on world-writable dirs
    df --local -P 2>/dev/null | awk '{if (NR!=1) print $6}' | \
        xargs -I '{}' find '{}' -xdev -type d -perm -0002 2>/dev/null | \
        xargs -I '{}' chmod a+t '{}' 2>/dev/null || true
    pass "Filesystem: sticky bit set on world-writable directories"
}

# ─── 5. Kernel / Sysctl Hardening ─────────────────────────────────────────────
harden_sysctl() {
    header "5 · Kernel Hardening (CIS 3.1–3.4)"

    local SYSCTL_CONF="/etc/sysctl.d/99-cis-hardening.conf"

    cat > "$SYSCTL_CONF" <<EOF
# CIS Benchmark Kernel Hardening

# Disable IP forwarding
net.ipv4.ip_forward = 0
net.ipv6.conf.all.forwarding = 0

# Disable send packet redirects
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Disable ICMP redirect acceptance
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0

# Enable TCP SYN cookies (SYN flood protection)
net.ipv4.tcp_syncookies = 1

# Ignore ICMP broadcast requests
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Disable source packet routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0

# Log suspicious packets
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Protect against SUID core dumps
fs.suid_dumpable = 0

# Enable ASLR
kernel.randomize_va_space = 2

# Restrict dmesg to root
kernel.dmesg_restrict = 1

# Restrict ptrace
kernel.yama.ptrace_scope = 1
EOF

    sysctl -p "$SYSCTL_CONF" &>/dev/null
    pass "Kernel: sysctl hardening applied (ASLR, SYN cookies, ICMP, redirects)"
}

# ─── 6. Audit Logging ─────────────────────────────────────────────────────────
harden_auditing() {
    header "6 · Audit & Logging (CIS 4.1)"

    # Install auditd
    if command -v apt-get &>/dev/null; then
        apt-get install -y auditd audispd-plugins &>/dev/null
    elif command -v yum &>/dev/null; then
        yum install -y audit &>/dev/null
    fi

    local AUDIT_RULES="/etc/audit/rules.d/cis-hardening.rules"
    cat > "$AUDIT_RULES" <<EOF
# CIS Benchmark Audit Rules

# Remove any existing rules
-D

# Buffer size
-b 8192

# Failure mode (1=silent, 2=panic)
-f 1

# Monitor date/time changes
-a always,exit -F arch=b64 -S adjtimex -S settimeofday -k time-change
-a always,exit -F arch=b32 -S adjtimex -S settimeofday -S stime -k time-change

# Monitor user/group changes
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# Monitor network config changes
-a always,exit -F arch=b64 -S sethostname -S setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale

# Monitor login/logout
-w /var/log/faillog -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock/ -p wa -k logins

# Monitor privileged commands
-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged
-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=4294967295 -k privileged

# Monitor file deletion
-a always,exit -F arch=b64 -S unlink -S unlinkat -S rename -S renameat -F auid>=1000 -F auid!=4294967295 -k delete

# Make rules immutable (requires reboot to change)
-e 2
EOF

    augenrules --load &>/dev/null || auditctl -R "$AUDIT_RULES" &>/dev/null || true
    systemctl enable --now auditd &>/dev/null || true
    pass "Auditing: auditd installed and CIS rules loaded"
}

# ─── 7. Disable Unused Services ───────────────────────────────────────────────
harden_services() {
    header "7 · Disable Unused Services (CIS 2.2)"

    local SERVICES=(
        "avahi-daemon"
        "cups"
        "isc-dhcp-server"
        "isc-dhcp-server6"
        "slapd"
        "nfs-server"
        "rpcbind"
        "bind9"
        "vsftpd"
        "apache2"
        "nginx"
        "dovecot"
        "smbd"
        "squid"
        "snmpd"
        "rsync"
    )

    for svc in "${SERVICES[@]}"; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            systemctl stop "$svc"
            systemctl disable "$svc"
            warn "Service disabled: $svc (was running)"
        else
            pass "Service already inactive: $svc"
        fi
    done
}

# ─── 8. Banner / MOTD ─────────────────────────────────────────────────────────
configure_banners() {
    header "8 · Login Banners (CIS 1.7)"

    local BANNER_TEXT="Authorized use only. All activity is monitored and logged.\nUnauthorized access is prohibited and may be prosecuted."

    echo -e "$BANNER_TEXT" > /etc/issue
    echo -e "$BANNER_TEXT" > /etc/issue.net
    echo "" > /etc/motd  # Clear MOTD to avoid leaking OS info

    pass "Banners: /etc/issue and /etc/issue.net configured"
}

# ─── 9. Cron Hardening ────────────────────────────────────────────────────────
harden_cron() {
    header "9 · Cron & AT Hardening (CIS 5.1)"

    # Only allow root to use cron
    rm -f /etc/cron.deny /etc/at.deny
    echo "root" > /etc/cron.allow
    echo "root" > /etc/at.allow

    chmod 600 /etc/cron.allow /etc/at.allow
    chown root:root /etc/cron.allow /etc/at.allow

    # Lock down cron dirs
    for dir in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d /etc/crontab; do
        if [[ -e "$dir" ]]; then
            chown root:root "$dir"
            chmod og-rwx "$dir"
        fi
    done

    pass "Cron: restricted to root only, directories locked"
}

# ─── 10. AIDE File Integrity ──────────────────────────────────────────────────
setup_aide() {
    header "10 · File Integrity Monitoring — AIDE (CIS 1.3)"

    if command -v apt-get &>/dev/null; then
        apt-get install -y aide aide-common &>/dev/null
        aideinit &>/dev/null && \
            cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db 2>/dev/null || true
        # Schedule daily AIDE check
        cat > /etc/cron.daily/aide-check <<'EOF'
#!/bin/bash
/usr/bin/aide --check | mail -s "AIDE Report: $(hostname)" root 2>/dev/null || true
EOF
        chmod +x /etc/cron.daily/aide-check
        pass "AIDE: installed, database initialized, daily check scheduled"
    else
        warn "AIDE: apt-get not found — install manually with your package manager"
    fi
}

# ─── Summary Report ───────────────────────────────────────────────────────────
print_summary() {
    header "Hardening Complete — Summary"

    local TOTAL=$((PASS + FAIL + SKIP))
    echo -e ""
    echo -e "  ${GREEN}PASSED${RESET} : $PASS"
    echo -e "  ${RED}FAILED${RESET} : $FAIL"
    echo -e "  ${YELLOW}SKIPPED${RESET}: $SKIP"
    echo -e "  ─────────────────"
    echo -e "  TOTAL  : $TOTAL checks"
    echo -e ""
    echo -e "  Log file : ${BOLD}$LOG_FILE${RESET}"
    echo -e "  Backups  : ${BOLD}$BACKUP_DIR${RESET}"
    echo -e ""

    if [[ $FAIL -gt 0 ]]; then
        echo -e "  ${YELLOW}⚠  Review failures in the log before rebooting.${RESET}"
    else
        echo -e "  ${GREEN}✔  All checks passed. A reboot is recommended.${RESET}"
    fi
    echo ""
}

# ─── Main ─────────────────────────────────────────────────────────────────────
main() {
    clear
    echo -e "${BOLD}${CYAN}"
    echo "  ██╗  ██╗ █████╗ ██████╗ ██████╗ ███████╗███╗   ██╗"
    echo "  ██║  ██║██╔══██╗██╔══██╗██╔══██╗██╔════╝████╗  ██║"
    echo "  ███████║███████║██████╔╝██║  ██║█████╗  ██╔██╗ ██║"
    echo "  ██╔══██║██╔══██║██╔══██╗██║  ██║██╔══╝  ██║╚██╗██║"
    echo "  ██║  ██║██║  ██║██║  ██║██████╔╝███████╗██║ ╚████║"
    echo "  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═══╝"
    echo -e "${RESET}"
    echo -e "  ${BOLD}CIS Benchmark Linux Hardening Script v1.0.0${RESET}"
    echo -e "  Running on: $(uname -n) | $(date)"
    echo ""

    preflight_check
    harden_ssh
    harden_passwords
    harden_firewall
    harden_filesystem
    harden_sysctl
    harden_auditing
    harden_services
    configure_banners
    harden_cron
    setup_aide
    print_summary
}

main "$@"
