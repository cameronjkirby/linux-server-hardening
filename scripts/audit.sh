#!/usr/bin/env bash
# =============================================================================
# CIS Benchmark Audit Script — Read-Only, No Changes Made
# Run this BEFORE hardening to see your current posture
# =============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
RESET='\033[0m'

PASS=0
FAIL=0

pass() { echo -e "  ${GREEN}✔ PASS${RESET}  $*"; ((PASS++)); }
fail() { echo -e "  ${RED}✘ FAIL${RESET}  $*"; ((FAIL++)); }
header() { echo -e "\n${BOLD}$*${RESET}"; echo "  ─────────────────────────────────────"; }

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}Run as root.${RESET}"; exit 1
fi

header "SSH Configuration"
sshd_check() {
    local key=$1 expected=$2
    local val
    val=$(sshd -T 2>/dev/null | grep -i "^${key} " | awk '{print $2}')
    if [[ "$val" == "$expected" ]]; then
        pass "$key = $val"
    else
        fail "$key = '${val:-not set}' (expected: $expected)"
    fi
}
sshd_check "permitrootlogin" "no"
sshd_check "passwordauthentication" "no"
sshd_check "permitemptypasswords" "no"
sshd_check "x11forwarding" "no"
sshd_check "protocol" "2"

header "Password Policy (/etc/login.defs)"
check_login_def() {
    local key=$1 expected=$2
    local val
    val=$(grep "^${key}" /etc/login.defs | awk '{print $2}')
    [[ "$val" -le "$expected" ]] 2>/dev/null && pass "$key = $val" || fail "$key = '${val:-not set}'"
}
check_login_def "PASS_MAX_DAYS" 90
check_login_def "PASS_MIN_DAYS" 7
check_login_def "PASS_WARN_AGE" 14

header "Firewall"
if command -v ufw &>/dev/null; then
    ufw status | grep -q "Status: active" && pass "UFW active" || fail "UFW inactive"
elif command -v firewall-cmd &>/dev/null; then
    systemctl is-active --quiet firewalld && pass "firewalld active" || fail "firewalld inactive"
else
    iptables -L INPUT -n | grep -q "DROP" && pass "iptables default DROP" || fail "iptables no default DROP"
fi

header "Kernel Sysctl"
sysctl_check() {
    local key=$1 expected=$2
    local val
    val=$(sysctl -n "$key" 2>/dev/null || echo "missing")
    [[ "$val" == "$expected" ]] && pass "$key = $val" || fail "$key = '${val}' (expected: $expected)"
}
sysctl_check "net.ipv4.ip_forward" "0"
sysctl_check "net.ipv4.tcp_syncookies" "1"
sysctl_check "kernel.randomize_va_space" "2"
sysctl_check "fs.suid_dumpable" "0"
sysctl_check "net.ipv4.conf.all.log_martians" "1"
sysctl_check "kernel.dmesg_restrict" "1"

header "Dangerous Services"
SERVICES=("avahi-daemon" "cups" "rpcbind" "vsftpd" "apache2" "nginx" "smbd" "snmpd")
for svc in "${SERVICES[@]}"; do
    if systemctl is-active --quiet "$svc" 2>/dev/null; then
        fail "Service running (should be disabled): $svc"
    else
        pass "Service not running: $svc"
    fi
done

header "File Integrity (AIDE)"
command -v aide &>/dev/null && pass "AIDE installed" || fail "AIDE not installed"

header "Audit Daemon"
systemctl is-active --quiet auditd 2>/dev/null && pass "auditd running" || fail "auditd not running"

echo ""
echo -e "  ${BOLD}Audit Summary${RESET}"
echo -e "  ${GREEN}PASS${RESET}: $PASS  |  ${RED}FAIL${RESET}: $FAIL"
SCORE=$(( (PASS * 100) / (PASS + FAIL) ))
echo -e "  Security Score: ${BOLD}${SCORE}%${RESET}"
echo ""
