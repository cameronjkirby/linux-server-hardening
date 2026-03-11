#!/usr/bin/env bash
# =============================================================================
# Rollback Script — Restore pre-hardening backups
# Usage: ./rollback.sh /root/hardening_backup_YYYYMMDD_HHMMSS
# =============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RESET='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}Run as root.${RESET}"; exit 1
fi

BACKUP_DIR="${1:-}"
if [[ -z "$BACKUP_DIR" || ! -d "$BACKUP_DIR" ]]; then
    echo -e "${RED}Usage: $0 /root/hardening_backup_YYYYMMDD_HHMMSS${RESET}"
    echo "Available backups:"
    ls -d /root/hardening_backup_* 2>/dev/null || echo "  None found"
    exit 1
fi

echo -e "${YELLOW}Rolling back from: $BACKUP_DIR${RESET}"

[[ -f "$BACKUP_DIR/sshd_config.bak" ]] && \
    cp "$BACKUP_DIR/sshd_config.bak" /etc/ssh/sshd_config && \
    systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null && \
    echo -e "${GREEN}✔ SSH config restored${RESET}"

[[ -f "$BACKUP_DIR/login.defs.bak" ]] && \
    cp "$BACKUP_DIR/login.defs.bak" /etc/login.defs && \
    echo -e "${GREEN}✔ login.defs restored${RESET}"

[[ -f "$BACKUP_DIR/fstab.bak" ]] && \
    cp "$BACKUP_DIR/fstab.bak" /etc/fstab && \
    echo -e "${GREEN}✔ fstab restored${RESET}"

rm -f /etc/sysctl.d/99-cis-hardening.conf
sysctl --system &>/dev/null
echo -e "${GREEN}✔ Sysctl settings reverted${RESET}"

rm -f /etc/modprobe.d/cis-hardening.conf
echo -e "${GREEN}✔ Modprobe rules removed${RESET}"

echo -e "\n${GREEN}Rollback complete. Reboot recommended.${RESET}"
