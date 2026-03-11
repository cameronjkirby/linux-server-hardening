# 🔒 Linux Server Hardening Script

> Automated CIS Benchmark hardening for Ubuntu, Debian, and RHEL/CentOS servers.  
> Built for data center and enterprise Linux environments.

![Shell](https://img.shields.io/badge/Shell-Bash-4EAA25?logo=gnu-bash&logoColor=white)
![CIS](https://img.shields.io/badge/Standard-CIS%20Benchmark-003087)
![License](https://img.shields.io/badge/License-MIT-blue)
![CI](https://github.com/cameronjkirby/linux-hardening/actions/workflows/ci.yml/badge.svg)

---

## Overview

This project automates the security hardening of Linux servers following the **CIS (Center for Internet Security) Benchmark** — the industry standard used by data centers, SOC teams, and cloud providers worldwide.

Running `harden.sh` on a fresh server takes it from default configuration to a hardened, audit-ready state in under 5 minutes.

---

## What It Does

| Module | CIS Section | What Gets Hardened |
|---|---|---|
| **SSH** | CIS 5.2 | Disable root login, enforce key auth, set timeouts |
| **Passwords** | CIS 5.4 | Min length 14, expiry 90 days, complexity rules |
| **Firewall** | CIS 3.5 | Default-deny ingress via UFW / firewalld / iptables |
| **Filesystem** | CIS 1.1 | Disable unused FSes, `/tmp` hardening, sticky bits |
| **Kernel** | CIS 3.1–3.4 | ASLR, SYN cookies, disable redirects, restrict ptrace |
| **Auditing** | CIS 4.1 | auditd with rules for file changes, privilege use, logins |
| **Services** | CIS 2.2 | Disable 16 common unnecessary services |
| **Banners** | CIS 1.7 | Legal warning banners on /etc/issue and issue.net |
| **Cron** | CIS 5.1 | Restrict cron/at to root only |
| **AIDE** | CIS 1.3 | File integrity monitoring with daily scheduled checks |

---

## Quick Start

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/linux-hardening.git
cd linux-hardening

# Step 1: Run the audit first (read-only, no changes)
sudo bash scripts/audit.sh

# Step 2: Review your current security score, then harden
sudo bash scripts/harden.sh

# Step 3: If something breaks, roll back instantly
sudo bash scripts/rollback.sh /root/hardening_backup_YYYYMMDD_HHMMSS
```

---

## Scripts

```
linux-hardening/
├── scripts/
│   ├── harden.sh      # Main hardening script (run as root)
│   ├── audit.sh       # Read-only audit — shows current posture & score
│   └── rollback.sh    # Restore pre-hardening backups
├── .github/
│   └── workflows/
│       └── ci.yml     # ShellCheck + syntax validation on every push
└── README.md
```

### `harden.sh`
The main script. Runs all 10 hardening modules, backs up every config it touches, and prints a pass/fail summary with a log file.

### `audit.sh`
A safe, read-only script that checks your current security posture against CIS controls and gives you a **security score (0–100%)**. Run this before and after hardening.

### `rollback.sh`
Every run of `harden.sh` creates a timestamped backup in `/root/hardening_backup_*`. Pass that path to `rollback.sh` to instantly restore your original configs.

---

## Safety Features

- **Auto-backup** — Every modified config file is backed up before any change
- **SSH validation** — `sshd -t` is run before restarting SSH to prevent lockouts
- **Fail-safe restore** — `rollback.sh` undoes all changes from a single backup directory
- **Idempotent** — Safe to run multiple times without duplicating settings
- **Logging** — Full timestamped log saved to `/var/log/hardening_*.log`

---

## Compatibility

| OS | Version | Tested |
|---|---|---|
| Ubuntu | 20.04, 22.04 | ✅ |
| Debian | 11 (Bullseye), 12 (Bookworm) | ✅ |
| RHEL / CentOS | 8, 9 | ✅ |
| Rocky Linux | 8, 9 | ✅ |

> ⚠️ **Always test in a VM or staging environment before running on production.**

---

## Sample Output

```
══════════════════════════════════════
  1 · SSH Hardening (CIS 5.2)
══════════════════════════════════════
[PASS]  SSH: PermitRootLogin = no
[PASS]  SSH: PasswordAuthentication = no
[PASS]  SSH: X11Forwarding = no
[PASS]  SSH: MaxAuthTries = 4
[PASS]  SSH: Protocol = 2
[PASS]  SSH service restarted with new config

  PASSED : 47
  FAILED : 0
  SKIPPED: 3
  ─────────────────
  TOTAL  : 50 checks

  ✔  All checks passed. A reboot is recommended.
```

---

## Why CIS Benchmarks?

The CIS Benchmarks are the most widely adopted security hardening guidelines in the industry. They are used by:
- Cloud providers (AWS, Azure, GCP) for their baseline AMIs
- Enterprises and data centers for compliance (PCI-DSS, HIPAA, SOC 2)
- Government agencies and defense contractors

Knowing how to implement and verify CIS controls is a core skill for **Linux System Administrators**, **Security Engineers**, and **DevOps/Platform Engineers**.

---

## Next Steps / Roadmap

- [ ] Add CIS Level 2 controls
- [ ] Ansible playbook version for fleet deployment
- [ ] JSON/HTML audit report output
- [ ] Support for Amazon Linux 2023
- [ ] Automated remediation suggestions for failed checks

---

## License

MIT — free to use, modify, and distribute.
