#!/usr/bin/env bash
set -euo pipefail

# 3GPP Compliance Remediation Runner
# This script orchestrates remediation function calls in correct order,
# removes duplicates, and groups related steps. It assumes functions
# are defined elsewhere (sourced prior to execution) with proper test IDs.

# Required environment variables used by some steps
: "${BACKUP_DIR:=/var/backups/3gpp-remediation}"
: "${LOG_FILE:=/var/log/3gpp-remediation.log}"

log() { printf "%s %s\n" "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*" | tee -a "$LOG_FILE"; }

# Ensure prerequisites
mkdir -p "${BACKUP_DIR}" >/dev/null 2>&1 || true
touch "$LOG_FILE" >/dev/null 2>&1 || true

# --- Ordering rationale ---
# 1) Package tooling and integrity DB basics
# 2) Authentication hardening (PAM, hashing, account policy)
# 3) Filesystem, mounts, privileges, sysctl
# 4) Networking, DNS, firewall, IDS
# 5) Services, logging/audit, crypto policy
# 6) Misc evidence and finalization

log "Starting 3GPP compliance remediation"

# 1) Package tooling and integrity DB basics
install_ansible_tool "33.117-REQ-1501 - Compliance Monitoring (tools)"
install_vuln_tools "33.117-REQ-1001/1002/1005 - Vulnerability assessment tools"
install_antimalware "33.117-REQ-1201 - Anti-malware presence"
install_threat_intel_tooling "33.117-REQ-4003 - Threat intelligence capability"
ensure_aide_db "33.117-REQ-1302 - System Integrity Monitoring (DB present)"
ensure_disk_encryption_capability "33.117-REQ-1101 - Disk Encryption Capability"

# 2) Authentication hardening
set_login_defs_sha512 "33.117-REQ-39-TC02 - Password Hashing Scheme (future passwords)"
fix_password_policy "33.117-REQ-102 - Authentication (Password Policy)"
fix_password_fail_delay "33.117-REQ-10-TC01 - Password Fail Delay Enforcement"
fix_password_pwhistory "33.117-REQ-10-TC03 - Password Blacklist and History Enforcement"
update_pam_pwhistory "/etc/pam.d/common-password" "$BACKUP_DIR"
enforce_pam_faillock_unlock_time "33.117-REQ-17-TC02 - Permanent Account Lockout Policy"
enforce_sha512_for_interactive_users
lock_nonlogin_system_accounts_for_sha512
fix_ssh_root_login "33.117-REQ-101 - Authentication (Disable SSH Root Login)"
fix_session_timeout "33.117-REQ-104 - Authentication (Session Timeout)"
configure_session_timeout "33.117-REQ-104 - Session timeout configuration"

# 3) Filesystem, mounts, privileges, sysctl
fix_auto_mount "33.117-REQ-002 - Removable Media (Auto-Mount Prevention)"
fix_removable_media_mounts "33.117-REQ-003 - Removable Media (Removable Media Mounts)"
enforce_runtime_removable_mounts
secure_temp_filesystems "33.117-REQ-706 - Temporary filesystem security"
secure_runtime_mounts "33.117-REQ-702 - Filesystem mount options security"
fix_privilege_separation "33.117-REQ-803 - Privilege Separation (restrict service users shells)"
fix_suid_sgid_binaries "33.117-REQ-801 - Remove SUID/SGID from risky binaries"
disable_suid_core_dumps "33.117-REQ-504 - Disable SUID core dumps"
safe_sysctl "net.ipv4.conf.all.log_martians" "1" "33.117-REQ-501 - Enable martian packet logging"
safe_sysctl "net.ipv4.conf.default.log_martians" "1" "33.117-REQ-501 - Enable martian packet logging"
safe_sysctl "net.ipv4.ip_forward" "0" "33.117-REQ-501 - Disable IP forwarding"
safe_sysctl "fs.suid_dumpable" "0" "33.117-REQ-501 - Disable SUID core dumps"
apply_additional_sysctl "33.117-REQ-501 - Additional kernel hardening"
annotate_kernel_sanitizers_config
fix_system_tls_policy "33.117-REQ-305 - System Crypto Policy Enforcement"
fix_tls_min_protocol "33.117-REQ-305 - System Crypto Policy Enforcement"

# 4) Networking, DNS, firewall, IDS
configure_dns_security_extended "33.117-REQ-2003 - DNS Security Extended (DNSSEC/DoT/Resolvers)"
configure_resolved_fallback_dns "33.117-REQ-2003 - DNS Security Extended (FallbackDNS)"
configure_secure_dns_hint "33.117-REQ-2003 - DNS Security Extended (secure resolvers)"
ensure_resolv_conf_secure_resolver
safe_enable_firewall "33.117-REQ-401 - Enable firewall with safe defaults"
install_nids_suricata "33.117-REQ-2002 - NIDS actively monitoring"
ensure_nids_suricata_active
create_segmentation_namespace "33.117-REQ-2006 - Network Segmentation (evidence)"
start_rng_tools_service "33.117-REQ-Entropy - Hardware RNG startup"

# 5) Services, logging/audit
fix_service_permissions "33.117-REQ-602 - Service file permissions"
fix_service_management "33.117-REQ-601 - Comprehensive service management and remediation"
disable_risky_services "33.117-REQ-601/402 - Disable unnecessary/unused services"
stop_req601_services "33.117-REQ-601 - Additional service stopping for problematic services"
configure_audit_logging "33.117-REQ-901/902/903/904/905/906/907/34-TC02 - Logging & audit configuration"
fix_audit_trail_completeness "33.117-REQ-905 - Audit Trail Completeness"
enforce_req201_file_permissions

# 6) Misc evidence and checks
check_password_recovery
enforce_apt_https "33.117-RHEL-005 - APT over HTTPS and trusted CAs"

# Final log and exit
log "3GPP compliance remediation completed"
log "Backup location: $BACKUP_DIR"
log "Log file: $LOG_FILE"
echo "Remediation completed. Check $LOG_FILE for details."
echo "Backups are available at: $BACKUP_DIR"

