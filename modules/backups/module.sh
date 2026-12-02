#!/usr/bin/env bash
backups_audit() {
    local output=unavailable status=UNKNOWN
    if [[ -d /var/lib/vpsfortify/backups && ! -L /var/lib/vpsfortify/backups ]]; then
        output=$(stat -c '%a %U:%G' /var/lib/vpsfortify/backups)
        [[ $output == '700 root:root' ]] && status=PASS || status=FAIL
    fi
    finding BAK-STATE backups high "$status" 'Toolkit backup directory protection' '0700 root:root' "$output" 'Directory metadata only; no state created during audit' 'Create backups through an approved change; retain an off-host recovery copy' 'Permissions do not prove restoration works or that application data is backed up'
    finding BAK-RECOVERY backups high UNKNOWN 'Off-host recovery readiness' 'Tested off-host backup and clean rebuild procedure' 'Not inspected' 'No backup-provider integration' 'Test a restore into an isolated environment' 'Toolkit configuration rollback is not a full system backup'
}
