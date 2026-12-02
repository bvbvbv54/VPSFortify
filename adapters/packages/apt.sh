#!/usr/bin/env bash
apt_preflight() {
    local available lock
    available=$(df -Pk /var | awk 'NR==2{print $4}')
    ((available >= 524288)) || die 'At least 512 MiB free on /var is required'
    for lock in /var/lib/dpkg/lock /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock; do
        if have fuser && fuser "$lock" >/dev/null 2>&1; then die 'Package manager lock is in use; retry later'; fi
    done
    [[ -z $(dpkg --audit) ]] || die 'Repair incomplete package transactions before updating'
}
apt_security_plan() {
    # Installed unattended-upgrades supplies distribution-specific origins and resolver.
    have unattended-upgrade || die 'Install unattended-upgrades explicitly before security-update application'
    timeout 180 unattended-upgrade --dry-run
}
