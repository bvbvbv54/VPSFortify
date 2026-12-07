#!/usr/bin/env bash
updates_detect() { [[ $PACKAGE_MANAGER == apt || $PACKAGE_MANAGER == dnf ]]; }
updates_reboot_policy() {
    local output
    output=$(apt-config dump) || return 1
    awk -F'"' '/^Unattended-Upgrade::Automatic-Reboot[[:space:]]/ { value=tolower($2); found=1 } END { print found ? value : "unset" }' <<<"$output"
}
updates_require_no_automatic_reboot() {
    local reboot_policy
    reboot_policy=$(updates_reboot_policy) || die 'Cannot read the administrator-managed unattended-upgrades reboot policy'
    case $reboot_policy in
        true | yes | on | 1) die 'Automatic reboot is enabled by administrator policy; VPSFortify will not run unattended-upgrades under that policy' ;;
    esac
}
updates_audit() {
    local output status=WARN reboot=no reboot_policy=unset
    if [[ $PACKAGE_MANAGER == apt ]]; then
        output=$(probe apt list --upgradable 2>/dev/null || true)
        finding PATCH-PENDING updates medium WARN 'Pending package updates from cached metadata' 'Reviewed pending updates' "$output" 'apt list --upgradable; no metadata refresh' 'Use updates check --refresh explicitly then review security updates' 'Metadata may be stale; origin labels do not prove security classification'
        output=$(find /var/lib/apt/lists -maxdepth 1 -type f -name '*InRelease' -printf '%TY-%Tm-%Td %f\n' 2>/dev/null | head -20 || true)
        finding PATCH-METADATA updates low WARN 'Repository metadata inventory' 'Fresh trusted repository metadata' "$output" 'Cached InRelease filenames and modification dates' 'Review repository signing configuration and refresh explicitly' 'File timestamps do not establish repository trust'
        if have dpkg; then
            output=$(probe dpkg --audit || true)
            status=PASS
            [[ -z $output ]] || status=FAIL
            finding PATCH-TRANSACTION updates high "$status" 'Package transaction consistency' 'No incomplete package states' "$output" 'dpkg --audit' 'Repair package transaction before upgrades' 'Does not validate installed package contents'
        fi
        status=UNKNOWN
        if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then
            output=$(probe apt-config dump | awk '/APT::Periodic::(Update-Package-Lists|Unattended-Upgrade)/' || true)
            if grep -q 'Unattended-Upgrade "1"' <<<"$output" && have systemctl && systemctl is-enabled --quiet apt-daily-upgrade.timer; then status=PASS; else status=WARN; fi
        else output=unconfigured; fi
        finding PATCH-AUTO updates high "$status" 'Automatic security update scheduling' 'Enabled periodic unattended upgrades' "$output" 'apt-config dump and timer enablement' 'Review allowed origins and enable unattended upgrades' 'Recent successful installation and restart policy require separate review'
        if reboot_policy=$(updates_reboot_policy 2>/dev/null); then
            case $reboot_policy in
                false | no | off | 0) status=PASS ;;
                true | yes | on | 1 | unset) status=WARN ;;
                *) status=UNKNOWN ;;
            esac
        else
            reboot_policy=unavailable
            status=UNKNOWN
        fi
        finding PATCH-AUTO-REBOOT updates high "$status" 'Unattended-upgrades reboot policy' 'No automatic reboot' "$reboot_policy" 'Effective APT configuration' 'Review administrator-managed unattended-upgrades policy; VPSFortify does not change it' 'An enabled administrator policy may reboot after an unattended upgrade'
    elif [[ $PACKAGE_MANAGER == dnf ]]; then
        finding PATCH-PENDING updates medium UNKNOWN 'DNF security update metadata' 'Reviewed updateinfo from cached repositories' 'Not collected automatically' 'DNF adapter detection' 'Run dnf --cacheonly updateinfo list security manually' 'DNF application remains experimental; audit does not refresh metadata'
    else
        finding PATCH-PENDING updates high UNSUPPORTED 'Package manager' 'APT or DNF' "$PACKAGE_MANAGER" 'Executable discovery' 'Use distribution-specific package tooling' 'No update assessment possible'
    fi
    [[ -f /var/run/reboot-required ]] && reboot=yes
    finding PATCH-REBOOT updates medium WARN 'Reboot requirement marker' 'Administrator reviews kernel and service restart needs' "$reboot" 'Ubuntu/Debian reboot-required marker' 'Schedule a reviewed reboot when appropriate' 'Absence of marker does not prove no reboot is needed; never rebooted automatically'
}
updates_plan() { printf 'Updates: configure existing unattended-upgrades timers on APT only after SERVICE_REVIEWED=yes. Package upgrades may restart services; VPSFortify leaves administrator reboot policy unchanged and refuses scheduling or update execution when automatic reboot is enabled. No upgrade or repository refresh during harden. Explicit updates apply uses security resolver and cannot undo packages.\n'; }
updates_backup() { :; }
updates_apply() {
    [[ $PACKAGE_MANAGER == apt ]] || die 'Automatic updates apply is currently APT-only'
    have unattended-upgrade || die 'Install unattended-upgrades explicitly first'
    [[ $SECURITY_UPDATES == automatic ]] || {
        log SKIP 'Automatic updates not selected'
        return
    }
    [[ ${SERVICE_REVIEWED:-no} == yes ]] || die 'Set SERVICE_REVIEWED=yes after reviewing package-triggered service restarts during unattended upgrades'
    updates_require_no_automatic_reboot
    cat >"$WORK/auto-upgrades" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    write_config /etc/apt/apt.conf.d/99vpsfortify-periodic "$WORK/auto-upgrades"
    # Do not change system timer enablement without a reversible service-state record.
    systemctl is-enabled --quiet apt-daily-upgrade.timer || die 'Enable the distribution upgrade timer explicitly before this module'
    updates_verify || die 'Unattended upgrade configuration verification failed'
}
updates_verify() {
    local effective
    effective=$(apt-config dump) || return 1
    grep -q 'APT::Periodic::Unattended-Upgrade "1"' <<<"$effective" && systemctl is-enabled --quiet apt-daily-upgrade.timer
}
updates_rollback() { rollback_run "$1"; }
updates_command() {
    case ${1:-check} in
        check)
            if [[ ${REFRESH:-0} == 1 ]]; then
                lock_state
                [[ $PACKAGE_MANAGER == apt ]] || die 'Metadata refresh adapter currently APT-only'
                apt_preflight
                timeout 300 apt-get -o DPkg::Lock::Timeout=0 update
            fi
            run_audit updates
            ;;
        apply)
            [[ ${SERVICE_REVIEWED:-no} == yes ]] || die 'Set SERVICE_REVIEWED=yes after reviewing possible package-triggered service restarts'
            updates_require_no_automatic_reboot
            lock_state
            [[ $PACKAGE_MANAGER == apt ]] || die 'Security update application currently APT-only'
            apt_preflight
            apt_security_plan
            [[ $APPROVE == yes ]] || die 'Review dry-run output then repeat with --approve'
            log WARN 'Security package installation is not reliably reversible and may restart services'
            timeout 1800 unattended-upgrade
            ;;
        *) die 'Use updates check or updates apply' ;;
    esac
}
