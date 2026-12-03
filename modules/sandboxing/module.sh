#!/usr/bin/env bash
sandboxing_audit() {
    if [[ -z $SERVICE ]]; then
        finding SVC-SANDBOX sandboxing medium SKIP 'Application sandbox assessment' 'Explicitly selected application service' 'No service selected' 'Selection guard; no application service queries' 'Set SERVICE to an administrator-selected unit for assessment' 'No application configurations inspected'
        return
    fi
    local output
    output=$(probe systemctl show "$SERVICE" -p NoNewPrivileges -p PrivateTmp -p ProtectSystem -p ProtectHome -p User -p ReadWritePaths -p ProtectKernelTunables -p ProtectKernelModules -p ProtectControlGroups -p PrivateDevices -p RestrictSUIDSGID -p UMask || true)
    finding SVC-SANDBOX sandboxing medium WARN 'Selected service effective isolation' 'Workload-reviewed isolation' "$output" 'systemctl show selected unit properties' 'Review required writable paths, privileges and runtime compatibility' 'A sandbox score does not establish application health'
}
sandboxing_plan() { printf 'Sandboxing: opt-in baseline drop-in for a named service; explicit disruption approval and HTTP health URL required. Failed health checks roll back.\n'; }
sandboxing_backup() { :; }
sandboxing_apply() {
    [[ $SERVICE =~ ^[a-zA-Z0-9_@.-]+\.service$ ]] || die 'Set a specific .service unit'
    [[ $SERVICE_REVIEWED == yes && $APPROVE == yes ]] || die 'Service change requires SERVICE_REVIEWED=yes and --approve'
    [[ $HEALTH_URL =~ ^https?://(127\.0\.0\.1|localhost)(:[0-9]+)?/[a-zA-Z0-9_/?=.-]*$ ]] || die 'Set an explicit loopback HTTP health URL'
    case $SERVICE in ssh* | systemd-* | dbus* | network* | docker* | containerd* | ufw* | firewalld* | caddy* | nginx* | apache*) die 'Critical infrastructure services require manual sandbox design' ;; esac
    have curl || die 'curl is needed for application health verification'
    systemctl is-active --quiet "$SERVICE" || die 'Selected service must be active'
    curl --noproxy '*' --fail --silent --max-time 10 "$HEALTH_URL" >/dev/null || die 'Baseline application health check failed'
    cat >"$WORK/sandbox.conf" <<'EOF'
[Service]
NoNewPrivileges=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
UMask=0027
EOF
    state service "$RUN_ID" "$SERVICE"
    write_config "/etc/systemd/system/$SERVICE.d/90-vpsfortify.conf" "$WORK/sandbox.conf"
    systemctl daemon-reload
    systemd-analyze verify "$SERVICE"
    if ((CHANGED)); then systemctl restart "$SERVICE"; fi
    sandboxing_verify || die 'Application health failed under sandbox'
}
sandboxing_verify() {
    local attempt property
    for property in NoNewPrivileges PrivateTmp ProtectKernelTunables ProtectKernelModules ProtectControlGroups RestrictSUIDSGID; do
        [[ $(systemctl show "$SERVICE" -p "$property" --value) == yes ]] || return 1
    done
    [[ $(systemctl show "$SERVICE" -p UMask --value) == 0027 ]] || return 1
    for attempt in 1 2 3 4 5; do
        if systemctl is-active --quiet "$SERVICE" && curl --noproxy '*' --fail --silent --max-time 3 "$HEALTH_URL" >/dev/null; then return 0; fi
        sleep 1
    done
    return 1
}
sandboxing_rollback() { rollback_run "$1"; }
