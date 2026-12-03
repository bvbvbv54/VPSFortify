#!/usr/bin/env bash
monitoring_audit() {
    local status=UNKNOWN output=unavailable
    if [[ $INIT == systemd ]]; then
        output=$(probe systemctl is-enabled vpsfortify-monitor.timer || true)
        status=SKIP
        [[ $output == enabled ]] && status=PASS
    fi
    finding MON-TIMER monitoring low "$status" 'Optional drift monitoring timer' 'Enabled only by explicit choice' "$output" 'systemctl is-enabled' 'Use monitor enable to opt in after establishing a trusted baseline' 'Local monitoring cannot resist unrestricted root; no notifications configured'
}
monitoring_plan() { printf 'Monitoring: root-owned read-only audit timer and local baseline; no remediation.\n'; }
monitoring_backup() { :; }
monitoring_apply() {
    cat >"$WORK/monitor.service" <<'EOF'
[Unit]
Description=VPSFortify read-only scheduled audit
[Service]
Type=oneshot
ExecStart=/usr/local/lib/vpsfortify/bin/vpsfortify audit --format json
User=root
UMask=0077
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true
StandardOutput=journal
EOF
    cat >"$WORK/monitor.timer" <<'EOF'
[Unit]
Description=Daily VPSFortify read-only audit
[Timer]
OnCalendar=daily
RandomizedDelaySec=30m
Persistent=true
[Install]
WantedBy=timers.target
EOF
    state service "$RUN_ID" vpsfortify-monitor.timer
    state service "$RUN_ID" vpsfortify-monitor.service
    write_config /etc/systemd/system/vpsfortify-monitor.service "$WORK/monitor.service"
    write_config /etc/systemd/system/vpsfortify-monitor.timer "$WORK/monitor.timer"
    systemctl daemon-reload
    systemctl enable --now vpsfortify-monitor.timer
    monitoring_verify
}
monitoring_verify() { systemctl is-enabled --quiet vpsfortify-monitor.timer && systemctl is-active --quiet vpsfortify-monitor.timer; }
monitoring_rollback() {
    systemctl disable --now vpsfortify-monitor.timer
    rollback_run "$1"
}
monitor_command() {
    case ${1:-status} in
        baseline)
            [[ $APPROVE == yes ]] || die 'Baseline creation requires --approve after independent trust review'
            lock_state
            "$PYTHON" -I -S "$ROOT/modules/monitoring/snapshot.py" snapshot >"$WORK/baseline.json"
            "$PYTHON" -I -S - "$WORK/baseline.json" "$ROOT" <<'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('state', pathlib.Path(sys.argv[2]) / 'core/state.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.atomic('/var/lib/vpsfortify/baselines/current.json', pathlib.Path(sys.argv[1]).read_bytes())
PY
            log PASS 'Stored local baseline; establish trust independently'
            ;;
        enable)
            MODULES=monitoring
            harden_run
            ;;
        disable)
            [[ $APPROVE == yes ]] || die 'Disabling monitoring requires --approve'
            lock_state
            systemctl disable --now vpsfortify-monitor.timer
            ;;
        status) systemctl --no-pager status vpsfortify-monitor.timer ;;
        *) die 'Use monitor baseline|enable|disable|status' ;;
    esac
}
