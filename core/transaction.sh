#!/usr/bin/env bash
state() { "$PYTHON" -I -S "$ROOT/core/state.py" "$@"; }
require_root() { ((EUID == 0)) || die 'This operation requires root'; }
lock_state() {
    require_root
    # Python validates ownership and symlink-free state parents first.
    state list >/dev/null
    exec 9>/var/lib/vpsfortify/state/execution.lock
    flock -n 9 || die 'Another VPSFortify operation is active'
    case ${COMMAND:-} in
        harden | monitor | updates | recover)
            local pending
            pending=$(state pending)
            [[ -z $pending ]] || die "A transaction still requires confirmation or rollback: $pending"
            ;;
    esac
}
begin_run() {
    RUN_ID=$(state create)
    RUN_DIR=/var/lib/vpsfortify/runs/$RUN_ID
    log RUNNING "Transaction $RUN_ID"
}
write_config() {
    local result
    result=$(state write "$RUN_ID" "$1" "$2")
    if [[ $result == changed ]]; then CHANGED=1; fi
}
schedule_rollback() {
    [[ $INIT == systemd ]] || die 'Independent rollback requires a running systemd manager'
    [[ $ROOT == /usr/local/lib/vpsfortify ]] || die 'Install into the trusted system path before applying changes'
    "$PYTHON" -I -S "$ROOT/scripts/trusted.py" "$ROOT"
    local unit=vpsfortify-rollback-$RUN_ID
    state set "$RUN_ID" timer "$unit"
    systemd-run --quiet --unit="$unit" --on-active="${ROLLBACK_SECONDS}s" \
        --timer-property=AccuracySec=1s "$ROOT/bin/vpsfortify" rollback --run-id "$RUN_ID" --automatic
    systemctl is-active --quiet "$unit.timer" || die 'Rollback timer failed to start'
    state set "$RUN_ID" status staged
}
cancel_timer() {
    local unit load_state
    unit=$(state get "$1" timer 2>/dev/null || true)
    if [[ -n $unit ]]; then
        load_state=$(systemctl show -p LoadState --value "$unit.timer") || return 1
        [[ $load_state == not-found ]] && return 0
        systemctl stop "$unit.timer"
    fi
}
rollback_run() {
    local run=$1 services s nft_runtime status active enabled
    status=$(state get "$run" status)
    [[ $status == rolled-back ]] && return 0
    [[ ${AUTOMATIC:-0} == 0 || $status != committed ]] || return 0
    nft_runtime=$(state get "$run" nft_runtime 2>/dev/null || true)
    state restore "$run" || return 1
    if [[ $nft_runtime == created ]]; then
        if nft list table inet vpsfortify >/dev/null 2>&1; then nft delete table inet vpsfortify || return 1; fi
    elif [[ $nft_runtime == replaced ]]; then
        nft -f "/var/lib/vpsfortify/runs/$run/nft-restore.nft" || return 1
    fi
    systemctl daemon-reload || return 1
    services=$(state get "$run" services) || return 1
    while IFS=$'\t' read -r s active enabled; do
        [[ -n $s ]] || continue
        if [[ $s == ssh.service || $s == sshd.service ]]; then
            /usr/sbin/sshd -t || return 1
            systemctl reload "$s" || return 1
        elif [[ $s != vpsfortify-firewall.service && $active == active ]]; then
            systemctl restart "$s" || return 1
        fi
        if [[ $active != active ]] && systemctl is-active --quiet "$s"; then systemctl stop "$s" || return 1; fi
        if [[ $enabled == enabled ]]; then
            systemctl enable "$s" || return 1
        elif [[ $enabled == disabled || $enabled == not-found || -z $enabled ]]; then
            if systemctl is-enabled --quiet "$s"; then systemctl disable "$s" || return 1; fi
        fi
    done < <("$PYTHON" -I -S -c 'import json,sys; print("\n".join("\t".join((r["name"],r["active"],r["enabled"])) for r in json.load(sys.stdin)))' <<<"$services")
    state set "$run" status rolled-back || return 1
    cancel_timer "$run" || return 1
    log ROLLBACK "Restored transaction $run; installed packages are retained"
}
abort_run() {
    local code=$?
    trap - ERR INT TERM EXIT
    if [[ -n ${RUN_ID:-} && ${COMPLETED:-0} != 1 ]]; then
        log FAIL 'Operation interrupted or failed; attempting configuration rollback'
        rollback_run "$RUN_ID" || log FAIL "Rollback incomplete: inspect $RUN_ID; independent timer remains available"
    fi
    rm -rf -- "$WORK"
    ((code != 0)) || code=1
    exit "$code"
}
