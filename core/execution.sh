#!/usr/bin/env bash
# shellcheck disable=SC2153
KNOWN_MODULES=ssh,users,firewall,fail2ban,updates,exposure,sandboxing,secrets,tls,integrity,recovery,backups,monitoring
module_list() {
    local input=$1 module seen=,
    [[ -n $input && $input != *, && $input != ,* && $input != *,,* ]] || die 'Module selection must be a nonempty comma-separated list'
    IFS=, read -ra selected <<<"$input"
    for module in "${selected[@]}"; do
        [[ ,$KNOWN_MODULES, == *,"$module",* && -n $module ]] || die "Unknown module: $module"
        [[ $seen != *,"$module",* ]] || die "Duplicate module: $module"
        seen+="$module,"
    done
}
run_audit() {
    local modules=${1:-$KNOWN_MODULES} module started=$SECONDS
    module_list "$modules"
    : >"$FINDINGS"
    for module in "${selected[@]}"; do
        log RUNNING "Auditing $module"
        "${module}_audit"
    done
    "$PYTHON" -I -S "$ROOT/reporting/report.py" render "$FINDINGS" "$FORMAT"
    local result=0
    "$PYTHON" -I -S "$ROOT/reporting/report.py" exit "$FINDINGS" || result=$?
    case $result in
        0) log PASS "Audit completed in $((SECONDS - started)) seconds" ;;
        2) log WARN 'Audit completed with findings requiring review' ;;
        3) log UNKNOWN 'Audit incomplete; unavailable observations are not passes' ;;
        *) log FAIL 'Audit execution failed' ;;
    esac
    return "$result"
}
plan_run() {
    module_list "$MODULES"
    local module
    printf 'VPSFortify plan: profile=%s OS=%s %s support=%s init=%s\n' "$PROFILE" "$OS_ID" "$OS_VERSION" "$SUPPORT" "$INIT"
    for module in "${selected[@]}"; do
        if declare -F "${module}_plan" >/dev/null; then "${module}_plan"; else printf '%s: assessment only; no apply operation\n' "$module"; fi
    done
    printf 'Backups precede configuration writes. Rollback deadline: %s seconds. No automatic reboots. Package operations are not fully reversible.\n' "$ROLLBACK_SECONDS"
}
harden_run() {
    plan_run
    [[ $DRY_RUN == 0 ]] || return 0
    [[ $APPROVE == yes ]] || die 'Review plan then use --approve to apply'
    [[ $PROFILE != strict || $STRICT_REVIEWED == yes ]] || die 'Strict profile requires individual compatibility review and STRICT_REVIEWED=yes'
    [[ $SUPPORT != unsupported ]] || die 'Unsupported distribution; no changes applied'
    module_list "$MODULES"
    local module
    for module in "${selected[@]}"; do
        declare -F "${module}_apply" >/dev/null || die "Module $module is assessment-only"
    done
    # All connectivity prerequisites must pass before creating a transaction.
    if [[ ,$MODULES, == *,ssh,* || ,$MODULES, == *,firewall,* ]]; then ssh_preflight; fi
    [[ ,$MODULES, != *,firewall,* ]] || firewall_preflight
    [[ $INIT == systemd ]] || die 'Apply requires systemd for bounded rollback'
    lock_state
    begin_run
    trap abort_run ERR INT TERM EXIT
    local previous_format=$FORMAT
    FORMAT=json
    run_audit "$KNOWN_MODULES" >"$RUN_DIR/before.json" || [[ $? == 2 || $? == 3 ]]
    cp "$FINDINGS" "$RUN_DIR/before.jsonl"
    FORMAT=$previous_format
    schedule_rollback
    # Capture selected modules again: audits intentionally use the same validated dispatcher.
    module_list "$MODULES"
    local index=0 count=${#selected[@]}
    for module in "${selected[@]}"; do
        CHANGED=0
        state append "$RUN_ID" modules "$module"
        log RUNNING "$module ($((index + 1))/$count)"
        "${module}_apply"
        "${module}_verify" || die "$module verification failed"
        state append "$RUN_ID" checks "$module:verified"
        index=$((index + 1))
        log PASS "$module: verified; $index/$count operations complete"
    done
    FORMAT=json
    run_audit "$KNOWN_MODULES" >"$RUN_DIR/after.json" || [[ $? == 2 || $? == 3 ]]
    cp "$FINDINGS" "$RUN_DIR/after.jsonl"
    "$PYTHON" -I -S "$ROOT/reporting/report.py" compare "$RUN_DIR/before.jsonl" "$RUN_DIR/after.jsonl" >"$RUN_DIR/comparison.json"
    FORMAT=$previous_format
    local guard
    guard=$(state get "$RUN_ID" connection_guard 2>/dev/null || true)
    if [[ -n $guard ]]; then
        state set "$RUN_ID" status awaiting-connection
        log WARN "Rollback remains armed for $ROLLBACK_SECONDS seconds. Open a separate SSH connection as $guard and run:"
        printf 'sudo --preserve-env=SSH_CONNECTION /usr/local/bin/vpsfortify confirm --run-id %s --token %s\n' "$RUN_ID" "$(state get "$RUN_ID" token)"
    else
        state set "$RUN_ID" status committed
        cancel_timer "$RUN_ID"
    fi
    COMPLETED=1
    trap - ERR INT TERM EXIT
    trap 'rm -rf -- "$WORK"' EXIT
    log PASS "Configuration operation completed; transaction $RUN_ID"
}
confirm_run() {
    lock_state
    [[ -n $RUN_ARG && -n $TOKEN ]] || die 'confirm requires --run-id and --token'
    [[ $(state get "$RUN_ARG" status) == awaiting-connection ]] || die 'Transaction is not awaiting confirmation'
    [[ $TOKEN == "$(state get "$RUN_ARG" token)" ]] || die 'Invalid confirmation token'
    local admin original unit modules module
    admin=$(state get "$RUN_ARG" connection_guard)
    [[ ${SUDO_USER:-} == "$admin" && -n ${SSH_CONNECTION:-} ]] || die 'Confirmation requires sudo through the selected administrative SSH account'
    original=$(state get "$RUN_ARG" original_connection)
    [[ -n $original && $SSH_CONNECTION != "$original" ]] || die 'A separate SSH connection is required'
    unit=$(state get "$RUN_ARG" timer)
    systemctl is-active --quiet "$unit.timer" || die 'Rollback timer is no longer active; inspect transaction'
    ADMIN_USER=$admin
    ssh_context || die 'Invalid confirmation connection context'
    modules=$(state get "$RUN_ARG" modules)
    while IFS= read -r module; do
        case $module in ssh | firewall | fail2ban | updates) "${module}_verify" || die "$module verification failed; rollback remains armed" ;; esac
    done < <("$PYTHON" -I -S -c 'import json,sys;print("\n".join(json.load(sys.stdin)))' <<<"$modules")
    state set "$RUN_ARG" status committed
    cancel_timer "$RUN_ARG"
    log PASS "Committed $RUN_ARG after separate administrative SSH connection"
}
