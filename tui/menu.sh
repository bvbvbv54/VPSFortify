#!/usr/bin/env bash
tui_choose() {
    local prompt=$1 index=0 key extra i height width=${COLUMNS:-80}
    shift
    local choices=("$@")
    if [[ -z ${COLUMNS:-} && -t 2 ]]; then
        read -r height width < <(stty size <&2 2>/dev/null) || width=80
    fi
    [[ $width =~ ^[0-9]{1,3}$ ]] || width=80
    ((width >= 32)) || width=32
    ((width <= 100)) || width=100
    while true; do
        if [[ ${TERM:-dumb} != dumb && -t 2 ]]; then printf '\033[H\033[2J' >&2; fi
        printf 'VPSFortify 0.1.0-alpha.2\n' >&2
        if ((width < 43)); then
            printf 'Linux host auditing,\nhardening and recovery\n' >&2
        else
            printf 'Linux host auditing, hardening and recovery\n' >&2
        fi
        printf '\n%.*s\n\n' "$width" "$prompt" >&2
        for i in "${!choices[@]}"; do
            if ((i == index)); then key='>'; else key=' '; fi
            printf '%s %d  %.*s\n' "$key" "$i" "$((width - 5))" "${choices[$i]}" >&2
        done
        printf '\nNumber or arrows + Enter\nq to return: ' >&2
        if [[ ${TERM:-dumb} == dumb || ! -t 0 ]]; then
            IFS= read -r key || return 1
        else
            IFS= read -rsn1 key || return 1
            if [[ $key == $'\e' ]]; then
                extra=''
                IFS= read -rsn2 -t 0.2 extra || true
                case $extra in
                    '[A') index=$(((index + ${#choices[@]} - 1) % ${#choices[@]})) ;;
                    '[B') index=$(((index + 1) % ${#choices[@]})) ;;
                    '') return 1 ;;
                esac
                continue
            fi
            if [[ $key =~ ^[0-9]$ ]]; then
                index=$key
                IFS= read -r extra || return 1
                [[ -z $extra ]] || continue
                key=$index
            fi
        fi
        case $key in
            q | Q) return 1 ;;
            '') key=$index ;;
        esac
        if [[ $key =~ ^[0-9]$ ]] && ((key < ${#choices[@]})); then
            printf '\n' >&2
            printf '%s\n' "$key"
            return 0
        fi
        printf '\nSelect a listed number.\n' >&2
    done
}

tui_configure() {
    local profile=$1 path answer
    local args=(--profile "$profile")
    IFS= read -r -p 'Configuration file (blank uses profile defaults): ' path || return 0
    [[ -z $path ]] || args+=(--config "$path")
    "$ROOT/bin/vpsfortify" plan "${args[@]}" || return 0
    printf '\nExperimental apply. Keep provider console access available.\n'
    IFS= read -r -p 'Type APPLY to authorize this plan, or Enter to return: ' answer || return 0
    [[ $answer == APPLY ]] || return 0
    "$ROOT/bin/vpsfortify" harden "${args[@]}" --approve || true
}

tui_profiles() {
    local choice
    choice=$(tui_choose 'Hardening profiles (experimental)' 'Back' 'Recommended controls' 'Strict controls' 'Custom configuration') || return 0
    case $choice in
        1) tui_configure recommended ;;
        2) tui_configure strict ;;
        3) tui_configure custom ;;
    esac
}

tui_preview() {
    local path
    IFS= read -r -p 'Configuration file (blank uses recommended profile): ' path || return 0
    if [[ -n $path ]]; then
        "$ROOT/bin/vpsfortify" plan --config "$path" || true
    else
        "$ROOT/bin/vpsfortify" plan || true
    fi
}

tui_scanner() {
    local choice
    choice=$(tui_choose 'Security scanners' 'Back' 'Engine registry' 'Native quick assessment' 'Approved job policy') || return 0
    case $choice in
        1) "$ROOT/bin/vpsfortify" scanner list --format terminal || true ;;
        2) "$ROOT/bin/vpsfortify" scanner scan --profile quick || true ;;
        3) "$ROOT/bin/vpsfortify" security show || true ;;
    esac
}

tui_schedule() {
    local choice
    choice=$(tui_choose 'Scheduled assessments' 'Back' 'Native audit timer status' 'Approved scanner schedules') || return 0
    case $choice in
        1) "$ROOT/bin/vpsfortify" monitor status || true ;;
        2) "$ROOT/bin/vpsfortify" security show || true ;;
    esac
}

tui_reports() {
    local choice fmt
    choice=$(tui_choose 'Findings and reports: current assessment' 'Back' 'Terminal summary' 'JSON' 'Markdown' 'HTML') || return 0
    case $choice in 1) fmt=terminal ;; 2) fmt=json ;; 3) fmt=markdown ;; 4) fmt=html ;; *) return 0 ;; esac
    "$ROOT/bin/vpsfortify" report --format "$fmt" || true
}

tui_recovery() {
    local choice id answer
    choice=$(tui_choose 'Backup and recovery' 'Back' 'List configuration transactions' 'Recovery assessment' 'Rebuild guidance' 'Restore a transaction (root)') || return 0
    case $choice in
        1) "$ROOT/bin/vpsfortify" backup list || true ;;
        2) "$ROOT/bin/vpsfortify" recover assess || true ;;
        3) "$ROOT/bin/vpsfortify" recover plan || true ;;
        4)
            IFS= read -r -p 'Transaction ID (blank cancels): ' id || return 0
            [[ -n $id ]] || return 0
            IFS= read -r -p 'Type RESTORE to authorize configuration restoration: ' answer || return 0
            [[ $answer == RESTORE ]] || return 0
            "$ROOT/bin/vpsfortify" rollback --run-id "$id" || true
            ;;
    esac
}

tui_diagnostics() {
    printf 'Platform: %s %s\nArchitecture: %s\nInit: %s\nPackage manager: %s\nCompatibility: %s\n\n' \
        "$OS_ID" "$OS_VERSION" "$ARCH" "$INIT" "$PACKAGE_MANAGER" "$SUPPORT"
    printf 'Configuration precedence: defaults, profile, --config file, --module.\n'
    printf 'Use Configuration preview to validate a file and inspect its plan.\n'
    printf 'Documentation: docs/README.md; command reference: vpsfortify --help\n'
}

tui_main() {
    local choice response
    while true; do
        choice=$(tui_choose 'Experimental alpha — select a workflow' \
            'Exit' 'Host assessment' 'Hardening profiles' 'Configuration preview' \
            'Security scanners' 'Scheduled assessments' 'Findings and reports' \
            'Backup and recovery' 'Configuration and diagnostics') || return 0
        case $choice in
            0) return 0 ;;
            1) "$ROOT/bin/vpsfortify" audit || true ;;
            2) tui_profiles ;;
            3) tui_preview ;;
            4) tui_scanner ;;
            5) tui_schedule ;;
            6) tui_reports ;;
            7) tui_recovery ;;
            8) tui_diagnostics ;;
        esac
        IFS= read -r -p 'Press Enter to return: ' response || return 0
    done
}
