#!/usr/bin/env bash
tui_choose() {
    local prompt=$1 index=0 key extra i
    shift
    local choices=("$@")
    if have whiptail && [[ ${TERM:-dumb} != dumb ]]; then
        local args=()
        for i in "${!choices[@]}"; do args+=("$i" "${choices[$i]}"); done
        whiptail --title VPSFORTIFY --menu "$prompt" 22 78 12 "${args[@]}" 3>&1 1>&2 2>&3
        return
    fi
    if [[ ${TERM:-dumb} != dumb ]]; then
        while true; do
            printf '\033[H\033[2J%s\nArrow keys to move, Enter to select.\n' "$prompt" >&2
            for i in "${!choices[@]}"; do
                if ((i == index)); then printf '> %s\n' "${choices[$i]}" >&2; else printf '  %s\n' "${choices[$i]}" >&2; fi
            done
            IFS= read -rsn1 key || return 1
            case $key in
                $'\e')
                    IFS= read -rsn2 -t 0.2 extra || true
                    case $extra in '[A') index=$(((index + ${#choices[@]} - 1) % ${#choices[@]})) ;; '[B') index=$(((index + 1) % ${#choices[@]})) ;; esac
                    ;;
                '')
                    printf '%s\n' "$index"
                    return
                    ;;
                [0-9]) if ((key < ${#choices[@]})); then
                    printf '%s\n' "$key"
                    return
                fi ;;
            esac
        done
    fi
    printf '%s\n' "$prompt" >&2
    for i in "${!choices[@]}"; do printf '%s) %s\n' "$i" "${choices[$i]}" >&2; done
    read -r index
    [[ $index =~ ^[0-9]+$ ]] && ((index < ${#choices[@]})) || return 1
    printf '%s\n' "$index"
}
tui_custom() {
    local module response list='' chosen
    local names=(ssh firewall fail2ban updates sandboxing monitoring)
    if have whiptail && [[ ${TERM:-dumb} != dumb ]]; then
        local args=()
        for module in "${names[@]}"; do args+=("$module" "$module control" OFF); done
        chosen=$(whiptail --separate-output --checklist 'Select reviewed modules' 20 78 10 "${args[@]}" 3>&1 1>&2 2>&3) || return
        MODULES=$(paste -sd, - <<<"$chosen")
    else
        for module in "${names[@]}"; do
            read -r -p "[ ] Select $module? [y/N] " response
            [[ $response != y ]] || list+="${list:+,}$module"
        done
        MODULES=$list
    fi
    [[ -n $MODULES ]] || return 0
    tui_configure
}
tui_configure() {
    local path
    read -r -p 'Reviewed configuration file path (blank to view plan only): ' path
    [[ -z $path ]] || config_load "$path"
    config_validate
    plan_run
    local answer
    read -r -p 'Apply this reviewed plan? Type APPLY: ' answer
    [[ $answer == APPLY ]] || return 0
    APPROVE=yes
    harden_run
}
tui_main() {
    local choice response
    while true; do
        choice=$(tui_choose 'VPSFORTIFY — Linux Server Hardening & Security Toolkit' \
            '[00] Exit' '[01] Recommended Automatic Hardening' '[02] Custom Hardening' \
            '[03] Post-Breach Recovery Assessment' '[04] Read-Only Security Audit' \
            '[05] System Updates & Maintenance' '[06] Application Service Hardening' \
            '[07] Backup & Rollback Management' '[08] Security Monitoring' \
            '[09] Generate Security Report' '[10] System Security Information' '[11] Integrated Security Scanning') || return 0
        case $choice in
            0) return 0 ;;
            1)
                MODULES=ssh,firewall,fail2ban,updates
                tui_configure
                ;;
            2) tui_custom ;;
            3) recovery_command assess || true ;;
            4) run_audit "$KNOWN_MODULES" || true ;;
            5) updates_command check || true ;;
            6)
                MODULES=sandboxing
                tui_configure
                ;;
            7) if [[ -d /var/lib/vpsfortify ]]; then state list; else printf 'No backups yet\n'; fi ;;
            8) monitoring_audit ;;
            9)
                FORMAT=markdown
                run_audit "$KNOWN_MODULES" || true
                FORMAT=terminal
                ;;
            10) printf '%s %s | %s | %s | %s | %s\n' "$OS_ID" "$OS_VERSION" "$ARCH" "$INIT" "$PACKAGE_MANAGER" "$VIRT" ;;
            11) tui_scanner ;;
        esac
        read -r -p 'Press Enter to return to menu ' response
    done
}
tui_scanner() {
    local choice
    choice=$(tui_choose 'Security Scanner — installs, database updates and scans are separate' \
        '[00] Back' '[01] Quick native audit' '[02] Approved external scanner jobs' '[03] Post-breach native assessment' \
        '[04] Engine inventory and health' '[05] Install or update one engine' '[06] Approved database update job' \
        '[07] Import reviewed YARA-X rules' '[08] Initialize trusted AIDE baseline') || return 0
    case $choice in
        1) "$ROOT/bin/vpsfortify" scanner scan --profile quick ;;
        2) printf 'Review approved jobs: vpsfortify security show\nAdministrator start: sudo vpsfortify security run JOB\nPrivate result: sudo vpsfortify security report JOB\n' ;;
        3) recovery_command assess || true ;;
        4) "$ROOT/bin/vpsfortify" scanner health ;;
        5) printf 'Use CLI: scanner install ENGINE --version VERSION --approve --allow-network\n' ;;
        6) printf 'Use an approved grype-db or clamav-db policy job: sudo vpsfortify security run JOB\n' ;;
        7) printf 'Use CLI: scanner rules-import SOURCE --sha256 HASH --version ID --license ID --coverage TEXT --positive-control FILE --approve\n' ;;
        8) printf 'Use CLI after confirming host cleanliness: scanner aide-baseline --scope PATH --approve\n' ;;
    esac
}
