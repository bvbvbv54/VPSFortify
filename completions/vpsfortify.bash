# Bash completion. Does not execute scans, inspect hosts or request privileges.
_vpsfortify() {
    local current=${COMP_WORDS[COMP_CWORD]} previous=${COMP_WORDS[COMP_CWORD - 1]} words
    COMPREPLY=()
    case $previous in
        --config | --container-archive | --scope | --document-scope | --secret-scope | --positive-control)
            compopt -o default
            return
            ;;
        --profile) words='recommended strict custom audit' ;;
        --format) words='terminal json markdown html' ;;
        --module) words='ssh users firewall fail2ban updates exposure sandboxing secrets tls integrity recovery backups monitoring' ;;
        *)
            case ${COMP_WORDS[1]:-} in
                scanner)
                    if ((COMP_CWORD == 2)); then
                        words='list health scan install remove update rules-import aide-baseline'
                    else words='--help --format --profile --engines --scope'; fi
                    ;;
                security) words='show validate apply run report disable revoke accounts-install accounts-remove --help' ;;
                backup) words='list --help' ;;
                recover) words='assess preserve plan --help' ;;
                updates) words='check apply --refresh --approve --help' ;;
                monitor) words='status baseline enable disable --approve --help' ;;
                *) words='audit verify status report plan harden confirm backup rollback recover updates monitor scanner security menu --help --version --no-color --quiet --non-interactive' ;;
            esac
            ;;
    esac
    if [[ $previous == --profile && ${COMP_WORDS[1]:-} == scanner ]]; then words='quick full post-breach custom'; fi
    mapfile -t COMPREPLY < <(compgen -W "$words" -- "$current")
}
complete -F _vpsfortify vpsfortify
