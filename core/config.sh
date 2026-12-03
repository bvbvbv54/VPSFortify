#!/usr/bin/env bash
# shellcheck disable=SC2153
# Strict allowlisted data parser. Empty values are valid; whitespace is trimmed.
config_load() {
    local file=$1 line key value n=0
    [[ -f $file && ! -L $file ]] || die "Configuration must be a regular non-symlink file: $file"
    while IFS= read -r line || [[ -n $line ]]; do
        n=$((n + 1))
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^([A-Z_]+)=(.*)$ ]] || die "Malformed configuration line $n"
        key=${BASH_REMATCH[1]}
        value=${BASH_REMATCH[2]}
        case $key in
            MODULES | ADMIN_USER | SSH_PORT | SSH_ALLOW_USERS | SSH_DISABLE_FORWARDING | APP_TCP_PORTS | APP_UDP_PORTS | FIREWALL_REVIEWED | STRICT_REVIEWED | ROLLBACK_SECONDS | SECURITY_UPDATES | SERVICE | SERVICE_REVIEWED | HEALTH_URL | AGE_RECIPIENT | TLS_HOST | TLS_PORT) ;;
            *) die "Unknown configuration key on line $n: $key" ;;
        esac
        [[ $value =~ ^[a-zA-Z0-9_.,/@:+%=-]*$ ]] || die "Invalid configuration value on line $n"
        printf -v "$key" '%s' "$value"
    done <"$file"
}
config_validate() {
    [[ $ADMIN_USER =~ ^[a-z_][a-z0-9_-]*\$?$ || -z $ADMIN_USER ]] || die 'Invalid administrative user'
    if [[ ! $ROLLBACK_SECONDS =~ ^[0-9]{2,3}$ ]] || ((10#$ROLLBACK_SECONDS < 60 || 10#$ROLLBACK_SECONDS > 900)); then die 'Rollback timeout must be 60..900 seconds'; fi
    [[ $SSH_PORT == keep || $SSH_PORT =~ ^[0-9]+$ ]] || die 'SSH_PORT must be keep or a port'
    if [[ $SSH_PORT != keep ]]; then valid_port "$SSH_PORT" || die 'Invalid SSH port'; fi
    local p list seen
    for list in "$APP_TCP_PORTS" "$APP_UDP_PORTS"; do
        seen=,
        [[ -z $list || $list =~ ^[0-9]+(,[0-9]+)*$ ]] || die 'Invalid port list'
        IFS=, read -ra ports <<<"$list"
        for p in "${ports[@]}"; do
            valid_port "$p" || die 'Invalid application port'
            p=$((10#$p))
            [[ $seen != *,"$p",* ]] || die 'Duplicate application port'
            seen+="$p,"
        done
    done
    [[ $SSH_ALLOW_USERS =~ ^[a-zA-Z0-9_,.-]*$ ]] || die 'Invalid SSH allowlist'
    [[ $SECURITY_UPDATES == automatic || $SECURITY_UPDATES == manual ]] || die 'SECURITY_UPDATES must be automatic or manual'
    [[ -z $TLS_HOST || $TLS_HOST =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$ ]] || die 'TLS_HOST must be a DNS hostname'
    valid_port "$TLS_PORT" || die 'Invalid TLS port'
    [[ -z $AGE_RECIPIENT ]] || die 'Encrypted backup export is not yet supported; no encrypted backup is claimed'
}
valid_port() { [[ $1 =~ ^[0-9]{1,5}$ ]] && ((10#$1 > 0 && 10#$1 <= 65535)); }
