#!/usr/bin/env bash
fail2ban_detect() { have fail2ban-client; }
fail2ban_audit() {
    local status=UNKNOWN output=unavailable port=unknown
    if ! fail2ban_detect; then
        finding F2B-HEALTH fail2ban high UNSUPPORTED 'Fail2ban availability' 'Installed when selected' absent 'Executable discovery' 'Install through the package manager after reviewing dependencies' 'No brute-force protection inferred'
        return
    fi
    if output=$(probe fail2ban-client status sshd); then status=PASS; else status=FAIL; fi
    finding F2B-JAIL fail2ban high "$status" 'SSH jail runtime health' 'Active sshd jail' "$output" 'fail2ban-client status sshd' 'Validate jail and inspect service logs' 'A running jail alone does not prove ingestion or effective bans'
    local config=FAIL
    probe fail2ban-client -t >/dev/null && config=PASS
    finding F2B-CONFIG fail2ban medium "$config" 'Fail2ban configuration validity' 'Configuration test succeeds' "$config" 'fail2ban-client -t' 'Correct jail/filter/action configuration' 'No simulated attacks performed'
    local actions ingestion=UNKNOWN backend action port_output
    actions=$(probe fail2ban-client get sshd actions || true)
    port_output=$(sshd_effective | awk '$1=="port"{print $2}' | paste -sd, - || true)
    finding F2B-ACTION fail2ban high WARN 'SSH jail firewall integration' 'Compatible action follows effective SSH listener ports' "actions=$actions; configured ssh ports=$port_output" 'Runtime action inventory and sshd -T' 'Review action properties, actual listener ports, IPv6 and firewall rules' 'Action behavior and ban effectiveness require isolated behavioral tests'
    output=$(probe fail2ban-client get sshd journalmatch || true)
    [[ -n $output ]] && ingestion=WARN
    finding F2B-INGEST fail2ban medium "$ingestion" 'Authentication log ingestion' 'Correct journal match or auth log file' "$output" 'fail2ban-client get sshd journalmatch' 'Review filters against actual authentication events' 'No live login guessing; ingestion not behaviorally proven'
}
fail2ban_plan() { printf 'Fail2ban: configure existing package with systemd SSH jail, detected port and nftables action; SERVICE_REVIEWED=yes is required before a restart on change. Packages are not installed implicitly.\n'; }
fail2ban_backup() { :; }
fail2ban_apply() {
    [[ ${SERVICE_REVIEWED:-no} == yes ]] || die 'Set SERVICE_REVIEWED=yes after reviewing the brief fail2ban service restart'
    fail2ban_detect || die 'Install fail2ban explicitly before applying this module'
    [[ $INIT == systemd ]] || die 'Fail2ban apply requires systemd journal support'
    have nft || die 'Fail2ban nftables action requires nft'
    local port effective
    effective=$(sshd_effective)
    port=$(awk '$1=="port"{print $2}' <<<"$effective" | paste -sd, -)
    [[ -n $port ]] || die 'Cannot detect SSH port'
    # Socket listeners must be checked explicitly, rather than trusting sshd configuration.
    systemctl is-active --quiet ssh.socket && die 'Socket-activated SSH jail configuration requires manual listener review'
    cat >"$WORK/fail2ban.conf" <<EOF
[sshd]
enabled = true
backend = systemd
port = $port
maxretry = 5
findtime = 10m
bantime = 1h
banaction = nftables-multiport
EOF
    state service "$RUN_ID" fail2ban.service
    write_config /etc/fail2ban/jail.d/90-vpsfortify.local "$WORK/fail2ban.conf"
    fail2ban-client -t
    if ((CHANGED)); then systemctl restart fail2ban.service; fi
    fail2ban_verify || die 'Fail2ban runtime jail failed verification'
}
fail2ban_verify() {
    local attempt
    for attempt in 1 2 3 4 5; do
        if systemctl is-active --quiet fail2ban.service && probe fail2ban-client status sshd >/dev/null; then return 0; fi
        sleep 1
    done
    return 1
}
fail2ban_rollback() { rollback_run "$1"; }
