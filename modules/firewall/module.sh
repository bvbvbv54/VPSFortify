#!/usr/bin/env bash
firewall_detect() { have nft || have ufw || have firewall-cmd; }
firewall_audit() {
    local output status=WARN manager=none
    if have ufw && output=$(probe ufw status verbose) && grep -q '^Status: active' <<<"$output"; then
        manager=ufw
    elif have firewall-cmd && probe firewall-cmd --state >/dev/null; then
        manager=firewalld
        output=$(probe firewall-cmd --list-all-zones || true)
    elif have nft && output=$(probe nft list ruleset); then
        manager=nftables
    else
        output='Cannot inspect an active firewall'
        status=UNKNOWN
    fi
    finding FW-POLICY firewall critical "$status" 'Host firewall effective policy' 'Reviewed IPv4/IPv6 ingress and forwarding policy' "$manager: $output" 'ufw status / firewall-cmd / nft list ruleset' 'Review complete rule ordering and required traffic' 'Local rules do not prove external reachability; cloud firewall unknown'
    if have nft && probe nft list table inet vpsfortify >"$WORK/firewall-observed"; then
        if "$PYTHON" -I -S "$ROOT/modules/firewall/verify.py"; then status=PASS; else status=FAIL; fi
        finding FW-MANAGED firewall high "$status" 'Managed firewall runtime structure' 'inet input/forward drop policies and connection/loopback/ICMP rules' "$status" 'nft JSON semantic inspection' 'Reapply a reviewed firewall plan' 'Other host or provider rules may block allowed traffic; application port need is administrator supplied'
    fi
    finding FW-CLOUD firewall medium UNKNOWN 'Provider firewall' 'Independently inspected provider policy' uninspected 'No provider integration configured' 'Review provider console and externally test approved service ports' 'No internet reachability conclusion from local inspection'
}
firewall_plan() { printf 'Firewall: dedicated dual-stack nftables table and boot service; refuses existing unmanaged rules, containers, routing or other managers. Requires explicit application-port review and fresh SSH confirmation.\n'; }
firewall_preflight() {
    [[ $FIREWALL_REVIEWED == yes ]] || die 'Set FIREWALL_REVIEWED=yes only after reviewing all required application ports'
    [[ -n $ADMIN_USER ]] || die 'Firewall requires ADMIN_USER and a fresh SSH connection'
    ssh_preflight
    have nft || die 'nftables must already be installed; no automatic firewall manager installation'
    local service ufw_state
    if have ufw; then
        ufw_state=$(ufw status) || die 'Cannot determine UFW runtime policy'
        grep -q '^Status: inactive$' <<<"$ufw_state" || die 'Active UFW policy requires its own reviewed adapter'
    elif systemctl is-active --quiet ufw.service; then
        die 'Cannot inspect an active UFW service'
    fi
    for service in firewalld nftables docker containerd podman kubelet; do
        systemctl is-active --quiet "$service" && die "Firewall compatibility review required: $service is active"
    done
    systemctl is-enabled --quiet nftables.service && die 'An enabled nftables boot manager requires manual persistence review'
    [[ $(sysctl -n net.ipv4.ip_forward) == 0 && $(sysctl -n net.ipv6.conf.all.forwarding) == 0 ]] || die 'Routing/forwarding requires manual firewall design'
    local interfaces rules tables
    interfaces=$(ip -o link show) || die 'Cannot inspect network interfaces'
    grep -Eq ' (docker|br-|cni|virbr|tun|wg|veth)' <<<"$interfaces" && die 'Bridge, container or VPN interfaces require manual review'
    tables=$(nft list tables)
    [[ -z $tables || $tables == 'table inet vpsfortify' ]] || die 'Existing unmanaged nftables tables must be reviewed; no rules will be flushed'
    if have iptables-save; then
        rules=$(iptables-save) || die 'Cannot inspect IPv4 iptables rules'
        grep -q '^-A ' <<<"$rules" && die 'Existing iptables rules require manual review'
    fi
    if have ip6tables-save; then
        rules=$(ip6tables-save) || die 'Cannot inspect IPv6 iptables rules'
        grep -q '^-A ' <<<"$rules" && die 'Existing IPv6 iptables rules require manual review'
    fi
    return 0
}
firewall_backup() { :; }
firewall_apply() {
    firewall_preflight
    local rules=$WORK/firewall.nft batch=$WORK/firewall-batch.nft port
    cat >"$rules" <<EOF
table inet vpsfortify {
 chain input {
  type filter hook input priority 0; policy drop;
  iifname "lo" accept
  ct state established,related accept
  ct state invalid drop
  meta l4proto icmp accept
  meta l4proto ipv6-icmp accept
  tcp dport $SSH_CURRENT_PORT accept
EOF
    IFS=, read -ra ports <<<"$APP_TCP_PORTS"
    for port in "${ports[@]}"; do
        if ((10#$port != 10#$SSH_CURRENT_PORT)); then printf '  tcp dport %s accept\n' "$((10#$port))" >>"$rules"; fi
    done
    IFS=, read -ra ports <<<"$APP_UDP_PORTS"
    for port in "${ports[@]}"; do printf '  udp dport %s accept\n' "$((10#$port))" >>"$rules"; done
    cat >>"$rules" <<'EOF'
 }
 chain forward { type filter hook forward priority 0; policy drop; }
 chain output { type filter hook output priority 0; policy accept; }
}
EOF
    if nft list table inet vpsfortify >"$WORK/old.nft" 2>/dev/null; then
        {
            printf 'delete table inet vpsfortify\n'
            cat "$WORK/old.nft"
        } >"$RUN_DIR/nft-restore.nft"
        state set "$RUN_ID" nft_runtime replaced
        printf 'delete table inet vpsfortify\n' >"$batch"
    else
        state set "$RUN_ID" nft_runtime created
        : >"$batch"
    fi
    cat "$rules" >>"$batch"
    nft --check -f "$batch"
    write_config /etc/nftables.d/vpsfortify.nft "$rules"
    cat >"$WORK/firewall.service" <<'EOF'
[Unit]
Description=VPSFortify reviewed host firewall
Before=network-pre.target
Wants=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/nftables.d/vpsfortify.nft
[Install]
WantedBy=multi-user.target
EOF
    state service "$RUN_ID" vpsfortify-firewall.service
    write_config /etc/systemd/system/vpsfortify-firewall.service "$WORK/firewall.service"
    if ((CHANGED)); then nft -f "$batch"; fi
    systemctl daemon-reload
    systemctl enable vpsfortify-firewall.service
    firewall_verify || die 'Runtime firewall verification failed'
    state set "$RUN_ID" connection_guard "$ADMIN_USER"
}
firewall_verify() {
    "$PYTHON" -I -S "$ROOT/modules/firewall/verify.py" "${SSH_CURRENT_PORT:-}" && systemctl is-enabled --quiet vpsfortify-firewall.service
}
firewall_rollback() { rollback_run "$1"; }
