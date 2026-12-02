#!/usr/bin/env bash
exposure_audit() {
    local output
    if ! have ss; then
        finding NET-LISTEN exposure high UNSUPPORTED 'Socket inventory' 'ss available' absent 'Tool discovery' 'Install iproute2 explicitly' 'Exposure cannot be assessed'
        return
    fi
    output=$(probe ss -H -lntup || true)
    finding NET-LISTEN exposure medium WARN 'Listening TCP/UDP endpoints' 'Approved listener/process/address inventory' "$output" 'ss -H -lntup' 'Review wildcard bindings; keep databases and administrative endpoints private' 'Public binding is not independently verified internet reachability; process data may require root'
    output=$(probe ss -H -ntup state established | head -100 || true)
    finding NET-CONNECTIONS exposure low WARN 'Established connection inventory' 'Reviewed active peer/process inventory' "$output" 'ss established sockets, bounded to 100 entries' 'Investigate unexpected peers with workload context' 'Connections are a point-in-time observation, not proof of compromise'
    local containers=none tool
    for tool in docker podman; do
        if have "$tool"; then containers="$tool detected; automatic socket queries avoided"; fi
    done
    finding NET-CONTAINERS exposure medium WARN 'Container exposure' 'Reviewed published ports and packet traversal' "$containers" 'Container command discovery' 'Review runtime published ports and host firewall traversal' 'Container control sockets are not opened during audit'
}
