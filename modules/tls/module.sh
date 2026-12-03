#!/usr/bin/env bash
# shellcheck disable=SC2153
tls_audit() {
    local proxies='' tool
    for tool in caddy nginx apache2 httpd; do have "$tool" && proxies+="$tool "; done
    finding TLS-PROXY tls medium WARN 'Reverse proxy availability' 'Reviewed HTTPS termination' "${proxies:-none detected}" 'Executable discovery only; no application configuration read' 'Review certificate renewal, hostname, expiry and backend bindings in an approved scope' 'No DNS, routing, certificates or application files modified'
    if [[ -z $TLS_HOST ]]; then
        finding TLS-CERTIFICATE tls high UNKNOWN 'TLS endpoint verification' 'Valid chain, hostname and expiry' 'No endpoint supplied or queried' 'Explicit endpoint selection guard' 'Set TLS_HOST and optionally TLS_PORT for an approved active TLS check' 'No TLS endpoint conclusion from executable presence'
        return
    fi
    local record output
    if ! output=$("$PYTHON" -I -S "$ROOT/modules/tls/endpoint.py" "$TLS_HOST" "$TLS_PORT"); then
        finding TLS-CERTIFICATE tls high UNKNOWN 'TLS endpoint verification' 'Completed bounded endpoint check' 'Probe failed' 'TLS probe execution status' 'Review resolver and system trust capabilities' 'No endpoint result available'
        return
    fi
    while IFS= read -r record; do
        printf '%s\n' "$record" >>"$FINDINGS"
    done <<<"$output"
}
