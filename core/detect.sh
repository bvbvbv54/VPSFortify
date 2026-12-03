#!/usr/bin/env bash
detect_system() {
    OS_ID=unknown OS_VERSION=unknown PACKAGE_MANAGER=none INIT=unknown VIRT=unknown
    if [[ -r /etc/os-release ]]; then
        OS_ID=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
        OS_VERSION=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
    fi
    have apt-get && PACKAGE_MANAGER=apt
    have dnf && PACKAGE_MANAGER=dnf
    [[ -d /run/systemd/system ]] && INIT=systemd
    have systemd-detect-virt && VIRT=$(systemd-detect-virt 2>/dev/null || true)
    ARCH=$(uname -m)
    SUPPORT=experimental
    # Tested status is deliberately separate from recognition.
    case $OS_ID in ubuntu | debian | rocky | almalinux | fedora | rhel) ;; *) SUPPORT=unsupported ;; esac
}
ssh_context() {
    local client cport server sport
    [[ -n ${SSH_CONNECTION:-} ]] || return 1
    read -r client cport server sport <<<"$SSH_CONNECTION"
    valid_port "$sport" && valid_port "$cport" || return 1
    "$PYTHON" -I -S - "$client" "$server" <<'PY' || return 1
import ipaddress, sys
for value in sys.argv[1:]:
    ipaddress.ip_address(value)
PY
    SSH_CURRENT_PORT=$sport
    SSH_CONTEXT="user=$ADMIN_USER,addr=$client,laddr=$server,lport=$sport,host=$client"
}
sshd_effective() {
    if [[ -n ${SSH_CONTEXT:-} ]]; then probe /usr/sbin/sshd -T -C "$SSH_CONTEXT"; else probe /usr/sbin/sshd -T; fi
}
service_ssh() {
    local unit
    for unit in ssh.service sshd.service; do
        if systemctl is-active --quiet "$unit"; then
            printf '%s\n' "$unit"
            return
        fi
    done
    return 1
}
