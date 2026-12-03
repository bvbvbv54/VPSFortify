#!/usr/bin/env bash
ssh_detect() { [[ -x /usr/sbin/sshd ]]; }
ssh_audit() {
    local effective key value expected status
    if ! ssh_detect; then
        finding SSH-000 ssh high UNSUPPORTED 'OpenSSH server unavailable' 'sshd installed' absent 'executable discovery' 'Install OpenSSH if remote access is required' 'No SSH policy assessed'
        return
    fi
    if ! effective=$(sshd_effective); then
        finding SSH-000 ssh critical UNKNOWN 'Cannot read effective SSH policy' 'sshd -T succeeds' unavailable 'sshd -T' 'Run with sufficient read privileges; validate configuration' 'Match contexts may require explicit connection data'
        return
    fi
    while read -r key expected; do
        value=$(awk -v k="$key" '$1==k {$1=""; sub(/^ /,""); print}' <<<"$effective")
        status=FAIL
        [[ $value == "$expected" ]] && status=PASS
        finding "SSH-${key^^}" ssh high "$status" "Effective $key" "$expected" "$value" 'sshd -T with current connection context when available' "Review $key and conflicting drop-ins" 'Other Match blocks, certificates and alternate sshd instances require separate assessment'
    done <<'EOF'
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
pubkeyauthentication yes
permitemptypasswords no
allowagentforwarding no
x11forwarding no
maxauthtries 3
logingracetime 30
clientaliveinterval 300
clientalivecountmax 2
maxstartups 10:30:60
EOF
    local syntax=FAIL
    probe /usr/sbin/sshd -t && syntax=PASS
    finding SSH-SYNTAX ssh high "$syntax" 'SSH syntax' valid "$syntax" 'sshd -t' 'Correct SSH configuration before reload' 'Syntax validation does not prove a new login succeeds'
    local socket=inactive
    have systemctl && socket=$(systemctl is-active ssh.socket 2>/dev/null || true)
    finding SSH-LISTENER ssh info WARN 'SSH listener ownership' 'Reviewed service and socket ownership' "ssh.socket=$socket; ports=$(awk '$1=="port"{print $2}' <<<"$effective" | paste -sd, -)" 'systemctl and sshd -T' 'Review ss -ltnp and socket units before changing ports' 'Configured port may differ from socket-activated listener'
}
ssh_plan() { printf 'SSH: prepend managed policy, validate syntax and current Match context, reload conventional service; fresh connection required. Port migration and socket activation are guarded as unsupported.\n'; }
ssh_preflight() {
    [[ -n $ADMIN_USER && $ADMIN_USER != root ]] || die 'Set a non-root ADMIN_USER'
    id "$ADMIN_USER" >/dev/null 2>&1 || die 'Administrative user does not exist'
    [[ ${SUDO_USER:-} == "$ADMIN_USER" ]] || die 'Run through sudo from the selected administrative user'
    ssh_context || die 'A current SSH connection is required'
    [[ -n $(ss -H -ltn "sport = :$SSH_CURRENT_PORT") ]] || die 'Current SSH port has no measured TCP listener'
    [[ $SSH_PORT == keep || $SSH_PORT == "$SSH_CURRENT_PORT" ]] || die 'Port migration requires a reviewed external migration; retaining current port only'
    [[ $(getent passwd "$ADMIN_USER" | cut -d: -f7) != */nologin ]] || die 'Administrative shell is disabled'
    systemctl is-active --quiet ssh.socket && die 'Socket-activated SSH apply is not yet supported; audit is available'
    local effective authfile home keyfile fingerprints method sudo_permissions
    effective=$(sshd_effective) || die 'Cannot inspect current SSH policy'
    [[ $(awk '$1=="usedns"{print $2}' <<<"$effective") == no ]] || die 'UseDNS-based Match contexts require manual review'
    method=$(awk '$1=="authenticationmethods"{print $2}' <<<"$effective")
    [[ $method == any || $method == publickey ]] || die 'Existing multifactor AuthenticationMethods requires a manual compatibility review'
    [[ $(awk '$1=="authorizedkeyscommand"{print $2}' <<<"$effective") == none ]] || die 'External authorized key provider requires manual review'
    [[ $(awk '$1=="trustedusercakeys"{print $2}' <<<"$effective") == none ]] || die 'SSH CA authentication requires manual review'
    authfile=$(awk '$1=="authorizedkeysfile"{print $2}' <<<"$effective")
    home=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
    case $authfile in
        .ssh/authorized_keys | %h/.ssh/authorized_keys) keyfile=$home/.ssh/authorized_keys ;;
        *) die 'Custom AuthorizedKeysFile requires manual review before apply' ;;
    esac
    [[ -f $keyfile && ! -L $keyfile ]] || die 'No regular authorized_keys file'
    fingerprints=$(ssh-keygen -lf "$keyfile" 2>/dev/null) || die 'No usable administrative public key'
    [[ -n $fingerprints ]] || die 'Administrative key inventory is empty'
    "$PYTHON" -I -S "$ROOT/modules/ssh/permissions.py" "$home" "$keyfile" "$(id -u "$ADMIN_USER")"
    sudo_permissions=$(sudo -n -l -U "$ADMIN_USER") || die 'Cannot inspect administrative sudo privileges'
    grep -Eq '\(ALL( : ALL|:ALL)?\).*NOPASSWD: ALL|\(ALL\).*NOPASSWD: ALL' <<<"$sudo_permissions" || die 'Automatic connection confirmation requires verified passwordless full administration'
    SSH_SERVICE=$(service_ssh) || die 'No active conventional sshd service'
}
ssh_backup() { :; } # write_config performs write-ahead backup before every file change.
ssh_apply() {
    ssh_preflight
    local policy=$WORK/ssh-policy config=$WORK/sshd_config
    cat >"$policy" <<'EOF'
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
MaxStartups 10:30:60
PermitEmptyPasswords no
AllowAgentForwarding no
X11Forwarding no
EOF
    if [[ -n $SSH_ALLOW_USERS ]]; then printf 'AllowUsers %s\n' "${SSH_ALLOW_USERS//,/ }" >>"$policy"; fi
    if [[ $SSH_DISABLE_FORWARDING == yes ]]; then
        printf 'DisableForwarding yes\n' >>"$policy"
    fi
    # First-value semantics: prepend a dedicated include before all vendor/cloud includes.
    printf 'Include /etc/ssh/vpsfortify.conf\n' >"$config"
    sed '\|^Include /etc/ssh/vpsfortify.conf$|d' /etc/ssh/sshd_config >>"$config"
    state service "$RUN_ID" "$SSH_SERVICE"
    write_config /etc/ssh/vpsfortify.conf "$policy"
    write_config /etc/ssh/sshd_config "$config"
    /usr/sbin/sshd -t
    ssh_verify || die 'Effective SSH policy does not match proposed policy'
    if ((CHANGED)); then systemctl reload "$SSH_SERVICE"; fi
    systemctl is-active --quiet "$SSH_SERVICE"
    state set "$RUN_ID" connection_guard "$ADMIN_USER"
}
ssh_verify() {
    local effective k v observed
    effective=$(sshd_effective) || return 1
    while read -r k v; do
        observed=$(awk -v k="${k,,}" '$1==k{$1="";sub(/^ /,"");print}' <<<"$effective")
        [[ $observed == "$v" ]] || return 1
    done </etc/ssh/vpsfortify.conf
}
ssh_rollback() { rollback_run "$1"; }
