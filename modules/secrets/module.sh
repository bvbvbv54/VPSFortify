#!/usr/bin/env bash
secrets_audit() {
    local file observed status mask
    for file in /etc/shadow /etc/gshadow /etc/sudoers /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_rsa_key; do
        [[ -e $file ]] || continue
        observed=$(stat -c '%a %U:%G' "$file" 2>/dev/null || true)
        status=PASS
        mask=0027
        [[ $file != /etc/ssh/*_key ]] || mask=0077
        if [[ -L $file || $(stat -c '%u' "$file") != 0 ]] || [[ -n $(find "$file" -maxdepth 0 -perm /"$mask" -print 2>/dev/null) ]]; then status=FAIL; fi
        finding "FS-$(basename "$file")" secrets high "$status" 'Sensitive system-file metadata' 'Root owner; no world or group-write bits; SSH private keys have no group bits' "$observed" 'lstat ownership and permission-bit inspection; no file content read' 'Review owner and mode for this file individually' 'Read-only group access for shadow/sudoers may be legitimate; ACLs and application secrets require separate scoped review'
    done
    local output
    output=$(find /usr/bin /usr/sbin -xdev -maxdepth 1 -type f -perm /6000 -printf '%m %u %p\n' 2>/dev/null | head -100 || true)
    finding FS-PRIVILEGED secrets medium WARN 'SUID/SGID executable inventory' 'Approved privileged executables' "$output" 'Bounded metadata-only find under /usr/bin and /usr/sbin' 'Compare against a trusted package baseline' 'No application trees scanned; inventory is intentionally scoped'
    if have getcap; then
        output=$(probe getcap /usr/bin/ping /usr/bin/traceroute /usr/bin/mtr-packet || true)
        finding FS-CAPABILITIES secrets medium WARN 'Selected file capabilities' 'Approved capabilities' "$output" 'getcap on selected network tools' 'Review package-provided privileges' 'Not a filesystem-wide capability scan'
    fi
}
