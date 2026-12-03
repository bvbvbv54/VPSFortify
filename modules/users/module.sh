#!/usr/bin/env bash
users_audit() {
    local accounts status=PASS sudoers
    accounts=$(awk -F: '$3==0{print $1}' /etc/passwd | paste -sd, -)
    [[ $accounts == root ]] || status=FAIL
    finding IAM-UID0 users critical "$status" 'UID zero accounts' root "$accounts" 'Numeric UID inventory from local passwd database' 'Investigate additional UID zero accounts; preserve legitimate access' 'Directory-service identities require separate review'
    sudoers=$(getent group sudo wheel 2>/dev/null | cut -d: -f1,4 || true)
    finding IAM-ADMINS users medium WARN 'Privileged group membership inventory' 'Administrator-approved members' "$sudoers" 'getent group sudo wheel' 'Review memberships and sudo -l for each administrative identity' 'Group membership does not fully describe sudo policy'
    local user home uid shell keyfile fingerprints perms key_count total unique
    while IFS=: read -r user _ uid _ _ home shell; do
        [[ $uid == 0 || $uid -ge 1000 && $uid -lt 65534 ]] || continue
        keyfile=$home/.ssh/authorized_keys
        [[ -r $keyfile ]] || continue
        fingerprints=$(probe ssh-keygen -lf "$keyfile" || true)
        status=WARN
        [[ -n $fingerprints ]] || status=FAIL
        # Only fingerprints and comments, never public-key payloads or private material.
        finding "IAM-KEYS-$user" users high "$status" 'Authorized-key fingerprint inventory' 'Approved unique fingerprints' "$fingerprints" 'ssh-keygen -lf conventional authorized_keys' 'Compare against a trusted out-of-band inventory' 'Custom AuthorizedKeysFile/Command, CA and Match-based authorization require separate review; comments may be untrusted'
        perms=$(stat -c '%a %U' "$keyfile" "$home/.ssh" 2>/dev/null || true)
        if "$PYTHON" -I -S "$ROOT/modules/ssh/permissions.py" "$home" "$keyfile" "$uid" >/dev/null 2>&1; then status=PASS; else status=FAIL; fi
        finding "IAM-KEYPERMS-$user" users high "$status" 'SSH path ownership and permissions' 'No unsafe symlinks or group/world write; key file 0600' "$perms" 'lstat of home ancestors, .ssh and key file' 'Review ownership and modes; avoid recursive changes' 'Conventional local key location only'
        total=$(awk 'NF{n++} END{print n+0}' <<<"$fingerprints")
        unique=$(awk 'NF{print $2}' <<<"$fingerprints" | sort -u | wc -l)
        status=PASS
        [[ $total -eq $unique ]] || status=WARN
        finding "IAM-DUPKEYS-$user" users medium "$status" 'Duplicate authorized keys' 'Unique public-key fingerprints' "total=$total unique=$unique" 'Fingerprint comparison' 'Review duplicated entries and key restrictions before removing anything' 'Repeated keys can have intentionally different options'
    done </etc/passwd
}
