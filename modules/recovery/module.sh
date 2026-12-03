#!/usr/bin/env bash
recovery_audit() {
    finding REC-TRUST recovery critical WARN 'Post-breach system trust' 'Trusted clean rebuild when root compromise is suspected' 'Live system observations only' 'Trust-boundary assessment' 'Preserve evidence, rebuild from trusted image, rotate secrets from trusted device, restore validated data' 'A passing audit cannot exclude compromise or restore trust'
    local output
    output=$(probe systemctl list-timers --all --no-pager --plain | head -70 || true)
    finding REC-TIMERS recovery medium WARN 'Scheduled systemd timer inventory' 'Administrator-approved timers' "$output" 'systemctl list-timers; no unit configuration content' 'Investigate unexpected timers with forensic context' 'Timer names are observations, not proof of malicious persistence'
}
recovery_command() {
    case ${1:-assess} in
        assess) run_audit 'ssh,users,exposure,secrets,recovery,integrity' ;;
        preserve)
            [[ $APPROVE == yes ]] || die 'Evidence collection requires --approve; output may contain sensitive metadata'
            lock_state
            begin_run
            local evidence=$RUN_DIR/evidence
            mkdir -m 700 "$evidence"
            date -u +%FT%TZ >"$evidence/collected-utc.txt"
            getent passwd >"$evidence/accounts.txt"
            # Process arguments and environments can contain secrets: do not collect them.
            ps -eo pid,ppid,uid,gid,comm,lstart >"$evidence/processes.txt"
            ss -ntup >"$evidence/connections.txt"
            systemctl list-units --all --no-pager >"$evidence/units.txt"
            systemctl list-timers --all --no-pager >"$evidence/timers.txt"
            journalctl -u ssh.service -u sshd.service --since '24 hours ago' -n 3000 --no-pager >"$evidence/authentication.txt"
            "$PYTHON" -I -S "$ROOT/modules/monitoring/snapshot.py" snapshot >"$evidence/security-snapshot.json"
            (
                cd "$evidence" || exit
                sha256sum ./*.txt ./*.json >SHA256SUMS
            )
            chmod 600 "$evidence/"*
            state set "$RUN_ID" status evidence-preserved
            log WARN "Evidence stored locally in $evidence; protect it, do not publish it; live evidence may be untrustworthy"
            ;;
        plan)
            cat <<'EOF'
Preserve: obtain provider snapshots and trusted external logs; record UTC and hashes.
Assess: review identities, keys, timers, packages and network observations against a trusted baseline.
Contain: obtain an approved containment plan that preserves evidence and recovery access.
Recover: rebuild from a trusted image after suspected root compromise. Rotate all affected credentials from a trusted device, revoke exposed access, review provider IAM, restore validated data only.
Verify: establish new trust separately from control verification; validate backups and independent administrative access.
VPSFortify never deletes suspicious files, kills unknown processes or clears logs automatically.
EOF
            ;;
        *) die 'Use recover assess|preserve|plan' ;;
    esac
}
