#!/usr/bin/env bash
integrity_audit() {
    local baseline=/var/lib/vpsfortify/baselines/current.json status=UNKNOWN output='No baseline created'
    if [[ -r $baseline && ! -L $baseline ]]; then
        if output=$("$PYTHON" -I -S "$ROOT/modules/monitoring/snapshot.py" compare "$baseline"); then status=PASS; else status=WARN; fi
    fi
    finding INT-BASELINE integrity high "$status" 'Security configuration drift' 'Reviewed trusted baseline matches' "$output" 'SHA256 and normalized identity/listener snapshots' 'Create a baseline only from a trusted state; investigate changes' 'Local baseline and tools cannot be trusted against root compromise'
}
