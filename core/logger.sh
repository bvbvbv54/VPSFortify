#!/usr/bin/env bash
die() {
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}
log() {
    if [[ ${QUIET:-0} == 1 && $1 != FAIL && $1 != WARN && $1 != ROLLBACK ]]; then return 0; fi
    printf '[%s] %s\n' "$1" "$2" >&2
}
have() { command -v "$1" >/dev/null 2>&1; }
finding() {
    # id, category, risk, status, description, expected, observed, method, remedy, limitation
    "$PYTHON" -I -S "$ROOT/reporting/report.py" finding "$@" >>"$FINDINGS"
    [[ $FORMAT == terminal && ${VERBOSE:-0} == 1 ]] && log "$4" "$1: $5 — $8"
    return 0
}
probe() { timeout 15 "$@" 2>/dev/null; }
