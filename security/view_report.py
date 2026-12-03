#!/usr/bin/env python3
"""Unprivileged report parser; stdin is the one administrator-authorized file."""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scanning'))
from common import sanitize

LIMIT = 8 * 1024**2


def transform(result, effective):
    if not isinstance(result, dict):
        raise ValueError('invalid report schema')
    result = sanitize(result)
    if not result.get('invocation_id') or result['invocation_id'] != effective.get('InvocationID'):
        result = dict(status='stale-report', limitation='This report does not attest to the latest service invocation.',
                      previous_report=result, effective_service=effective)
    elif effective.get('ActiveState') in ('active', 'activating', 'deactivating') or effective.get('Result') != 'success':
        result = dict(status='in-progress-or-failed-service', report=result, effective_service=effective)
    result['viewer_uid'] = os.geteuid()
    return result


def main():
    if os.geteuid() == 0 or len(sys.argv) != 4:
        raise ValueError('unprivileged parser identity required')
    if set(os.environ) - {'PATH', 'LANG', 'LC_ALL', 'HOME', 'TMPDIR'}:
        raise ValueError('unexpected parser environment')
    status = Path('/proc/self/status').read_text()
    if 'NoNewPrivs:\t1' not in status or 'CapEff:\t0000000000000000' not in status:
        raise ValueError('parser privilege restrictions missing')
    data = sys.stdin.buffer.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError('report input budget exceeded')
    effective = dict(zip(('InvocationID', 'ActiveState', 'Result'), sys.argv[1:]))
    result = transform(json.loads(data), effective)
    encoded = json.dumps(result, indent=2)
    if len(encoded.encode()) > LIMIT:
        raise ValueError('report output budget exceeded')
    print(encoded)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RecursionError, MemoryError):
        print('Report parsing refused or exceeded its resource budget.', file=sys.stderr)
        raise SystemExit(1)
