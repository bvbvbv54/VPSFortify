#!/usr/bin/env python3
"""Inspect nft's structured runtime output, rather than configuration text."""
import json
import subprocess
import sys

data = json.loads(subprocess.check_output(['nft', '-j', 'list', 'table', 'inet', 'vpsfortify']))['nftables']
chains = {r['chain']['name']: r['chain'] for r in data if 'chain' in r}
for name, policy in [('input', 'drop'), ('forward', 'drop'), ('output', 'accept')]:
    c = chains.get(name, {})
    if c.get('hook') != name or c.get('policy') != policy or c.get('family') != 'inet':
        raise SystemExit(1)
rules = [r['rule']['expr'] for r in data if 'rule' in r and r['rule'].get('chain') == 'input']
accepted = [r for r in rules if {'accept': None} in r]
matches = [expr['match'] for rule in accepted for expr in rule if 'match' in expr]


def matched(left, right):
    return any(m.get('op') == '==' and m.get('left') == left and m.get('right') == right for m in matches)


if not matched({'meta': {'key': 'iifname'}}, 'lo'):
    raise SystemExit(1)
def connection_state_verified():
    for m in matches:
        if m.get('left') != {'ct': {'key': 'state'}} or m.get('op') not in ('in', '=='):
            continue
        right = m.get('right')
        if isinstance(right, dict):
            right = right.get('set')
        if isinstance(right, list) and set(right) == {'established', 'related'}:
            return True
    return False


if not connection_state_verified():
    raise SystemExit(1)
for protocol in ('icmp', 'ipv6-icmp'):
    if not matched({'meta': {'key': 'l4proto'}}, protocol):
        raise SystemExit(1)
if len(sys.argv) > 1 and sys.argv[1]:
    if not matched({'payload': {'protocol': 'tcp', 'field': 'dport'}}, int(sys.argv[1])):
        raise SystemExit(1)
