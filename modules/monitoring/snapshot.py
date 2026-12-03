#!/usr/bin/env python3
"""A bounded read-only security snapshot; never traverses application trees."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=10, check=True)
        return p.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 'UNKNOWN'


def snapshot():
    paths = [Path('/etc/ssh/sshd_config'), Path('/etc/ssh/vpsfortify.conf')]
    for directory in ('/etc/ssh/sshd_config.d', '/etc/sudoers.d', '/etc/fail2ban/jail.d'):
        paths += sorted(Path(directory).glob('*'))
    files = {}
    for p in paths:
        if p.is_file() and not p.is_symlink():
            try:
                files[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
            except OSError:
                files[str(p)] = 'UNKNOWN'
    privileged = [line.split(':')[0] for line in Path('/etc/passwd').read_text().splitlines()
                  if line.split(':')[2] == '0']
    keys = {}
    for line in Path('/etc/passwd').read_text().splitlines():
        fields = line.split(':')
        uid = int(fields[2])
        if uid == 0 or 1000 <= uid < 65534:
            p = Path(fields[5]) / '.ssh/authorized_keys'
            if p.is_file() and not p.is_symlink():
                keys[fields[0]] = command(['ssh-keygen', '-lf', str(p)])
    # Exclude process IDs and transient established connections from the drift baseline.
    listeners = command(['ss', '-H', '-lntu'])
    return {'files': files, 'uid0': privileged, 'keys': keys,
            'listeners': sorted(' '.join(s.split()) for s in listeners.splitlines()),
            'firewall': command(['nft', '-s', 'list', 'ruleset']),
            'sudo_group': command(['getent', 'group', 'sudo']),
            'wheel_group': command(['getent', 'group', 'wheel'])}


if __name__ == '__main__':
    current = snapshot()
    if sys.argv[1] == 'snapshot':
        print(json.dumps(current, indent=2, sort_keys=True))
    elif sys.argv[1] == 'compare':
        old = json.loads(Path(sys.argv[2]).read_text())
        changed = [k for k in current if old.get(k) != current[k]]
        print(json.dumps({'changed_categories': changed, 'trust': 'local observation only'}))
        raise SystemExit(2 if changed else 0)
