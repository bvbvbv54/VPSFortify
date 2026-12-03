#!/usr/bin/env python3
"""VM-only schedule/disconnection/reboot verification after security_boundary KEEP.

arm: schedules one already approved service with a fixed transient test timer; exit
the SSH session before it fires. verify: checks actual invocation/report changes.
reboot-check: run after guest reboot to verify installed product timers and identities.
The generated daily/weekly calendar definitions remain unchanged.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys

if os.geteuid() != 0 or not Path('/vpsfortify-disposable').is_file() or not Path('/run/systemd/system').is_dir():
    raise SystemExit('marked disposable systemd guest required')
ROOT = Path('/usr/share/vpsfortify') if Path('/usr/share/vpsfortify').is_dir() else Path('/usr/local/lib/vpsfortify')
sys.path.insert(0, str(ROOT / 'security'))
from policy import ACCOUNTS, POLICY, STATE

RECORD = Path('/root/vpsfortify-autonomy-before.json')
SERVICE = 'vpsfortify-job-synthetic-scan.service'


def call(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=30).stdout.strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('arm', 'verify', 'reboot-check'))
    action = parser.parse_args().action
    if action == 'arm':
        record = dict(invocation=call('systemctl', 'show', SERVICE, '-p', 'InvocationID', '--value'),
                      policy_sha256=sha(POLICY), code_sha256=sha(ROOT / 'security/worker.py'),
                      identities={name: pwd.getpwnam(name).pw_uid for name in ACCOUNTS.values()})
        RECORD.write_text(json.dumps(record))
        RECORD.chmod(0o600)
        call('systemd-run', '--quiet', '--unit=vpsfortify-schedule-check', '--on-active=5s',
             '--timer-property=AccuracySec=100ms', '/usr/bin/systemctl', 'start', SERVICE)
        print('ARMED: fixed approved service scheduled; disconnect this administrative session before timer execution')
        return
    record = json.loads(RECORD.read_text())
    assert record['policy_sha256'] == sha(POLICY)
    assert record['code_sha256'] == sha(ROOT / 'security/worker.py')
    for name, uid in record['identities'].items():
        assert pwd.getpwnam(name).pw_uid == uid != 0
    for name in ('public-metadata', 'synthetic-scan'):
        timer = 'vpsfortify-job-' + name + '.timer'
        assert call('systemctl', 'is-enabled', timer) == 'enabled'
        assert call('systemctl', 'is-active', timer) == 'active'
    if action == 'verify':
        invocation = call('systemctl', 'show', SERVICE, '-p', 'InvocationID', '--value')
        assert invocation and invocation != record['invocation']
        report = json.loads((STATE / 'vf-yara-x/synthetic-scan.json').read_text())
        assert report['invocation_id'] == invocation
        assert report['status'] == 'completed-with-coverage-limitations'
        assert call('systemctl', 'show', SERVICE, '-p', 'Result', '--value') == 'success'
        stopped = subprocess.run(['systemctl', 'stop', 'vpsfortify-schedule-check.timer'],
                                 capture_output=True, text=True, timeout=30)
        assert stopped.returncode in (0, 5), 'unexpected transient timer cleanup failure'
        print('PASS: timer launched the approved worker after administrative disconnect; fresh invocation and successful report measured')
    else:
        print('PASS: generated product timers active/enabled after reboot; policy/code hashes and all dedicated non-root identities preserved')


if __name__ == '__main__':
    main()
