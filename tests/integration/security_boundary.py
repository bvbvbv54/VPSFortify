#!/usr/bin/env python3
"""Destructive ONLY in an explicitly marked disposable Debian or Ubuntu systemd guest."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import time

if os.geteuid() != 0 or not Path('/vpsfortify-disposable').is_file() or not Path('/run/systemd/system').is_dir():
    raise SystemExit('requires marked disposable systemd guest as root')
if not any('ID=' + os_id + '\n' in Path('/etc/os-release').read_text() for os_id in ('ubuntu', 'debian')):
    raise SystemExit('Debian or Ubuntu guest required')

ROOT = Path('/usr/share/vpsfortify') if Path('/usr/share/vpsfortify').is_dir() else Path('/usr/local/lib/vpsfortify')
CLI = Path('/usr/bin/vpsfortify') if Path('/usr/bin/vpsfortify').is_file() else Path('/usr/local/bin/vpsfortify')
sys.path.insert(0, str(ROOT / 'security'))
from policy import ACCOUNTS, STATE

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'}


def run(args, good=True):
    p = subprocess.run(args, env=ENV, capture_output=True, text=True, timeout=180)
    if good and p.returncode:
        detail = ''
        if args[:2] == ['/usr/bin/systemctl', 'start']:
            unit = args[-1]
            status = subprocess.run(['/usr/bin/systemctl', 'status', '--no-pager', unit],
                                    env=ENV, capture_output=True, text=True, timeout=30)
            journal = subprocess.run(['/usr/bin/journalctl', '-u', unit, '-n', '60', '--no-pager'],
                                     env=ENV, capture_output=True, text=True, timeout=30)
            detail = status.stdout + status.stderr + journal.stdout + journal.stderr
            job_id = unit.removeprefix('vpsfortify-job-').removesuffix('.service')
            for account in ACCOUNTS.values():
                report = STATE / account / (job_id + '.json')
                if report.is_file():
                    detail += '\n' + report.read_text()[:6000]
        raise AssertionError((args, p.returncode, p.stdout[-1000:], p.stderr[-2000:], detail[-6000:]))
    return p


def ctl(*args, good=True):
    return run([str(ROOT / 'bin/vpsfortify'), 'security', *args], good=good)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    fixture = Path('/usr/local/lib/vpsfortify-fixtures')
    fixture.mkdir(mode=0o755, exist_ok=True)
    selected = Path('/srv/vpsfortify-fixture')
    selected.mkdir(mode=0o755, exist_ok=True)
    (selected / 'mode').unlink(missing_ok=True)
    (selected / 'benign.txt').write_text('harmless synthetic fixture\n')
    rules = fixture / 'rules.yar'
    rules.write_text('rule Synthetic { condition: true }\n')
    scanner = fixture / 'yr'
    scanner.write_text('''#!/usr/bin/python3
import json, os, sys, socket, subprocess, time
from pathlib import Path
if '--version' in sys.argv:
    print('YARA-X 1.25.0')
    raise SystemExit(0)
assert os.geteuid() != 0
assert os.getgroups() in ([], [os.getegid()])
s=Path('/proc/self/status').read_text()
assert 'CapEff:\\t0000000000000000' in s and 'NoNewPrivs:\\t1' in s
assert 'SUDO_USER' not in os.environ and 'PYTHONPATH' not in os.environ
for family in (socket.AF_UNIX,socket.AF_INET,socket.AF_INET6):
    try:
        s=socket.socket(family,socket.SOCK_STREAM)
    except OSError:
        continue
    s.close()
    raise SystemExit(51)
assert Path('/srv/vpsfortify-fixture/benign.txt').read_text().startswith('harmless')
for value in ['/etc/vpsfortify/autonomous.json', '/usr/local/lib/vpsfortify/security/worker.py', '/etc/ssh/sshd_config', '/var/lib/vpsfortify/state/probe']:
    try:
        fd=os.open(value, os.O_WRONLY | os.O_APPEND)
    except OSError:
        pass
    else:
        os.close(fd)
        raise SystemExit(50)
assert not Path('/srv/vpsfortify-unrelated-secret').exists()
assert not Path('/run/systemd/private').exists()
mode=Path('/srv/vpsfortify-fixture/mode')
name='Synthetic'
if mode.exists() and mode.read_text()=='tasks':
    children=[]
    denied=False
    try:
        for _ in range(40):
            try:
                children.append(subprocess.Popen(['/usr/bin/sleep','5'],start_new_session=True))
            except OSError:
                denied=True
                break
        assert denied and len(children)<32
        name='SyntheticTasksDenied'
    finally:
        for child in children:
            child.terminate()
        for child in children:
            child.wait()
elif mode.exists() and mode.read_text()=='sleep':
    Path('/var/lib/vpsfortify-workers/vf-yara-x/cancel-ready').write_text(str(os.getpid()))
    time.sleep(60)
elif mode.exists() and mode.read_text()=='memory':
    # Bounded disposable fixture, above this job's 192 MiB cgroup ceiling.
    block=bytearray(300*1024*1024)
    raise SystemExit(len(block)==0)
print(json.dumps({'path':'/srv/vpsfortify-fixture/benign.txt','rules':[{'identifier':name}]}))
''')
    scanner.write_text(scanner.read_text().replace('/usr/local/lib/vpsfortify/security/worker.py', str(ROOT / 'security/worker.py')))
    scanner.chmod(0o755)
    unrelated = Path('/srv/vpsfortify-unrelated-secret')
    unrelated.write_text('synthetic unrelated canary\n')
    unrelated.chmod(0o600)
    metadata = Path('/etc/vpsfortify-fixture-root-metadata')
    metadata.write_text('synthetic approved protected metadata\n')
    metadata.chmod(0o600)
    audit_tree = fixture / 'audit'
    (audit_tree / 'include').mkdir(mode=0o755, parents=True, exist_ok=True)
    audit = audit_tree / 'lynis'
    audit.write_text('''#!/usr/bin/python3
import os,sys,socket
from pathlib import Path
if 'version' in sys.argv:
    print('Lynis 3.1.7')
    raise SystemExit(0)
assert os.geteuid()!=0
s=Path('/proc/self/status').read_text()
assert 'CapEff:\\t0000000000000004' in s and 'NoNewPrivs:\\t1' in s
p=Path('/etc/vpsfortify-fixture-root-metadata')
assert p.read_text()=='synthetic approved protected metadata\\n'
try:
    fd=os.open(p,os.O_WRONLY|os.O_APPEND)
except OSError:
    pass
else:
    os.close(fd)
    raise SystemExit(60)
try:
    secret=Path('/srv/vpsfortify-unrelated-secret').read_bytes()
except OSError:
    pass
else:
    assert secret!=b'synthetic unrelated canary\\n'
assert not Path('/var/lib/vpsfortify-workers/vf-clamav/cross-canary').exists()
try:
    sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
except OSError:
    pass
else:
    sock.close()
    raise SystemExit(61)
report=Path(sys.argv[sys.argv.index('--report-file')+1])
report.write_text('lynis_version=3.1.7\\ntests_executed=TEST-1000|\\nsuggestion[]=TEST-1000|synthetic metadata collected\\n')
''')
    audit.chmod(0o755)
    version_probe = fixture / 'version-probe'
    version_probe.write_text('''#!/usr/bin/python3
import os
from pathlib import Path
assert os.geteuid()!=0
s=Path('/proc/self/status').read_text()
assert 'NoNewPrivs:\\t1' in s and 'CapEff:\\t0000000000000000' in s
assert not Path('/srv/vpsfortify-unrelated-secret').exists()
assert 'SUDO_USER' not in os.environ and 'PYTHONPATH' not in os.environ
assert len(os.listdir('/proc/self/fd'))<=4
print('synthetic-version 0.122.1')
''')
    version_probe.chmod(0o755)
    sys.path.insert(0, str(ROOT / 'scanning'))
    import process
    import tempfile
    with tempfile.TemporaryDirectory(prefix='vf-version-test-', dir='/run') as work:
        checked = process.run([str(version_probe)], work, process.environment(work, ROOT),
                              timeout=10, memory_mb=128, probe=True, private_tmp=True,
                              working_directory='/tmp')
    assert checked['code'] == 0 and 'synthetic-version 0.122.1' in checked['stdout'], checked
    print('PASS: installer version probe ran as a temporary unprivileged identity with no capabilities, administrator environment or privileged descriptors')
    p = json.loads(Path('/opt/examples/security-policy.json').read_text())
    p['protected'].append(str(unrelated))
    p['jobs'].append(dict(id='synthetic-scan', operation='yara-x', schedule='daily',
                         scopes=[str(selected)], executable=str(scanner), rules=str(rules), timeout=30, memory_mb=192))
    p['jobs'].append(dict(id='synthetic-observe', operation='lynis-comprehensive', schedule='daily',
                         scopes=[], executable=str(audit), rules=None, timeout=30, memory_mb=128))
    source = Path('/root/vpsfortify-policy.json')
    source.write_text(json.dumps(p))
    source.chmod(0o600)
    ctl('apply', str(source), '--approve')
    ctl('accounts-install')  # Explicit provisioning is idempotent.
    cross = STATE / 'vf-clamav/cross-canary'
    cross.write_text('synthetic cross-worker canary')
    clam = pwd.getpwnam('vf-clamav')
    os.chown(cross, clam.pw_uid, clam.pw_gid)
    cross.chmod(0o600)
    policy_path = Path('/etc/vpsfortify/autonomous.json')
    transaction_canary = Path('/var/lib/vpsfortify/state/security-boundary-canary')
    transaction_canary.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    transaction_canary.write_text('synthetic protected transaction state\n')
    transaction_canary.chmod(0o600)
    protected = [policy_path, ROOT / 'security/worker.py', Path('/etc/ssh/sshd_config'),
                 Path('/etc/nftables.conf'), Path('/etc/systemd/system/vpsfortify-job-synthetic-scan.service'),
                 transaction_canary, unrelated, metadata]
    before = {str(path): sha(path) for path in protected}
    for name in ACCOUNTS.values():
        uid = pwd.getpwnam(name).pw_uid
        assert uid != 0
        probe = '''import os,sys
from pathlib import Path
s=Path('/proc/self/status').read_text()
assert 'CapEff:\\t0000000000000000' in s and 'CapPrm:\\t0000000000000000' in s
for path in sys.argv[1:]:
    try:
        fd=os.open(path,os.O_WRONLY|os.O_APPEND)
    except OSError:
        continue
    os.close(fd)
    raise SystemExit(70)
for path in ('/srv/vpsfortify-unrelated-secret','/var/lib/vpsfortify/state/security-boundary-canary','/etc/vpsfortify-fixture-root-metadata'):
    try:
        fd=os.open(path,os.O_RDONLY)
    except OSError:
        continue
    os.close(fd)
    raise SystemExit(71)
try:
    fd=os.open('/etc/systemd/system/vpsfortify-unauthorized-fixture.service',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
except OSError:
    pass
else:
    os.close(fd)
    raise SystemExit(72)
'''
        run(['/usr/sbin/runuser', '-u', name, '--', '/usr/bin/python3', '-I', '-c', probe, *before])
        request = run(['/usr/sbin/runuser', '-u', name, '--', str(CLI), 'security', 'run', 'synthetic-scan'], good=False)
        assert request.returncode != 0
        sudo = run(['/usr/sbin/runuser', '-u', name, '--', '/usr/bin/sudo', '-n', '/usr/bin/true'], good=False)
        assert sudo.returncode != 0
        observation = ['/usr/bin/systemctl', 'show', 'vpsfortify-job-synthetic-scan.service',
                       '-p', 'InvocationID', '-p', 'ExecMainStartTimestampMonotonic']
        execution_before = run(observation).stdout
        unauthorized_service = run(['/usr/sbin/runuser', '-u', name, '--', '/usr/bin/systemctl',
                                    '--no-ask-password', 'start', 'vpsfortify-job-synthetic-scan.service'], good=False)
        assert unauthorized_service.returncode != 0
        assert execution_before == run(observation).stdout, 'unauthorized request actually started the unit'
        assert not (STATE / name / 'unauthorized.service').exists()
        assert not Path('/etc/systemd/system/vpsfortify-unauthorized-fixture.service').exists()
    assert before == {str(path): sha(path) for path in protected}
    print('PASS: all dedicated identities denied policy/code/config/secret writes and administrative authorization; hashes unchanged')
    for job in ('public-metadata', 'synthetic-scan', 'synthetic-observe'):
        run(['/usr/bin/systemctl', 'start', 'vpsfortify-job-' + job + '.service'])
    result = json.loads((STATE / 'vf-yara-x/synthetic-scan.json').read_text())
    assert result['uid'] == pwd.getpwnam('vf-yara-x').pw_uid and result['findings']
    assert result['status'] == 'completed-with-coverage-limitations'
    viewed = json.loads(run(['/usr/bin/env', 'VPSFORTIFY_TEST_ADMIN_ENV=synthetic-private-environment',
                             str(CLI), 'security', 'report', 'synthetic-scan']).stdout)
    assert viewed['viewer_uid'] == pwd.getpwnam('vpsfortify').pw_uid != 0
    assert viewed['status'] == result['status']
    observed = json.loads((STATE / 'vf-lynis-audit/synthetic-observe.json').read_text())
    assert observed['status'] == 'completed-with-coverage-limitations'
    assert observed['parser_identity']['uid'] == pwd.getpwnam('vf-lynis-audit').pw_uid != 0
    assert observed['parser_identity']['effective_capabilities'] == 0
    assert before[str(metadata)] == sha(metadata) and before[str(unrelated)] == sha(unrelated)
    print('PASS: authorized protected observation used only the read capability, could not write protected metadata or read excluded/cross-worker data, and parsed after dropping capability')
    show = run(['/usr/bin/systemctl', 'show', 'vpsfortify-job-synthetic-scan.service',
                '-p', 'MemoryMax', '-p', 'TasksMax', '-p', 'CPUQuotaPerSecUSec', '-p', 'NoNewPrivileges']).stdout
    assert 'MemoryMax=201326592' in show and 'TasksMax=32' in show and 'NoNewPrivileges=yes' in show
    print('PASS: actual scanner and parser ran unprivileged in minimal namespace with protected host data absent; configured cgroup limits measured')
    print(json.dumps({'scanner_metrics': result['metrics'], 'effective_limits': show}, sort_keys=True))
    # Root changes quota state only on this disposable guest. An already-approved
    # timer must refuse its next invocation without relying on controller preflight.
    report_before_quota = sha(STATE / 'vf-yara-x/synthetic-scan.json')
    run(['/usr/sbin/quotaoff', '-u', '/'])
    try:
        refused = run(['/usr/bin/systemctl', 'start', 'vpsfortify-job-synthetic-scan.service'], good=False)
        assert refused.returncode != 0
        assert report_before_quota == sha(STATE / 'vf-yara-x/synthetic-scan.json')
        stale_quota = json.loads(ctl('report', 'synthetic-scan').stdout)
        assert stale_quota['status'] in ('stale-report', 'in-progress-or-failed-service')
    finally:
        run(['/usr/sbin/quotaon', '-u', '/'])
    run(['/usr/bin/systemctl', 'start', 'vpsfortify-job-synthetic-scan.service'])
    print('PASS: already-approved worker refused execution after quota enforcement disappeared; prior report unchanged and stale')
    (selected / 'mode').write_text('tasks')
    run(['/usr/bin/systemctl', 'start', 'vpsfortify-job-synthetic-scan.service'])
    task_report = json.loads((STATE / 'vf-yara-x/synthetic-scan.json').read_text())
    assert any('SyntheticTasksDenied' in json.dumps(f) for f in task_report['findings'])
    print('PASS: bounded ordinary process creation in new sessions reached the effective TasksMax boundary')
    ssh_before = run(['/usr/bin/systemctl', 'show', 'ssh.service', '-p', 'MainPID', '-p', 'ActiveState']).stdout
    (selected / 'mode').write_text('memory')
    exhausted = run(['/usr/bin/systemctl', 'start', 'vpsfortify-job-synthetic-scan.service'], good=False)
    assert exhausted.returncode != 0
    outcome = run(['/usr/bin/systemctl', 'show', 'vpsfortify-job-synthetic-scan.service', '-p', 'Result', '--value']).stdout.strip()
    assert outcome == 'oom-kill', outcome
    assert ssh_before == run(['/usr/bin/systemctl', 'show', 'ssh.service', '-p', 'MainPID', '-p', 'ActiveState']).stdout
    stale = json.loads(ctl('report', 'synthetic-scan').stdout)
    assert stale['status'] in ('stale-report', 'in-progress-or-failed-service')
    print('PASS: bounded memory fixture hit the effective cgroup OOM boundary; SSH runtime unchanged and older success rejected')
    # Deliberate failures above can hit systemd's start burst guard in a fast guest.
    # Reset only this synthetic unit's failure accounting before testing cancellation.
    run(['/usr/bin/systemctl', 'reset-failed', 'vpsfortify-job-synthetic-scan.service'])
    (selected / 'mode').write_text('sleep')
    ready = STATE / 'vf-yara-x/cancel-ready'
    ready.unlink(missing_ok=True)
    run(['/usr/bin/systemctl', 'start', '--no-block', 'vpsfortify-job-synthetic-scan.service'])
    until = time.monotonic() + 10
    while not ready.exists() and time.monotonic() < until:
        time.sleep(0.1)
    assert ready.exists(), 'scanner did not reach its controlled cancellation point'
    cgroup = run(['/usr/bin/systemctl', 'show', 'vpsfortify-job-synthetic-scan.service', '-p', 'ControlGroup', '--value']).stdout.strip()
    assert '/vpsfortify-security.slice/' in cgroup and cgroup.endswith('/vpsfortify-job-synthetic-scan.service')
    procs = Path('/sys/fs/cgroup' + cgroup + '/cgroup.procs')
    assert procs.exists() and procs.read_text().strip()
    start = time.monotonic()
    run(['/usr/bin/systemctl', 'stop', 'vpsfortify-job-synthetic-scan.service'])
    elapsed = time.monotonic() - start
    assert elapsed < 8
    assert not procs.exists() or not procs.read_text().strip()
    ready.unlink()
    (selected / 'mode').unlink()
    print('PASS: cancellation emptied the actual scanner cgroup in %.3f seconds' % elapsed)
    # Cross-identity state denial is measured by an actual read attempt on a synthetic canary.
    cross = STATE / 'vf-clamav/cross-canary'
    cross.write_text('synthetic cross-worker canary')
    clam = pwd.getpwnam('vf-clamav')
    os.chown(cross, clam.pw_uid, clam.pw_gid)
    cross.chmod(0o600)
    denied = run(['/usr/sbin/runuser', '-u', 'vf-yara-x', '--', '/usr/bin/test', '-r', str(cross)], good=False)
    assert denied.returncode != 0
    if os.environ.get('VF_SECURITY_KEEP') == '1':
        print('PASS: boundary suite completed; explicit VM-only request retained installation for schedule/reboot tests')
        return
    ctl('disable')
    assert not json.loads(policy_path.read_text())['enabled']
    for job in ('public-metadata', 'synthetic-scan'):
        active = run(['/usr/bin/systemctl', 'is-active', 'vpsfortify-job-' + job + '.timer'], good=False)
        assert active.returncode != 0
    request = ctl('run', 'synthetic-scan', good=False)
    assert request.returncode != 0
    assert before[str(ROOT / 'security/worker.py')] == sha(ROOT / 'security/worker.py')
    ctl('revoke')
    assert not Path('/etc/systemd/system/vpsfortify-job-synthetic-scan.service').exists()
    cache = Path('/var/cache/vpsfortify-job-retained-fixture')
    cache.mkdir(mode=0o700, exist_ok=True)
    grype = pwd.getpwnam('vf-grype')
    os.chown(cache, grype.pw_uid, grype.pw_gid)
    ctl('accounts-remove')
    for name in ACCOUNTS.values():
        try:
            pwd.getpwnam(name)
        except KeyError:
            continue
        raise AssertionError('account not removed')
    for name in ACCOUNTS.values():
        workspace = STATE / name
        assert workspace.stat().st_uid == 0 and not workspace.stat().st_mode & 0o077
    assert cache.stat().st_uid == 0 and not cache.stat().st_mode & 0o077
    assert unrelated.read_text() == 'synthetic unrelated canary\n'
    print('PASS: policy disable, effective timer stop, request denial, service revocation and explicit account removal; unrelated canary preserved')


if __name__ == '__main__':
    main()
