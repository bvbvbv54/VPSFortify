#!/usr/bin/env python3
"""Administrator control plane. No setuid, sudoers grant, daemon, or shell runner."""
import argparse
import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from policy import (ROOT, POLICY, STATE, SANDBOXES, ENGINES, ACCOUNTS, load, validate, read_json,
                    trusted, job, MAINTENANCE)
from units import service, timer, workspace, identity, aggregate_slice

UNIT_DIR = Path('/etc/systemd/system')
MANIFEST = Path('/etc/vpsfortify/units.json')
INVENTORY = Path('/etc/vpsfortify/inventory.json')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}
EXPECTED = {'lynis': ('lynis',), 'grype': ('grype',), 'yara-x': ('yr',), 'aide': ('aide',),
            'osquery': ('osqueryi',), 'clamav': ('clamscan',), 'gitleaks': ('gitleaks',),
            'lynis-comprehensive': ('lynis',), 'aide-protected': ('aide',),
            'grype-db': ('grype',), 'clamav-db': ('freshclam',)}


def systemctl(*args):
    return subprocess.run(['/usr/bin/systemctl', *args], check=True, env=ENV,
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=45)


def root_required():
    if os.geteuid() != 0:
        raise ValueError('administrator authorization required; use an authorized sudo/root session')
    if Path(__file__).resolve().parent.parent != ROOT:
        raise ValueError('administration requires the installed trusted code path')
    # Validate ALL code and parent directories before scheduling privileged execution.
    for path in [ROOT, *ROOT.rglob('*')]:
        trusted(path, directory=path.is_dir())
    if not Path('/run/systemd/system').is_dir():
        raise ValueError('running systemd required; no unrestricted execution fallback')


@contextlib.contextmanager
def lock():
    root_required()
    path = Path('/run/vpsfortify-security')
    path.mkdir(mode=0o700, exist_ok=True)
    trusted(path, directory=True)
    fd = os.open(path / 'control.lock', os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def digest(path):
    import hashlib
    h = hashlib.sha256()
    with trusted(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()


def preflight(p):
    inventory = {}
    engines = read_json(ROOT / 'scanning/registry.json')['engines']
    for j in p['jobs']:
        if j['operation'] in MAINTENANCE:
            import pwd
            trusted(Path('/var/cache'), directory=True)
            cache = Path('/var/cache/vpsfortify-job-' + j['id'])
            if cache.exists() or cache.is_symlink():
                if cache.is_symlink() or not cache.is_dir():
                    raise ValueError('unsafe existing job cache')
                try:
                    expected_uid = pwd.getpwnam(identity(j)).pw_uid
                except KeyError:
                    raise ValueError('refusing an existing cache without a managed identity')
                if cache.stat().st_uid != expected_uid or cache.stat().st_mode & 0o077:
                    raise ValueError('existing cache ownership/permissions require administrator review')
        name = {'lynis-comprehensive': 'lynis', 'aide-protected': 'aide', 'grype-db': 'grype'}.get(j['operation'], j['operation'])
        if name in engines:
            minimum = engines[name]['minimum_memory_mb']
            if minimum > 512 or j['memory_mb'] < minimum:
                raise ValueError('scanner memory requirement exceeds its approved job or aggregate budget')
        for scope in j['scopes']:
            # Paths are fixed by the administrator. Ancestors must not be worker-controlled;
            # selected content itself may be untrusted and is mounted read-only.
            trusted(Path(scope).parent, directory=True)
            s = Path(scope).lstat()
            if not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)):
                raise ValueError('unsafe scope type')
        for key in ('executable', 'rules'):
            value = j[key]
            if value is None:
                continue
            path = trusted(value)
            if key == 'executable':
                if path.name not in EXPECTED[j['operation']] or not path.stat().st_mode & 0o111:
                    raise ValueError('unexpected scanner executable')
                if j['operation'].startswith('lynis'):
                    # Includes are executable shell code. Verify the entire installed tree.
                    tree = path.parent if (path.parent / 'include').is_dir() else Path('/usr/share/lynis')
                    trusted(tree, directory=True)
                    for item in tree.rglob('*'):
                        if item.is_symlink():
                            # Upstream language aliases resolve only to reviewed translations.
                            # Executable/include links and links escaping this tree fail.
                            target = item.resolve(strict=True)
                            if (tree / 'db/languages') not in item.parents or item.lstat().st_uid != 0 or target.parent != tree / 'db/languages':
                                raise ValueError('unsafe Lynis source link')
                            trusted(item.parent, directory=True)
                            trusted(target)
                        else:
                            trusted(item, directory=item.is_dir())
            inventory[value] = dict(sha256=digest(path), operation=j['operation'],
                                   version='administrator-installed; inspect distribution/upstream inventory',
                                   trust='root-owned administrative dependency; upstream signature verification not implied')
        if j['operation'] in ('grype-db', 'clamav-db') and p['profile'] == 'observer':
            raise ValueError('updates are not authorized')
    return inventory


def read_manifest():
    data = read_json(MANIFEST) if MANIFEST.exists() else []
    import re
    if not isinstance(data, list) or any(not isinstance(x, str) or (x != 'vpsfortify-security.slice' and not re.fullmatch(r'vpsfortify-job-[a-z][a-z0-9-]{0,31}\.(service|timer)', x)) for x in data):
        raise ValueError('invalid service ownership manifest')
    return data


def stop_owned(names):
    timers = [n for n in names if n.endswith('.timer')]
    services = [n for n in names if n.endswith('.service')]
    if timers:
        systemctl('disable', '--now', *timers)
    if services:
        systemctl('stop', *services)


def write_text(path, text):
    from accounts import atomic
    # accounts.atomic is JSON-specific; write service text through a separately bounded
    # no-follow temporary file and atomic rename in a trusted administrator directory.
    import tempfile
    trusted(path.parent, directory=True)
    if path.exists() or path.is_symlink():
        trusted(path)
    fd, tmp = tempfile.mkstemp(prefix='.vpsfortify-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def apply(p):
    from accounts import provision, atomic
    inventory = preflight(p)
    previous = read_manifest()
    generated = {'vpsfortify-security.slice': aggregate_slice()}
    for j in p['jobs']:
        base = 'vpsfortify-job-' + j['id']
        generated[base + '.service'] = service(j, p['protected'])
        generated[base + '.timer'] = timer(j, p['maintenance_hours_utc'])
    # Never overwrite a foreign service, including a disabled one or symlink.
    for name in generated:
        path = UNIT_DIR / name
        overrides = (path.with_name(name + '.d'), Path('/run/systemd/system') / (name + '.d'))
        if any(p.exists() or p.is_symlink() for p in overrides):
            raise ValueError('unmanaged unit overrides require explicit administrator reconciliation')
        if (path.exists() or path.is_symlink()) and name not in previous:
            raise ValueError('service path collision with an unmanaged unit')
        if path.exists() or path.is_symlink():
            trusted(path)
    provision()
    from storage import check_job
    for approved in p["jobs"]:
        check_job(approved)
    for j in p['jobs']:
        if identity(j) != 'root' or j['operation'] == 'aide-protected':
            SANDBOXES.mkdir(mode=0o755, exist_ok=True)
            trusted(SANDBOXES, directory=True)
            os.chmod(SANDBOXES, 0o755)
            sandbox = SANDBOXES / j['id']
            sandbox.mkdir(mode=0o755, exist_ok=True)
            trusted(sandbox, directory=True)
            os.chmod(sandbox, 0o755)
        if identity(j) == 'root':
            dest = workspace(j)
            dest.mkdir(mode=0o700, exist_ok=True)
            trusted(dest, directory=True)
            if dest.stat().st_mode & 0o077:
                raise ValueError('privileged output directory is not private')
    # Fail closed during replacement. On error policy is disabled and timers stay off.
    stop_owned(previous)
    disabled = dict(p, enabled=False)
    atomic(POLICY, disabled, mode=0o644)
    try:
        for name, text in generated.items():
            write_text(UNIT_DIR / name, text)
        for name in set(previous) - set(generated):
            trusted(UNIT_DIR / name).unlink()
        atomic(MANIFEST, list(generated))
        atomic(INVENTORY, inventory, mode=0o644)
        systemctl('daemon-reload')
        for name in generated:
            observed = systemctl('show', name, '-p', 'FragmentPath', '-p', 'DropInPaths').stdout.decode()
            effective = dict(line.split('=', 1) for line in observed.splitlines() if '=' in line)
            if effective.get('FragmentPath') != str(UNIT_DIR / name) or effective.get('DropInPaths'):
                raise ValueError('foreign unit fragment or inherited override changes the approved execution policy')
        if generated:
            # systemd-analyze rejects unsupported or invalid settings before activation.
            result = subprocess.run(['/usr/bin/systemd-analyze', 'verify', *[str(UNIT_DIR / n) for n in generated]],
                                    env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            if result.returncode != 0 or result.stderr:
                raise ValueError('systemd verification failed or warned; policy remains disabled')
        atomic(POLICY, p, mode=0o644)
        if p['enabled']:
            timers = [n for n in generated if n.endswith('.timer')]
            if timers:
                systemctl('enable', '--now', *timers)
    except BaseException:
        atomic(POLICY, disabled, mode=0o644)
        # Retain the manifest even on failure so revoke can find generated units.
        atomic(MANIFEST, list(set(previous) | set(generated)))
        if generated:
            stop_owned(list(generated))
        raise
    return dict(status='policy-installed', enabled=p['enabled'], jobs=len(p['jobs']),
                security_updates='Existing OS policy is not changed; inspect unattended-upgrades independently.',
                remediation='Refused until transactional VM assurance is complete.')


def disable(revoke=False):
    from accounts import atomic
    p = load()
    # Workers reread this before execution, closing the timer race during revocation.
    atomic(POLICY, dict(p, enabled=False), mode=0o644)
    names = read_manifest()
    stop_owned(names)
    if revoke:
        for name in names:
            path = UNIT_DIR / name
            if path.exists() or path.is_symlink():
                trusted(path).unlink()
        atomic(MANIFEST, [])
        systemctl('daemon-reload')
    return dict(status='revoked' if revoke else 'disabled', data_retained=True)


def report_parser_domain(close_descriptors=True):
    """A privileged viewer reads its one authorized file, then irreversibly drops root
    before parsing worker-controlled JSON. Never grants a privileged writable FD.
    """
    import resource
    if os.geteuid() == 0:
        import pwd
        account = pwd.getpwnam(ACCOUNTS['coordinator'])
        if account.pw_uid == 0 or account.pw_gid == 0:
            raise ValueError('invalid parser identity')
        if close_descriptors:
            for value in os.listdir('/proc/self/fd'):
                if int(value) >= 3:
                    try:
                        os.close(int(value))
                    except OSError:
                        pass
        os.setgroups([])
        os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
        os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
    import ctypes
    from worker import drop_observation_capabilities
    drop_observation_capabilities()
    if ctypes.CDLL(None, use_errno=True).prctl(38, 1, 0, 0, 0) != 0:
        raise ValueError('cannot prevent parser privilege acquisition')
    for kind, ceiling in ((resource.RLIMIT_AS, 192 * 1024**2), (resource.RLIMIT_CPU, 5),
                          (resource.RLIMIT_FSIZE, 8 * 1024**2), (resource.RLIMIT_CORE, 0)):
        _, hard = resource.getrlimit(kind)
        limit = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
        resource.setrlimit(kind, (limit, limit))


def main(argv=None):
    parser = argparse.ArgumentParser(prog='vpsfortify security')
    cmds = parser.add_subparsers(dest='action', required=True)
    for action in ('show', 'disable', 'revoke', 'accounts-install', 'accounts-remove'):
        cmds.add_parser(action)
    for action in ('validate', 'apply'):
        c = cmds.add_parser(action)
        c.add_argument('policy')
        if action == 'apply':
            c.add_argument('--approve', action='store_true', required=True)
    c = cmds.add_parser('run')
    c.add_argument('job')
    c = cmds.add_parser('report')
    c.add_argument('job')
    args = parser.parse_args(argv)
    if args.action == 'validate':
        result = validate(read_json(args.policy, secure=False))
    elif args.action == 'show':
        result = load()
    elif args.action == 'report':
        j = job(load(), args.job)
        import pwd
        expected_uid = pwd.getpwnam(identity(j)).pw_uid
        fd = os.open(workspace(j) / (j['id'] + '.json'), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        stream = os.fdopen(fd, 'rb')
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != expected_uid or info.st_size > 8 * 1024**2:
            stream.close()
            raise ValueError('unsafe report file or size')
        observed = systemctl('show', 'vpsfortify-job-' + j['id'] + '.service',
                             '-p', 'InvocationID', '-p', 'ActiveState', '-p', 'Result').stdout.decode()
        effective = dict(line.split('=', 1) for line in observed.splitlines() if '=' in line)
        try:
            # The privileged parent only opens an authorized read-only descriptor.
            # A fresh, unprivileged image receives clean environment and no other FDs.
            child = subprocess.run(['/usr/bin/python3', '-B', '-I', '-S', str(ROOT / 'security/view_report.py'),
                                    effective.get('InvocationID', ''), effective.get('ActiveState', ''),
                                    effective.get('Result', '')], stdin=stream, close_fds=True,
                                   env=dict(ENV, HOME='/nonexistent', TMPDIR='/tmp'), cwd='/',
                                   preexec_fn=lambda: report_parser_domain(close_descriptors=False), timeout=10)
        finally:
            stream.close()
        return child.returncode
    else:
        # Authorization is the effective UID supplied by sudo/systemd/root. No custom
        # password handling, trusted env flag, or coordinator authorization channel.
        with lock():
            if args.action == 'apply':
                result = apply(validate(read_json(args.policy)))
            elif args.action in ('disable', 'revoke'):
                result = disable(args.action == 'revoke')
            elif args.action == 'run':
                p = load()
                j = job(p, args.job)
                preflight(p)
                systemctl('start', '--no-block', 'vpsfortify-job-' + j['id'] + '.service')
                result = {'status': 'job-start-requested', 'job': j['id'],
                          'limitation': 'Inspect service result and sanitized report for measured completion.'}
            elif args.action == 'accounts-install':
                from accounts import provision
                result = provision()
            elif args.action == 'accounts-remove':
                if read_manifest():
                    raise ValueError('revoke all scheduled services before removing accounts')
                from accounts import remove
                result = remove()
                MANIFEST.unlink(missing_ok=True)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, RecursionError, MemoryError, subprocess.SubprocessError) as exc:
        detail = ''.join(c if c.isprintable() else ' ' for c in str(exc))[:400]
        print('Security operation refused or failed: ' + type(exc).__name__ + ': ' + detail, file=sys.stderr)
        raise SystemExit(1)
