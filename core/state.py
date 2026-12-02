#!/usr/bin/env python3
"""Root-owned, no-follow transaction storage. Never executes stored shell code."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

BASE = Path('/var/lib/vpsfortify')
ALLOWED = ('/etc/ssh/', '/etc/nftables.d/', '/etc/fail2ban/jail.d/',
           '/etc/apt/apt.conf.d/', '/etc/systemd/system/', '/etc/dnf/')


def secure_dir(path):
    path = Path(path)
    # Check every component, including ancestors, without following symlinks.
    for p in reversed([path, *path.parents]):
        if p == Path('/'):
            continue
        if not p.exists() and not p.is_symlink():
            p.mkdir(mode=0o700)
        s = p.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise ValueError(f'unsafe directory: {p}')
    return path


def atomic(path, data, mode=0o600, uid=0, gid=0):
    path = Path(path)
    secure_dir(path.parent)
    if path.is_symlink():
        raise ValueError('refusing symlink destination')
    fd, name = tempfile.mkstemp(prefix='.vpsfortify-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            os.fchmod(out.fileno(), mode)
            os.fchown(out.fileno(), uid, gid)
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target(value):
    p = Path(value)
    if not p.is_absolute() or '..' in p.parts or not str(p).startswith(ALLOWED):
        raise ValueError('path outside managed configuration roots')
    secure_dir(p.parent)
    if p.is_symlink() or (p.exists() and not p.is_file()):
        raise ValueError('target must be a regular non-symlink file')
    return p


def runpath(run):
    if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}', run):
        raise ValueError('invalid run identifier')
    return secure_dir(BASE / 'runs' / run)


def read(run):
    return json.loads((runpath(run) / 'manifest.json').read_text())


def save(run, data):
    atomic(runpath(run) / 'manifest.json', json.dumps(data, indent=2).encode())


def main():
    if os.geteuid() != 0:
        raise ValueError('state operations require root')
    op, *args = sys.argv[1:]
    secure_dir(BASE)
    for name in ('runs', 'backups', 'manifests', 'baselines', 'state', 'reports'):
        secure_dir(BASE / name)
    if op == 'create':
        run = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + os.urandom(8).hex()
        runpath(run)
        secure_dir(BASE / 'backups' / run)
        save(run, dict(id=run, created=dt.datetime.now(dt.timezone.utc).isoformat(),
                       status='preparing', files=[], services=[], modules=[], checks=[],
                       original_connection=os.environ.get('SSH_CONNECTION', ''), token=os.urandom(32).hex()))
        print(run)
    elif op == 'list':
        for p in sorted((BASE / 'runs').glob('*/manifest.json')):
            data = json.loads(p.read_text())
            print(data['id'], data['status'], ','.join(data['modules']))
    elif op == 'pending':
        for p in sorted((BASE / 'runs').glob('*/manifest.json')):
            data = json.loads(p.read_text())
            if data['status'] in {'preparing', 'staged', 'awaiting-connection', 'files-restored'}:
                print(data['id'], data['status'])
    elif op == 'get':
        value = read(args[0])[args[1]]
        print(json.dumps(value) if isinstance(value, (list, dict)) else value)
    elif op == 'set':
        run, key, value = args
        if key not in {'status', 'nft_runtime', 'timer', 'connection_guard'}:
            raise ValueError('invalid field')
        data = read(run)
        data[key] = value
        save(run, data)
    elif op == 'service':
        run, name = args
        if not re.fullmatch(r'[a-zA-Z0-9_@.-]+\.(service|timer)', name):
            raise ValueError('invalid unit name')
        data = read(run)
        if not any(r['name'] == name for r in data['services']):
            def query(action):
                p = subprocess.run(['systemctl', action, name], capture_output=True, text=True, timeout=15)
                return p.stdout.strip()
            data['services'].append(dict(name=name, active=query('is-active'), enabled=query('is-enabled')))
            save(run, data)
    elif op == 'append':
        run, key, value = args
        if key not in {'modules', 'checks'}:
            raise ValueError('invalid field')
        data = read(run)
        if value not in data[key]:
            data[key].append(value)
        save(run, data)
    elif op == 'write':
        run, destination, source = args
        p = target(destination)
        content = Path(source).read_bytes()
        if p.exists() and p.read_bytes() == content:
            print('unchanged')
            return
        data = read(run)
        old = next((r for r in data['files'] if r['path'] == str(p)), None)
        if old is None:
            old = dict(path=str(p), existed=p.exists(), modified_sha256=digest(content))
            if p.exists():
                s = p.stat()
                raw = p.read_bytes()
                old.update(mode=stat.S_IMODE(s.st_mode), uid=s.st_uid, gid=s.st_gid,
                           sha256=digest(raw), backup=str(BASE / 'backups' / run / str(len(data['files']))))
                atomic(old['backup'], raw)
            data['files'].append(old)
        else:
            old['modified_sha256'] = digest(content)
        save(run, data)  # write-ahead manifest precedes mutation
        atomic(p, content, old.get('mode', 0o600), old.get('uid', 0), old.get('gid', 0))
        print('changed')
    elif op == 'restore':
        run = args[0]
        data = read(run)
        prepared = []
        for r in reversed(data['files']):
            p = target(r['path'])
            if r['existed']:
                raw = Path(r['backup']).read_bytes()
                if digest(raw) != r['sha256']:
                    raise ValueError('backup hash mismatch')
                prepared.append((p, r, raw))
            else:
                prepared.append((p, r, None))
        # Validate every backup/path before beginning restoration.
        for p, r, raw in prepared:
            if r['existed']:
                atomic(p, raw, r['mode'], r['uid'], r['gid'])
            elif p.exists():
                p.unlink()
        data['status'] = 'files-restored'
        save(run, data)
    else:
        raise ValueError('unknown operation')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, KeyError, json.JSONDecodeError) as exc:
        print(f'[FAIL] {exc}', file=sys.stderr)
        sys.exit(1)
