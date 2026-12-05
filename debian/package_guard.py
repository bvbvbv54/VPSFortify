#!/usr/bin/python3
"""Read-only upgrade guard. Never provisions or changes host controls."""
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import sys


def trusted(path, directory=False):
    path = Path(path)
    for entry in [*reversed(path.parents), path]:
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022 or stat.S_ISLNK(info.st_mode):
            raise ValueError('unsafe administrative state; review before upgrading')
        if not (stat.S_ISDIR(info.st_mode) or (entry == path and not directory and stat.S_ISREG(info.st_mode))):
            raise ValueError('unexpected administrative state type')
    return path


def read(path):
    trusted(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError('administrative manifest exceeds package guard budget')
    return json.loads(raw)


def check():
    for root in (Path('/etc/vpsfortify'), Path('/var/lib/vpsfortify')):
        if root.exists() or root.is_symlink():
            trusted(root, directory=True)

    operation_lock = Path('/var/lib/vpsfortify/state/execution.lock')
    if operation_lock.exists() or operation_lock.is_symlink():
        trusted(operation_lock)
        fd = os.open(operation_lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError(
                    'an administrative operation is active; wait for it to finish before upgrading'
                ) from exc
        finally:
            os.close(fd)

    units = Path('/etc/vpsfortify/units.json')
    if units.exists() or units.is_symlink():
        names = read(units)
        if not isinstance(names, list) or names:
            raise ValueError(
                'revoke autonomous jobs with vpsfortify security revoke before upgrading code'
            )
    monitor = Path('/etc/systemd/system/vpsfortify-monitor.service')
    if monitor.exists() or monitor.is_symlink():
        raise ValueError(
            'review and roll back the managed monitor transaction before upgrading its executable'
        )
    runs = Path('/var/lib/vpsfortify/runs')
    if runs.exists() or runs.is_symlink():
        trusted(runs, directory=True)
        entries = list(runs.iterdir())
        if len(entries) > 4096:
            raise ValueError('large transaction history requires review before upgrading')
        for entry in entries:
            if not re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}', entry.name):
                raise ValueError('unexpected transaction entry; administrator review required')
            trusted(entry, directory=True)
            record = read(entry / 'manifest.json')
            if not isinstance(record, dict) or record.get('status') not in ('committed', 'rolled-back', 'evidence-preserved'):
                raise ValueError('finish confirmation or verified rollback before upgrading code')


if __name__ == '__main__':
    try:
        if os.geteuid() != 0:
            raise ValueError('upgrade guard requires root')
        check()
    except (OSError, ValueError, TypeError, RecursionError, MemoryError):
        print('VPSFortify upgrade refused: revoke approved jobs, resolve pending transactions and review protected state first. No state was removed.', file=sys.stderr)
        raise SystemExit(1)
