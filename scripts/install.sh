#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
((EUID == 0)) || {
    printf 'Run installer as root\n' >&2
    exit 1
}
SOURCE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
TARGET=/usr/local/lib/vpsfortify
[[ -x /usr/bin/python3 ]] || {
    printf 'Python 3 is required\n' >&2
    exit 1
}
# Reject source links and special files, then copy only release code/data.
/usr/bin/python3 -I -S - "$SOURCE" "$TARGET" <<'PY'
import os, pathlib, stat, sys
source, target = map(pathlib.Path, sys.argv[1:])
for parent in reversed([target.parent, *target.parent.parents]):
    if parent == pathlib.Path('/'):
        continue
    if not parent.exists():
        parent.mkdir(mode=0o755)
    s = parent.lstat()
    if stat.S_ISLNK(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise SystemExit(f'Unsafe installation parent: {parent}')
if target.exists() or target.is_symlink():
    raise SystemExit('Installation exists; archive and remove it manually after reviewing active rollback timers')
names = ['bin', 'core', 'adapters', 'modules', 'profiles', 'reporting', 'tui', 'scripts', 'scanning', 'security']
for name in names:
    for p in [source / name, *(source / name).rglob('*')]:
        s = p.lstat()
        if not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)):
            raise SystemExit(f'Unsafe release entry: {p}')
target.mkdir(mode=0o755)
def copy_directory(source_fd, destination):
    destination.mkdir(mode=0o755)
    for name in os.listdir(source_fd):
        if name == '__pycache__' or name.endswith(('.pyc', '.pyo')):
            continue
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source_fd)
        try:
            entry = os.fstat(fd)
            output = destination / name
            if stat.S_ISDIR(entry.st_mode):
                copy_directory(fd, output)
            elif stat.S_ISREG(entry.st_mode):
                if entry.st_size > 25 * 1024 * 1024:
                    raise SystemExit('Oversized release source file')
                out_fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                try:
                    with os.fdopen(out_fd, 'wb') as stream:
                        total = 0
                        while chunk := os.read(fd, 65536):
                            total += len(chunk)
                            if total > 25 * 1024 * 1024:
                                raise SystemExit('Growing release source file')
                            stream.write(chunk)
                except BaseException:
                    output.unlink(missing_ok=True)
                    raise
            else:
                raise SystemExit('Release source changed to a special file')
        finally:
            os.close(fd)
for name in names:
    source_fd = os.open(source / name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        copy_directory(source_fd, target / name)
    finally:
        os.close(source_fd)
for p in [target, *target.rglob('*')]:
    os.chown(p, 0, 0)
    os.chmod(p, 0o755 if p.is_dir() or p.name == 'vpsfortify' or p.suffix == '.sh' else 0o644)
link = pathlib.Path('/usr/local/bin/vpsfortify')
if link.exists() or link.is_symlink():
    raise SystemExit('Command path already exists; installation retained for manual review')
link.symlink_to(target / 'bin/vpsfortify')
PY
printf 'Installed VPSFortify. Start with: vpsfortify audit\n'
printf 'Accounts and autonomous services are separate explicit operations: security accounts-install; security apply POLICY --approve\n'
