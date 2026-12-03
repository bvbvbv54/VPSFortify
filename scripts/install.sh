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
import hashlib, os, pathlib, stat, sys
source, target = map(pathlib.Path, sys.argv[1:])
for parent in reversed([target.parent, *target.parent.parents]):
    if parent == pathlib.Path('/'):
        continue
    if not parent.exists():
        parent.mkdir(mode=0o755)
    s = parent.lstat()
    if stat.S_ISLNK(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
        raise SystemExit(f'Unsafe installation parent: {parent}')
names = ['bin', 'core', 'adapters', 'modules', 'profiles', 'reporting', 'tui', 'scripts', 'scanning', 'security', 'man', 'completions']
for name in names:
    for p in [source / name, *(source / name).rglob('*')]:
        s = p.lstat()
        if not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)):
            raise SystemExit(f'Unsafe release entry: {p}')
version = source / 'VERSION'
if version.is_symlink() or not stat.S_ISREG(version.lstat().st_mode):
    raise SystemExit('Invalid release version file')
link = pathlib.Path('/usr/local/bin/vpsfortify')
if target.exists() or target.is_symlink():
    expected = {pathlib.Path('VERSION'): version}
    for name in names:
        for entry in (source / name).rglob('*'):
            if entry.is_file() and '__pycache__' not in entry.parts and entry.suffix not in ('.pyc', '.pyo'):
                expected[entry.relative_to(source)] = entry
    actual = {}
    for entry in [target, *target.rglob('*')]:
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SystemExit('Existing installation has unsafe ownership, modes or links')
        if stat.S_ISREG(info.st_mode) and '__pycache__' not in entry.parts and entry.suffix not in ('.pyc', '.pyo'):
            actual[entry.relative_to(target)] = entry
        elif not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode):
            raise SystemExit('Existing installation has a special file')
    if set(actual) != set(expected) or any(hashlib.sha256(actual[k].read_bytes()).digest() != hashlib.sha256(expected[k].read_bytes()).digest() for k in expected):
        raise SystemExit('Different installation exists; revoke jobs, preserve state and follow the reviewed upgrade procedure')
    if not link.is_symlink() or os.readlink(link) != str(target / 'bin/vpsfortify'):
        raise SystemExit('Existing command link requires administrator review')
    print('Identical trusted installation verified; no changes required')
    raise SystemExit(0)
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
(target / 'VERSION').write_bytes(version.read_bytes())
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
