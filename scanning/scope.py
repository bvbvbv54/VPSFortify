"""Bounded, no-follow snapshots of explicitly selected files; no application traversal by default."""
import os
from pathlib import Path
import stat


def selected(path, exclusions):
    return not any(path == x or x in path.parents for x in exclusions)


def create_view(scopes, exclusions, destination, max_files=2000, max_file_bytes=16 * 1024 * 1024,
                max_total_bytes=64 * 1024 * 1024):
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    excluded = [Path(x).resolve(strict=False) for x in exclusions]
    mapping = {}
    coverage = dict(files=0, bytes=0, skipped=0, excluded_paths=[str(p) for p in excluded], truncated=False)

    def copy_file(fd, original, output):
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_size > max_file_bytes or any(ord(c) < 32 for c in str(original)):
            coverage['skipped'] += 1
            return
        if coverage['files'] >= max_files or coverage['bytes'] + s.st_size > max_total_bytes:
            coverage['truncated'] = True
            return
        output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        total = 0
        with output.open('xb') as stream:
            while chunk := os.read(fd, min(65536, max_file_bytes + 1 - total)):
                total += len(chunk)
                if total > max_file_bytes or coverage['bytes'] + total > max_total_bytes:
                    coverage['truncated'] = True
                    break
                stream.write(chunk)
        if coverage['truncated']:
            output.unlink()
            return
        output.chmod(0o600)
        mapping[str(output)] = str(original)
        coverage['files'] += 1
        coverage['bytes'] += total

    def walk(fd, original, output, depth=0):
        if depth > 20:
            coverage['skipped'] += 1
            return
        for name in sorted(os.listdir(fd)):
            if coverage['truncated']:
                return
            path = original / name
            if not selected(path, excluded):
                continue
            try:
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            except OSError:
                coverage['skipped'] += 1
                continue
            try:
                s = os.fstat(child)
                if stat.S_ISDIR(s.st_mode):
                    walk(child, path, output / name, depth + 1)
                else:
                    copy_file(child, path, output / name)
            finally:
                os.close(child)

    for index, value in enumerate(scopes):
        path = Path(value).absolute()
        if not path.is_absolute() or '..' in path.parts or path == Path('/') or any(
                path == p or p in path.parents for p in map(Path, ('/proc', '/sys', '/dev'))):
            raise ValueError('select a specific regular-file/directory scope outside virtual filesystems')
        # Canonicalize only the explicitly selected root; descendants are opened relative to trusted fds.
        if path.is_symlink():
            raise ValueError('symlink scan roots are not accepted')
        path = path.resolve(strict=True)
        if not selected(path, excluded):
            continue
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                walk(fd, path, destination / str(index))
            else:
                copy_file(fd, path, destination / str(index) / path.name)
        finally:
            os.close(fd)
    return mapping, coverage
