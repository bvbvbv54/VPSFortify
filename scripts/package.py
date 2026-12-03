#!/usr/bin/env python3
"""Deterministic source release; excludes local state and production evidence."""
import gzip
import hashlib
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'dist'
DEST.mkdir(exist_ok=True)
name = 'vpsfortify-0.1.0-dev'
allowed = ('bin', 'core', 'adapters', 'modules', 'profiles', 'reporting', 'tui', 'scripts', 'scanning',
           'tests', 'docs', 'examples', '.github', 'security')
files = []
for directory in allowed:
    files.extend(p for p in (ROOT / directory).rglob('*') if p.is_file() and '__pycache__' not in p.parts)
files.extend(ROOT / f for f in ('README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', 'LICENSE', 'Makefile'))
archive = DEST / (name + '.tar.gz')
with archive.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as zipped:
    with tarfile.open(fileobj=zipped, mode='w') as tar:
        for path in sorted(set(files)):
            if path.is_symlink():
                raise SystemExit(f'Release symlink rejected: {path}')
            info = tar.gettarinfo(str(path), arcname=name + '/' + path.relative_to(ROOT).as_posix())
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ''
            info.mode = 0o755 if path.suffix == '.sh' or path.name == 'vpsfortify' else 0o644
            with path.open('rb') as stream:
                tar.addfile(info, stream)
checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
(DEST / 'SHA256SUMS').write_text(f'{checksum}  {archive.name}\n')
print(archive)
