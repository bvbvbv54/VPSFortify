#!/usr/bin/env python3
"""Offline documentation, policy, version and reproducible artifact validation."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'security'))
from policy import validate
validate(json.loads((ROOT / 'examples/security-policy.json').read_text()))
version = (ROOT / 'VERSION').read_text().strip()
assert 'VPSFortify ' + version in (ROOT / 'bin/vpsfortify').read_text()
for p in [ROOT / 'README.md', *(ROOT / 'docs').rglob('*.md')]:
    for link in re.findall(r'\]\(([^)]+)\)', p.read_text(encoding='utf-8-sig')):
        link = link.split('#')[0]
        if not link or '://' in link or link.startswith('mailto:'):
            continue
        assert not link.startswith(('/', 'C:', 'file:')), (p.name, link)
        assert (p.parent / link).exists(), (p.name, link)
subprocess.run([sys.executable, '-I', '-S', str(ROOT / 'scripts/package.py')], check=True)
first = (ROOT / 'dist/SHA256SUMS').read_bytes()
subprocess.run([sys.executable, '-I', '-S', str(ROOT / 'scripts/package.py')], check=True)
assert first == (ROOT / 'dist/SHA256SUMS').read_bytes(), 'non-reproducible archive'
for line in first.decode().splitlines():
    digest, name = line.split('  ')
    p = ROOT / 'dist' / name
    assert hashlib.sha256(p.read_bytes()).hexdigest() == digest
    if name.endswith('.tar.gz'):
        with tarfile.open(p) as tar:
            for m in tar.getmembers():
                assert m.name.startswith('vpsfortify-' + version + '/') and '..' not in Path(m.name).parts
                assert m.isfile() and m.uid == m.gid == m.mtime == 0
                assert not any(x in Path(m.name).parts for x in ('codex', '.git', '__pycache__'))
                assert m.mode == (0o755 if m.name.endswith('.sh') or Path(m.name).name == 'vpsfortify' else 0o644)
print('PASS: local documentation links, strict sample policy, versions, archive modes, checksums and reproducibility')
