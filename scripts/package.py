#!/usr/bin/env python3
"""Deterministic alpha artifacts, file inventory and external-scanner SBOM."""
import gzip
import hashlib
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'dist'
DEST.mkdir(exist_ok=True)
version = (ROOT / 'VERSION').read_text().strip()
if not re.fullmatch(r'\d+\.\d+\.\d+(?:-[a-z0-9.]+)?', version):
    raise SystemExit('Invalid release version')
name = 'vpsfortify-' + version
allowed = ('bin', 'core', 'adapters', 'modules', 'profiles', 'reporting', 'tui', 'scripts',
           'scanning', 'security', 'tests', 'docs', 'examples', '.github', 'man', 'completions')
files = []
for directory in allowed:
    files.extend(p for p in (ROOT / directory).rglob('*') if p.is_file()
                 and '__pycache__' not in p.parts and p.suffix not in ('.pyc', '.pyo'))
files.extend(ROOT / f for f in ('README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CODE_OF_CONDUCT.md',
                               'CHANGELOG.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md', 'Makefile', 'VERSION'))
files = sorted(set(files), key=lambda p: p.relative_to(ROOT).as_posix())


def archive(path, entries):
    with path.open('wb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode='w') as tar:
            for p in entries:
                if p.is_symlink():
                    raise SystemExit('Release symlink rejected')
                info = tar.gettarinfo(str(p), arcname=name + '/' + p.relative_to(ROOT).as_posix())
                info.uid = info.gid = info.mtime = 0
                info.uname = info.gname = ''
                info.mode = 0o755 if p.suffix == '.sh' or p.name == 'vpsfortify' else 0o644
                with p.open('rb') as stream:
                    tar.addfile(info, stream)


artifacts = [DEST / (name + '.tar.gz'), DEST / (name + '-install.tar.gz')]
archive(artifacts[0], files)
archive(artifacts[1], [p for p in files if p.relative_to(ROOT).parts[0] not in ('tests', '.github')])
registry = json.loads((ROOT / 'scanning/registry.json').read_text())['engines']
components = []
for engine, record in registry.items():
    if engine == 'native':
        continue
    components.append(dict(type='application', name=engine,
                           licenses=[{'license': {'id': {'GPL-3.0': 'GPL-3.0-only', 'GPL-2.0': 'GPL-2.0-only'}.get(record['license'], record['license'])}}],
                           externalReferences=[{'type': 'website', 'url': record['upstream']}],
                           properties=[{'name': 'vpsfortify:bundled', 'value': 'false'},
                                       {'name': 'vpsfortify:compatibility-min', 'value': record['version_min']}]))
sbom = dict(bomFormat='CycloneDX', specVersion='1.6', version=1,
            metadata={'component': {'type': 'application', 'name': 'VPSFortify', 'version': version,
                                     'licenses': [{'license': {'id': 'MIT'}}]}}, components=components,
            properties=[{'name': 'vpsfortify:scope', 'value': 'source release and optional external engines; no third-party binaries bundled'}])
sbom['components'].append(dict(type='file', name='Source file inventory', properties=[
    {'name': p.relative_to(ROOT).as_posix(), 'value': hashlib.sha256(p.read_bytes()).hexdigest()} for p in files]))
artifacts.append(DEST / (name + '.cdx.json'))
artifacts[-1].write_text(json.dumps(sbom, indent=2, sort_keys=True) + '\n', encoding='utf-8', newline='\n')
artifacts.append(DEST / 'RELEASE-NOTES.md')
artifacts[-1].write_bytes((ROOT / 'docs/RELEASE-NOTES.md').read_bytes())
(DEST / 'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name + '\n' for p in artifacts), newline='\n')
for p in artifacts:
    print(p.name, p.stat().st_size)
