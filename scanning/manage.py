"""Explicit engine and data lifecycle. No remote scripts; no unmanaged removals."""
import contextlib
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.request
from common import BASE, ROOT, REGISTRY, compatible, initialize, load, now, regular, save, sha, state
from process import environment, run


def log(message):
    print(message, file=__import__('sys').stderr, flush=True)


@contextlib.contextmanager
def lock():
    initialize()
    state.secure_dir(state.BASE / 'state')
    path = state.BASE / 'state/execution.lock'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for p in (state.BASE / 'runs').glob('*/manifest.json'):
            if load(p, {}).get('status') in ('preparing', 'staged', 'awaiting-connection', 'files-restored'):
                raise ValueError('native hardening transaction pending; confirm or roll back first')
        yield
    finally:
        os.close(fd)


def paths():
    try:
        return load(BASE / 'managed.json', {})
    except PermissionError:
        if os.geteuid() == 0:
            raise
        # Registry/CLI inspection must work without granting access to protected
        # installer metadata. No state is created and no scanner code is probed.
        return {}


def binary(name):
    if name == 'native':
        return str(ROOT / 'bin/vpsfortify')
    known = paths().get(name, {})
    candidate = known.get('binary')
    if candidate and Path(candidate).is_file():
        return candidate
    installed = shutil.which(REGISTRY[name]['binary'], path='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin')
    if installed:
        return installed
    return None


def detect(name):
    info = REGISTRY[name]
    executable = binary(name)
    if executable is None:
        return dict(engine=name, status='not-installed', version=None, managed=False)
    if name != 'native' and os.geteuid() != 0:
        return dict(engine=name, status='not-probed', version=None, managed=False,
                    limitation='Version code executes only inside its administrator-approved sandbox job')
    if name != 'native':
        resolved = Path(executable).resolve()
        for p in [resolved, *resolved.parents]:
            s = p.stat()
            if s.st_uid != 0 or s.st_mode & 0o022:
                return dict(engine=name, status='unsupported', version='untrusted-path', managed=False)
    try:
        with tempfile.TemporaryDirectory(prefix='vpsfortify-version-') as d:
            working = Path(executable).resolve().parent
            if name == 'lynis' and not (working / 'include').is_dir() and Path('/usr/share/lynis/include').is_dir():
                working = Path('/usr/share/lynis')
            probes = [[executable, 'show', 'version', '--usecwd'], [executable, '--version', '--usecwd']] if name == 'lynis' else (
                [[executable, 'version'], [executable, '--version']] if name == 'grype' else [[executable, '--version']])
            p = None
            text = ''
            for args in probes:
                if name == 'native':
                    candidate = subprocess.run(args, capture_output=True, text=True, timeout=8,
                                               env=environment(d, BASE), cwd=d)
                else:
                    from types import SimpleNamespace
                    result = run(args, d, environment(d, BASE), timeout=8, memory_mb=128,
                                 private_tmp=True, probe=True,
                                 working_directory=working if name == 'lynis' else '/tmp')
                    candidate = SimpleNamespace(stdout=result['stdout'], stderr=result['stderr'], returncode=result['code'])
                text = candidate.stdout + candidate.stderr
                if candidate.returncode == 0 and re.search(r'\b\d+\.\d+(?:\.\d+)?', text):
                    p = candidate
                    break
            if p is None:
                return dict(engine=name, status='failed', version='unknown', managed=False,
                            version_probe=__import__('re').sub(r'[^\w .:-]', '?', text[:160]))
        m = re.search(r'\b\d+\.\d+(?:\.\d+)?', text)
        version = m[0] if m else 'unknown'
        ok = p.returncode == 0 and compatible(name, version) and platform.machine() in info['architectures']
        return dict(engine=name, status='available' if ok else 'unsupported', version=version,
                    binary=executable, managed=executable == paths().get(name, {}).get('binary'))
    except (OSError, subprocess.SubprocessError):
        return dict(engine=name, status='failed', version='unknown', managed=False)


def download(url, limit=256 * 1024 * 1024):
    request = urllib.request.Request(url, headers={'User-Agent': 'VPSFortify/0.1'})
    with urllib.request.urlopen(request, timeout=30) as stream:
        host = __import__('urllib.parse', fromlist=['urlsplit']).urlsplit(stream.url).hostname or ''
        if not (host == 'github.com' or host == 'api.github.com' or host == 'codeload.github.com' or host.endswith('.githubusercontent.com')):
            raise ValueError('download redirected outside approved upstream hosting')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('download exceeds safety limit')
    return data


def safe_extract(data, destination, names=None):
    total = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:*') as archive:
        for member in archive:
            p = Path(member.name)
            if p.is_absolute() or '..' in p.parts:
                raise ValueError('archive contains traversal')
            # Links are unnecessary for the selected standalone executables. Ignore them
            # instead of creating links or allowing one archive entry to redirect extraction.
            if member.issym() or member.islnk():
                continue
            if not (member.isfile() or member.isdir()):
                raise ValueError('archive contains a special file')
            if names is not None and member.isfile() and p.name not in names:
                continue
            total += member.size
            if total > 512 * 1024 * 1024 or member.size > 512 * 1024 * 1024:
                raise ValueError('expanded archive exceeds safety limit')
            output = destination / p
            if member.isdir():
                output.mkdir(parents=True, exist_ok=True, mode=0o700)
            else:
                output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with output.open('xb') as out:
                    shutil.copyfileobj(archive.extractfile(member), out)
                output.chmod(0o700 if member.mode & 0o111 else 0o600)


def release_plan(name, version):
    info = REGISTRY[name]
    if not version or not re.fullmatch(r'v?\d+\.\d+(\.\d+)?', version):
        raise ValueError('an explicit supported semantic version is required')
    version = version.lstrip('v')
    if not compatible(name, version):
        raise ValueError('version outside reviewed compatibility range')
    arch = platform.machine()
    if arch not in info['architectures']:
        raise ValueError('unsupported architecture')
    asset = info['asset'].format(version=version, arch=arch,
                                goarch={'x86_64': 'amd64', 'aarch64': 'arm64'}[arch],
                                leakarch={'x86_64': 'x64', 'aarch64': 'arm64'}[arch])
    tag = version if name == 'osquery' else 'v' + version
    return dict(name=name, version=version, tag=tag, asset=asset,
                metadata_url=f"https://api.github.com/repos/{info['repo']}/releases/tags/{tag}",
                integrity='SHA256 digest authenticated by GitHub HTTPS release API; no signature verification claim')


def install(name, version, approve, network):
    if Path(__file__).resolve().parents[1] == Path('/usr/share/vpsfortify'):
        raise ValueError('Distribution-managed installation: install optional scanners using APT; upstream executable downloads are disabled')
    if name == 'native':
        raise ValueError('native engine is installed with VPSFortify')
    present = detect(name)
    if present['status'] == 'available' and not present['managed']:
        log(f"Reusing compatible independently managed {name} {present['version']}")
        return present
    if not approve or not network:
        raise ValueError('engine installation/update requires --approve and --allow-network')
    with lock():
        if shutil.disk_usage(BASE).free < 1024 * 1024 * 1024:
            raise ValueError('at least 1 GiB free required for dependency installation')
        method = REGISTRY[name]['install']
        if method == 'apt':
            return install_apt(name)
        if not version or not re.fullmatch(r'v?\d+\.\d+(\.\d+)?', version) or not compatible(name, version):
            raise ValueError('explicit supported version required')
        version = version.lstrip('v')
        destination = BASE / 'engines' / name / version
        state.secure_dir(destination.parent)
        if destination.exists():
            raise ValueError('engine version already exists; inspect or remove managed version explicitly')
        stage = Path(tempfile.mkdtemp(prefix='.install-', dir=destination.parent))
        try:
            if method == 'git':
                # Git transport verifies object identities; tag resolution is bound to the official HTTPS API.
                repo = REGISTRY[name]['repo']
                metadata = json.loads(download(f'https://api.github.com/repos/{repo}/commits/{version}', 1024 * 1024))
                commit = metadata['sha']
                env = dict(PATH='/usr/bin:/bin', HOME=str(stage), GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null')
                subprocess.run(['git', 'clone', '--quiet', '--depth', '1', '--branch', version,
                                '--no-recurse-submodules', f'https://github.com/{repo}.git', str(stage / 'source')],
                               env=env, check=True, timeout=180, capture_output=True)
                actual = subprocess.check_output(['git', '-C', str(stage / 'source'), 'rev-parse', 'HEAD'], env=env, timeout=10).decode().strip()
                if actual != commit:
                    raise ValueError('upstream tag/commit verification mismatch')
                subprocess.run(['git', '-C', str(stage / 'source'), 'fsck', '--strict'], env=env,
                               check=True, timeout=30, capture_output=True)
                integrity = commit
                executable = stage / 'source/lynis'
            else:
                plan = release_plan(name, version)
                metadata = json.loads(download(plan['metadata_url'], 4 * 1024 * 1024))
                asset = next((a for a in metadata['assets'] if a['name'] == plan['asset']), None)
                if asset is None or not re.fullmatch(r'sha256:[a-f0-9]{64}', asset.get('digest') or ''):
                    raise ValueError('official release lacks expected asset or authenticated SHA256 digest')
                data = download(asset['browser_download_url'])
                integrity = asset['digest'][7:]
                if sha(data) != integrity:
                    raise ValueError('release checksum mismatch; nothing activated')
                expected_names = {'osqueryi', 'osqueryd'} if name == 'osquery' else {REGISTRY[name]['binary']}
                safe_extract(data, stage, expected_names)
                candidates = [p for p in stage.rglob('*') if p.is_file() and p.name == REGISTRY[name]['binary']]
                # osquery ships one executable supporting shell mode under its osqueryi alias.
                if not candidates and name == 'osquery':
                    candidates = [p for p in stage.rglob('osqueryd') if p.is_file()]
                    if len(candidates) == 1:
                        target = candidates[0].with_name('osqueryi')
                        shutil.copyfile(candidates[0], target); target.chmod(0o700); candidates = [target]
                if len(candidates) != 1:
                    raise ValueError('release does not contain one expected executable')
                executable = candidates[0]
            relative = executable.relative_to(stage)
            # Public executable material stays root-owned and is mounted read-only in
            # private worker namespaces; no worker may update it.
            for item in [stage, *stage.rglob('*')]:
                if not item.is_symlink():
                    item.chmod(0o755 if item.is_dir() or item.stat().st_mode & 0o111 else 0o644)
            stage.rename(destination)
            managed = paths()
            previous = managed.get(name)
            managed[name] = dict(binary=str(destination / relative), version=version,
                                 installed_at=now(), integrity=integrity, method=method)
            save(BASE / 'managed.json', managed)
            result = detect(name)
            if result['status'] != 'available':
                shutil.rmtree(destination)
                if previous is None:
                    managed.pop(name, None)
                else:
                    managed[name] = previous
                save(BASE / 'managed.json', managed)
                raise ValueError(f"installed engine health/version check failed ({result['status']}, {result.get('version')}); activation reverted")
            return result
        finally:
            if stage.exists():
                shutil.rmtree(stage)


def install_apt(name):
    if not shutil.which('apt-get'):
        raise ValueError('distribution package installation currently supports APT only')
    packages = REGISTRY[name]['packages']
    # Never upgrade existing packages as a side effect of scanner installation.
    cmd = ['apt-get', '-o', 'DPkg::Lock::Timeout=0', '--no-install-recommends', '--no-upgrade', 'install', *packages]
    simulated = subprocess.run([*cmd[:1], '-s', *cmd[1:]], capture_output=True, text=True, timeout=90, check=True)
    if re.search(r'^Inst \S+ \[', simulated.stdout, re.M) or re.search(r'^Remv ', simulated.stdout, re.M):
        raise ValueError('dependency plan upgrades/removes existing packages; review system maintenance separately')
    prior = {p: subprocess.run(['dpkg-query', '-W', '-f=${Status}', p], capture_output=True, text=True).returncode == 0 for p in packages}
    policy = Path('/usr/sbin/policy-rc.d')
    if policy.exists() or policy.is_symlink():
        raise ValueError('existing service-start policy requires manual review; not replaced')
    state.atomic(policy, b'#!/bin/sh\nexit 101\n', mode=0o755)
    try:
        subprocess.run([*cmd, '-y'], check=True, timeout=600,
                       env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', DEBIAN_FRONTEND='noninteractive', NEEDRESTART_MODE='l'))
    finally:
        if policy.is_file() and policy.read_bytes() == b'#!/bin/sh\nexit 101\n':
            policy.unlink()
    if name == 'clamav' and not prior.get('clamav-freshclam'):
        subprocess.run(['systemctl', 'disable', '--now', 'clamav-freshclam.service'], check=True, timeout=30, capture_output=True)
    managed = paths()
    managed[name] = dict(binary=shutil.which(REGISTRY[name]['binary']), method='apt',
                         packages_created=[p for p, existed in prior.items() if not existed], installed_at=now())
    save(BASE / 'managed.json', managed)
    return detect(name)


def remove(name, approve):
    if not approve:
        raise ValueError('removal requires --approve')
    with lock():
        managed = paths()
        if name not in managed:
            raise ValueError('engine is independently managed; removal refused')
        record = managed[name]
        if record['method'] == 'apt':
            # Deliberately retain shared distribution dependencies and databases.
            raise ValueError('APT packages retained; package removal requires administrator package review')
        directory = BASE / 'engines' / name
        if directory.is_symlink() or directory.parent != BASE / 'engines':
            raise ValueError('unsafe managed engine directory')
        shutil.rmtree(directory)
        del managed[name]
        save(BASE / 'managed.json', managed)


def import_rules(source, checksum, version, license_id, coverage, test_file, approve, memory=512):
    if not approve or not re.fullmatch(r'[A-Za-z0-9_.+-]+', version) or not license_id or not coverage:
        raise ValueError('reviewed rules require --approve, version, license and explicit coverage')
    source = regular(source)
    data = source.read_bytes()
    if len(data) > 8 * 1024 * 1024 or sha(data) != checksum:
        raise ValueError('rule checksum mismatch or source too large')
    text = data.decode('utf-8')
    if re.search(r'(?m)^\s*include\s|import\s+"console"', text):
        raise ValueError('external includes/console output are not allowed in activated rules')
    if not re.search(r'\brule\s+[A-Za-z_][A-Za-z0-9_]*', text):
        raise ValueError('no rule declarations; empty protection refused')
    engine = detect('yara-x')
    if engine['status'] != 'available':
        raise ValueError('compatible YARA-X required to validate rules')
    with lock():
        folder = BASE / 'rules' / version
        if folder.exists():
            raise ValueError('rule version already exists; immutable versions required')
        state.secure_dir(folder)
        state.atomic(folder / 'rules.yar', data)
        env = environment(folder, BASE)
        result = run([engine['binary'], 'compile', '--output', folder / 'rules.yarc', folder / 'rules.yar'],
                     folder, env, memory_mb=memory)
        if result['code'] != 0 or result['status'] != 'completed':
            raise ValueError('rule compilation failed; no activation')
        fixture = regular(test_file)
        result = run([engine['binary'], 'scan', '--disable-console-logs', '--output-format', 'ndjson',
                      '--compiled-rules', folder / 'rules.yarc', fixture], folder, env, memory_mb=memory)
        if result['code'] != 0 or not any(json.loads(s).get('rules') for s in result['stdout'].splitlines() if s.strip()):
            raise ValueError('positive-control fixture did not match; no rule activation')
        record = dict(version=version, sha256=sha(data), compiled_sha256=sha((folder / 'rules.yarc').read_bytes()),
                      updated_at=now(), license=license_id, coverage=coverage,
                      engine_version=engine['version'], source=str(source), positive_control_sha256=sha(fixture.read_bytes()),
                      path=str(folder / 'rules.yarc'))
        save(BASE / 'rules/current.json', record)
        return record
