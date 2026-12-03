#!/usr/bin/env python3
"""One approved operation. Invoked by fixed systemd units under assigned identities."""
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import resource
import signal
import subprocess
import sys
import tempfile
import time

# -I ignores administrator and service-account Python environment and user packages.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from policy import load, job, ROOT, trusted, MAINTENANCE
from units import identity, workspace
sys.path.insert(0, str(ROOT / 'scanning'))
from common import sanitize, grype_database, compatible
import adapters
from execution import run as bounded_run

MAX_OUTPUT = 8 * 1024 * 1024


def grype_status(exe, env, cwd, timeout):
    checked = bounded_run([str(exe), 'db', 'status', '-o', 'json'], env=env, cwd=cwd, timeout=timeout)
    if checked['status'] != 'completed':
        return dict(status='database-' + checked['status'], limitation='Database validation did not complete; integrity is unverified.')
    if checked['code'] != 0:
        return dict(status='invalid-database', limitation='Grype rejected the database; validation remains enabled.')
    return grype_database(json.loads(checked['stdout']))


def drop_observation_capabilities():
    """Retain no elevated read access in the parser after collection."""
    import ctypes
    class Header(ctypes.Structure):
        _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]
    class Caps(ctypes.Structure):
        _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32), ('inheritable', ctypes.c_uint32)]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(47, 4, 0, 0, 0) != 0:  # PR_CAP_AMBIENT_CLEAR_ALL
        raise ValueError('cannot clear ambient observation capability')
    if libc.capset(ctypes.byref(Header(0x20080522, 0)), ctypes.byref((Caps * 2)())) != 0:
        raise ValueError('cannot drop observation capabilities')
    status = Path('/proc/self/status').read_text()
    if any(key + ':\t0000000000000000' not in status for key in ('CapEff', 'CapPrm', 'CapInh', 'CapAmb')):
        raise ValueError('parser still has observation capabilities')


def bounded(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        import stat
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('nonregular scanner output')
        data = stream.read(MAX_OUTPUT + 1)
    if len(data) > MAX_OUTPUT:
        raise ValueError('scanner output exceeds parser budget')
    return data.decode('utf-8', 'replace')


def command(j, work, temp):
    op, exe = j['operation'], j['executable']
    scopes = j['scopes']
    limitation = 'Only administrator-selected mounted resources are visible; unavailable checks are not passes.'
    if op.startswith('lynis'):
        return [exe, 'audit', 'system', '--usecwd', '--quick', '--no-colors', '--profile', str(ROOT / 'security/lynis.prf'),
                '--logfile', str(temp / 'lynis.log'), '--report-file', str(temp / 'lynis.dat')], limitation
    if op == 'grype':
        if scopes:
            if len(scopes) != 1:
                raise ValueError('Grype requires one explicit inventory directory or container archive')
            selected = Path(scopes[0])
            target = ('dir:' if selected.is_dir() else 'docker-archive:') + str(selected)
            return [exe, target, '-o', 'json'], 'Explicit administrator-selected local inventory/archive; no container runtime socket or registry access.'
        stage = temp / 'packages'
        (stage / 'var/lib/dpkg').mkdir(parents=True)
        (stage / 'etc').mkdir()
        import shutil
        shutil.copyfile('/var/lib/dpkg/status', stage / 'var/lib/dpkg/status')
        shutil.copyfile('/etc/os-release', stage / 'etc/os-release')
        return [exe, 'dir:' + str(stage), '-o', 'json'], 'dpkg package metadata only; no application dependencies or container runtime.'
    if op == 'yara-x':
        return [exe, 'scan', '--disable-console-logs', '--output-format', 'ndjson', j['rules'], *scopes], limitation
    if op == 'clamav':
        return [exe, '--database', str(work / 'database'), '--recursive', '--infected', '--no-summary',
                '--max-filesize=16M', '--max-scansize=64M', '--max-recursion=8', '--max-files=2000', *scopes], limitation
    if op == 'gitleaks':
        if len(scopes) != 1:
            raise ValueError('Gitleaks requires one explicitly selected repository per job')
        return [exe, 'dir', scopes[0], '--no-banner', '--no-color', '--redact=100',
                '--config', str(ROOT / 'security/gitleaks.toml'), '--gitleaks-ignore-path', str(ROOT / 'security/empty.ignore'),
                '--ignore-gitleaks-allow', '--report-format', 'json', '--report-path', str(temp / 'gitleaks.json'),
                '--max-target-megabytes=16', '--timeout', str(j['timeout'] - 2)], limitation
    if op.startswith('aide'):
        import re
        config = temp / 'aide.conf'
        config.write_text('database_in=file:' + j['rules'] + '\nreport_url=stdout\nNORMAL=p+i+n+u+g+s+m+c+sha256\n' +
                          '\n'.join('^' + re.escape(p) + '(/.*)?$ NORMAL' for p in scopes) + '\n')
        return [exe, '--check', '--config', str(config)], 'Operator-designated baseline; subset scope and sandbox can reduce integrity coverage. No baseline creation or acceptance during scan.'
    if op == 'osquery':
        return [exe, '--json', '--disable_events=true', '--disable_extensions=true', '--disable_logging=true',
                '--config_plugin=filesystem', '--config_path=/dev/null', '--database_path=' + str(temp / 'osquery'),
                'SELECT pid,name,uid,euid FROM processes LIMIT 100;'], 'One fixed process metadata query; no extensions, daemon, remote queries or arbitrary SQL.'
    if op == 'grype-db':
        return [exe, 'db', 'update'], 'Database refresh only; executable updates require separate administrator approval.'
    if op == 'clamav-db':
        cfg = temp / 'freshclam.conf'
        cfg.write_text('DatabaseDirectory ' + str(work / 'database') + '\nDatabaseMirror database.clamav.net\nChecks 1\n')
        (work / 'database').mkdir(mode=0o700, exist_ok=True)
        return [exe, '--config-file', str(cfg), '--stdout'], 'ClamAV upstream signed definitions; executable is never updated by this job.'
    raise ValueError('operation has no scanner command')


def execute(j, work):
    if j['operation'] in ('observe', 'managed-drift'):
        from observe import collect
        return dict(status='completed', observations=collect(),
                    limitation='Unprivileged metadata only; protected SSH policy, firewall and backups require administrator assessment.')
    if j['operation'] in MAINTENANCE:
        if dt.datetime.now(dt.timezone.utc).hour not in load()['maintenance_hours_utc']:
            return dict(status='outside-maintenance-window')
    exe = trusted(j['executable'])
    # Executable and rules are immutable to this identity. Updates only touch its database.
    if j['rules']:
        trusted(j['rules'])
    runtime = Path(('/var/cache/' if j['operation'] in MAINTENANCE else str(work) + '/') + 'vpsfortify-job-' + j['id'])
    if j['operation'] in MAINTENANCE:
        import shutil
        if j['operation'] == 'grype-db':
            cache = work / 'grype-db'
            if cache.is_symlink():
                raise ValueError('unsafe database cache')
            # Grype can leave its own private download staging after interruption.
            # The workspace-wide flock excludes a concurrent legitimate updater.
            if not shutil.rmtree.avoids_symlink_attacks:
                raise ValueError('safe staging cleanup unavailable')
            for old in list(cache.glob('grype-db-download*'))[:32]:
                if old.is_symlink() or not old.is_dir():
                    old.unlink()
                else:
                    shutil.rmtree(old)
        if shutil.disk_usage(runtime).free < 8 * 1024**3:
            return dict(status='insufficient-disk-headroom', limitation='Database update requires 8 GiB free; no update performed.')
    runtime.mkdir(mode=0o700, exist_ok=True)
    if runtime.is_symlink() or runtime.stat().st_uid != os.geteuid():
        raise ValueError('unsafe scratch directory')
    with tempfile.TemporaryDirectory(prefix='job-', dir=runtime) as name:
        temp = Path(name)
        argv, limitation = command(j, work, temp)
        env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C', LC_ALL='C', HOME=str(temp),
                   TMPDIR=str(temp), XDG_CONFIG_HOME=str(temp), NO_COLOR='1',
                   GRYPE_DB_AUTO_UPDATE='false', GRYPE_CHECK_FOR_APP_UPDATE='false',
                   GRYPE_DB_VALIDATE_AGE='true',
                   SYFT_CHECK_FOR_APP_UPDATE='false', GRYPE_DB_VALIDATE_BY_HASH_ON_START='true',
                   GRYPE_DB_CACHE_DIR=str(work / 'grype-db'))
        if j['operation'] == 'grype-db':
            env['GRYPE_DB_AUTO_UPDATE'] = 'true'
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        file_limit = 4 * 1024**3 if j['operation'] in MAINTENANCE else MAX_OUTPUT
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_limit, file_limit))
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        start = time.monotonic()
        cwd = (exe.parent if (exe.parent / 'include').is_dir() else Path('/usr/share/lynis')) if j['operation'].startswith('lynis') else temp
        import re
        op = j['operation']
        engine_name = {'lynis-comprehensive': 'lynis', 'aide-protected': 'aide', 'grype-db': 'grype', 'clamav-db': 'clamav'}.get(op, op)
        version_args = ['show', 'version', '--usecwd'] if engine_name == 'lynis' else ['version'] if engine_name == 'grype' else ['--version']
        version_probe = bounded_run([str(exe), *version_args], env=env, cwd=cwd, timeout=min(60, j['timeout'] - 2))
        if version_probe['status'] != 'completed':
            return dict(status='version-probe-' + version_probe['status'], limitation='Version verification did not complete; no scan performed.')
        match = re.search(r'\b\d+\.\d+(?:\.\d+)?', version_probe['stdout'] + version_probe['stderr'])
        version = match[0] if match else 'unknown'
        if version_probe['status'] != 'completed' or version_probe['code'] != 0 or not compatible(engine_name, version):
            return dict(status='unsupported-version', version=version, limitation='No scan performed; version probe used the same identity and sandbox as execution.')
        database = None
        if j['operation'] == 'grype':
            database = grype_status(exe, env, cwd, max(1, j['timeout'] - 2 - (time.monotonic() - start)))
            if database['status'] != 'ready':
                return dict(status=database['status'], database=database, limitation='No vulnerability scan performed; no clean-scan conclusion.')
        result = bounded_run(argv, env=env, cwd=cwd, timeout=max(1, j['timeout'] - 2 - (time.monotonic() - start)))
        if result['status'] != 'completed':
            return dict(status=result['status'], limitation='No clean-scan conclusion; all remaining cgroup members are terminated by systemd.')
        code, text = result['code'], result['stdout']
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        op = j['operation']
        if op in ('lynis-comprehensive', 'aide-protected'):
            drop_observation_capabilities()
        effective = next(line.split()[1] for line in Path('/proc/self/status').read_text().splitlines() if line.startswith('CapEff:'))
        if int(effective, 16) != 0:
            raise ValueError('output parser must not retain elevated capabilities')
        records = []
        good = (0, 1) if op in ('clamav', 'gitleaks') else tuple(range(8)) if op.startswith('aide') else (0,)
        if code not in good:
            return dict(status='failed', exit_code=code, limitation=limitation)
        if op == 'grype-db':
            database = grype_status(exe, env, cwd, max(1, j['timeout'] - 2 - (time.monotonic() - start)))
            if database['status'] != 'ready':
                return dict(status=database['status'], database=database, limitation='Database update did not produce a validated fresh schema-6 database.')
        coverage = None
        if op.startswith('lynis'):
            lynis_report = bounded(temp / 'lynis.dat')
            records = adapters.parse_lynis(lynis_report, version)
            coverage = adapters.lynis_coverage(lynis_report)
        elif op.startswith('aide'):
            records = adapters.parse_aide(text, code, version, 'operator-designated')
        elif op == 'grype':
            records = adapters.parse_grype(text, version, 'local-updated-cache')
        elif op == 'yara-x':
            records = adapters.parse_yara(text, version, 'operator-approved')
        elif op == 'clamav':
            records = adapters.parse_clamav(text, version, 'local-updated-cache')
        elif op == 'gitleaks':
            records = adapters.parse_gitleaks(bounded(temp / 'gitleaks.json'), version)
        elif op == 'osquery':
            records = adapters.parse_osquery(text, version)
        return dict(status='completed-with-coverage-limitations', exit_code=code, version=version, findings=sanitize(records), database=database, coverage=coverage,
                    parser_identity=dict(uid=os.geteuid(), effective_capabilities=int(effective, 16)),
                    limitation=limitation, metrics=dict(duration_seconds=round(time.monotonic() - start, 3),
                    cpu_seconds=round(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, 3),
                    child_peak_rss_kib=after.ru_maxrss,
                    disk_bytes=sum(p.lstat().st_size for p in temp.rglob('*') if p.is_file() and not p.is_symlink())))


def main():
    if len(sys.argv) != 2:
        raise ValueError('one fixed job identifier required')
    j = job(load(), sys.argv[1])
    import pwd
    account = pwd.getpwnam(identity(j))
    if (os.geteuid() == 0 or os.geteuid() != account.pw_uid or os.getegid() == 0 or
            os.getegid() != account.pw_gid or os.getgroups() not in ([], [account.pw_gid])):
        raise ValueError('incorrect execution identity')
    # Fail closed if somebody directly invokes this worker outside its systemd unit.
    # This is defense in depth, not an authorization grant to unprivileged callers.
    status = Path('/proc/self/status').read_text()
    expected = '0000000000000004' if j['operation'] in ('lynis-comprehensive', 'aide-protected') else '0000000000000000'
    if 'NoNewPrivs:\t1' not in status or ('CapBnd:\t' + expected) not in status or ('CapEff:\t' + expected) not in status:
        raise ValueError('required sandbox privilege restrictions absent')
    work = workspace(j)
    from storage import check_job
    check_job(j)
    import stat
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('unsafe worker workspace')
    fd = os.open(work / '.execution.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        began = time.monotonic()
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            result = execute(j, work)
        except (OSError, ValueError, KeyError, TypeError, RecursionError, MemoryError):
            result = dict(status='failed', limitation='Execution, isolation or bounded parsing failed; no clean-scan conclusion.')
        final_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        result.setdefault('metrics', dict(duration_seconds=round(time.monotonic() - began, 3),
                          cpu_seconds=round(final_usage.ru_utime + final_usage.ru_stime - usage.ru_utime - usage.ru_stime, 3),
                          child_peak_rss_kib=final_usage.ru_maxrss))
        result.update(schema_version=1, job=j['id'], operation=j['operation'], uid=os.geteuid(),
                      invocation_id=os.environ.get('INVOCATION_ID', ''), generated_at=dt.datetime.now(dt.timezone.utc).isoformat())
        # Never follow worker-created output links. A worker can falsify its own report,
        # but that report is never an authorization or input to privileged mutation.
        encoded = json.dumps(sanitize(result), indent=2).encode()
        if len(encoded) > MAX_OUTPUT:
            encoded = b'{"status":"report-budget-exceeded"}'
        out, name = tempfile.mkstemp(prefix='.report-', dir=work)
        try:
            with os.fdopen(out, 'wb') as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, work / (j['id'] + '.json'))
        finally:
            if os.path.exists(name):
                os.unlink(name)
        return 0 if result['status'].startswith('completed') else 1
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError):
        raise SystemExit(1)
