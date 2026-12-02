"""Unified sequential scan orchestration. Scan operations never install or refresh data."""
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
import uuid
from common import BASE, ROOT, REGISTRY, deduplicate, load, now, sanitize, save, sha, state, private_save
from adapters import (parse_native, parse_lynis, parse_grype, parse_yara, parse_gitleaks,
                      parse_clamav, parse_osquery, parse_aide)
from manage import binary, detect, lock, log
from process import environment, run
from scope import create_view

PROFILES = {'quick': ['native'], 'full': ['native', 'lynis', 'grype', 'yara-x', 'aide'],
            'post-breach': ['native', 'lynis', 'grype', 'yara-x', 'aide', 'osquery']}
LYNIS_GROUPS = ('authentication', 'firewalls', 'kernel', 'logging', 'ssh')


def nobody_ids():
    try:
        import pwd
        account = pwd.getpwnam('nobody')
        return account.pw_uid, account.pw_gid
    except (ImportError, KeyError):
        raise ValueError('Lynis sandbox requires the existing nobody account')


def age_days(timestamp):
    value = dt.datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return (dt.datetime.now(dt.timezone.utc) - value).total_seconds() / 86400


def database_status(name, folder, env, memory):
    if name == 'yara-x':
        info = load(BASE / 'rules/current.json')
        if not info:
            return dict(status='missing-rules')
        if sha(Path(info['path']).read_bytes()) != info['compiled_sha256']:
            return dict(status='invalid-integrity')
        return dict(status='stale-database' if age_days(info['updated_at']) > REGISTRY[name]['max_age_days'] else 'ready', **info)
    if name == 'grype':
        result = run([binary(name), 'db', 'status', '-o', 'json'], folder, env, memory_mb=memory)
        if result['code'] != 0:
            return dict(status='missing-database')
        info = json.loads(result['stdout'])
        built = info.get('built') or info.get('builtAt')
        if not built or info.get('status') not in ('valid', 'Valid'):
            return dict(status='invalid-database', details=sanitize(info))
        return dict(status='stale-database' if age_days(built) > REGISTRY[name]['max_age_days'] else 'ready',
                    version=str(info.get('schemaVersion', info.get('schema', 'unknown'))), built=built,
                    integrity=info.get('checksum', info.get('hash', 'engine-validated')))
    if name == 'aide':
        info = load(BASE / 'baselines/aide.json')
        if not info:
            return dict(status='missing-trusted-baseline')
        if sha(Path(info['database']).read_bytes()) != info['sha256']:
            return dict(status='invalid-integrity')
        return dict(status='ready', **info)
    if name == 'clamav':
        info = load(BASE / 'databases/clamav.json')
        if not info or not any((BASE / 'databases/clamav').glob('*.c[vl]d')):
            return dict(status='missing-database')
        return dict(status='stale-database' if age_days(info['updated_at']) > REGISTRY[name]['max_age_days'] else 'ready', **info)
    return dict(status='ready', version=REGISTRY[name]['database'])


def available_memory_mb():
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) // 1024
    return 0


def replace_paths(value, mapping):
    if isinstance(value, dict):
        return {k: replace_paths(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [replace_paths(v, mapping) for v in value]
    if isinstance(value, str):
        for staged, original in mapping.items():
            value = value.replace(staged, original)
    return value


def remap(findings, mapping):
    for f in findings:
        for staged, original in mapping.items():
            if f['affected'] == staged or f['affected'].startswith(staged + os.sep) or f['affected'].startswith(staged + ':'):
                f['affected'] = original + f['affected'][len(staged):]
            # Keep sanitized original records while replacing temporary view paths.
        f['evidence'] = replace_paths(f['evidence'], mapping)
    return findings


def execute_lynis(info, args, folder):
    uid, gid = nobody_ids()
    version = info['version']
    findings = []
    metrics = []
    completed = []
    status = 'completed'
    start = time.monotonic()
    work = Path(tempfile.mkdtemp(prefix='vpsfortify-lynis-', dir='/opt'))
    try:
        os.chown(work, uid, gid)
        os.chmod(work, 0o700)
        home = work / 'home'; home.mkdir(mode=0o700)
        os.chown(home, uid, gid)
        env = environment(home, BASE)
        source = Path(info['binary']).resolve().parent
        for path in source.rglob('*'):
            if path.is_symlink():
                target = path.resolve(strict=True)
                if source not in target.parents or not (target.is_file() or target.is_dir()):
                    raise ValueError('Lynis source link escapes its reviewed tree')
        working_directory = home / 'lynis-source'
        shutil.copytree(source, working_directory, symlinks=False,
                        ignore=shutil.ignore_patterns('.git', '.github'))
        for path in (working_directory, *working_directory.rglob('*')):
            current = path.lstat()
            if stat.S_ISLNK(current.st_mode) or not (stat.S_ISDIR(current.st_mode) or stat.S_ISREG(current.st_mode)):
                raise ValueError('Lynis source contains an unsafe entry')
            os.chown(path, uid, gid)
            os.chmod(path, 0o755 if stat.S_ISDIR(current.st_mode) or current.st_mode & 0o111 else 0o644)
        executable = working_directory / 'lynis'
        profile = home / 'lynis.prf'
        profile.write_text('colors=no\nquick=yes\nrefresh-repositories=no\nskip-plugins=yes\nupload=no\nerror-on-warnings=no\n')
        os.chown(profile, uid, gid)
        os.chmod(profile, 0o600)

        deadline = start + args.timeout
        for group in LYNIS_GROUPS:
            remaining = int(deadline - time.monotonic())
            if remaining < 1:
                status = 'timed-out'
                break
            report = home / f'lynis-{group}.dat'
            result = run([executable, 'audit', 'system', '--quick', '--no-colors', '--profile', profile,
                          '--logfile', home / f'lynis-{group}.log', '--report-file', report,
                          '--tests-from-group', group], work, env, timeout=remaining,
                         memory_mb=args.memory_mb, sandbox=True, working_directory=working_directory,
                         private_tmp=True, unprivileged=True)
            metrics.append(result['metrics'])
            if result['status'] != 'completed':
                status = result['status']
                break
            if result['code'] != 0:
                status = 'failed'
                break
            try:
                findings.extend(parse_lynis(report.read_text(), version))
            except (ValueError, KeyError, TypeError, OSError):
                status = 'failed'
                break
            completed.append(group)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if metrics:
        measurements = dict(
            duration_seconds=round(sum(m.get('duration_seconds', 0) for m in metrics), 3),
            child_cpu_seconds=round(sum(m.get('child_cpu_seconds', 0) for m in metrics), 3),
            wrapper_peak_rss_kib=max(m.get('wrapper_peak_rss_kib', 0) for m in metrics),
            resource_limit_memory_mb=args.memory_mb,
            sampled_cgroup_counters={group: m.get('sampled_cgroup_counters', {})
                                     for group, m in zip(completed, metrics)},
            measurement_limit='Per-group systemd counters are sampled during execution; short-lived final counters may be unavailable.')
    else:
        measurements = dict(duration_seconds=round(time.monotonic() - start, 3),
                            child_cpu_seconds=0, resource_limit_memory_mb=args.memory_mb)
    detected = [f for f in findings if f['verification_status'] not in ('pass', 'skip', 'unsupported')]
    if status == 'completed':
        status = 'completed-findings' if detected else 'completed-no-findings'
    elif completed and status == 'timed-out':
        status = 'partially-scanned'
    private_save(folder / 'sanitized-output.json',
                 dict(scanner='lynis', groups_completed=completed,
                      parsed_records=[f['evidence'] for f in findings]))
    return findings, dict(engine='lynis', status=status, version=version,
                          database=dict(status='ready', version='bundled-tests'), findings=len(findings),
                          coverage=dict(scope='Selected system configuration test groups; network isolated; no plugins or repository refresh',
                                        groups=completed, expected_groups=list(LYNIS_GROUPS)),
                          metrics=measurements,
                          error='Execution or parsing incomplete; no clean-scan conclusion' if status in ('failed', 'timed-out', 'partially-scanned') else None)


def execute(name, info, args, folder):
    if name == 'lynis':
        return execute_lynis(info, args, folder)
    home = folder / 'home'; home.mkdir(mode=0o700)
    env = environment(home, BASE)
    version = info['version']
    executable = info['binary']
    database = database_status(name, folder, env, args.memory_mb) if name != 'native' else dict(status='ready', version='native-controls')
    if database['status'] != 'ready':
        return [], dict(engine=name, status=database['status'], version=version, database=database)
    mapping = {}; coverage = {'scope': 'native fixed system metadata'}
    parser = None
    if name == 'native':
        command = ['bash', executable, 'audit', '--format', 'json', '--quiet']
        if args.profile == 'quick':
            command += ['--module', 'ssh,users,firewall,fail2ban,updates,exposure,secrets,backups,monitoring']
    elif name == 'grype':
        if args.container_archive:
            archive = Path(args.container_archive).resolve(strict=True)
            if archive.is_symlink() or not archive.is_file():
                raise ValueError('container archive must be a regular local file')
            target = 'docker-archive:' + str(archive)
            coverage = {'scope': 'Explicit local container archive; no runtime socket or registry access'}
        else:
            if not Path('/var/lib/dpkg/status').is_file():
                return [], dict(engine=name, status='unsupported', version=version, limitation='Installed OS package staging currently supports dpkg only')
            stage = folder / 'os-packages'
            (stage / 'var/lib/dpkg').mkdir(parents=True, mode=0o700)
            (stage / 'etc').mkdir(mode=0o700)
            shutil.copyfile('/var/lib/dpkg/status', stage / 'var/lib/dpkg/status')
            shutil.copyfile('/etc/os-release', stage / 'etc/os-release')
            target = 'dir:' + str(stage)
            coverage = {'scope': 'Installed dpkg status and os-release only; application dependencies intentionally not inspected',
                        'package_metadata_bytes': (stage / 'var/lib/dpkg/status').stat().st_size}
        command = [executable, target, '-o', 'json']
    elif name in ('yara-x', 'clamav', 'gitleaks'):
        scopes = args.scope if name == 'yara-x' else args.document_scope if name == 'clamav' else args.secret_scope
        if not scopes:
            return [], dict(engine=name, status='skipped', version=version, limitation='Explicit workload-specific file scope required')
        mapping, coverage = create_view(scopes, args.exclude, folder / 'view', args.max_files, args.max_file_mb * 1024 * 1024)
        if not mapping:
            return [], dict(engine=name, status='partially-scanned', version=version, coverage=coverage, limitation='No eligible files; no clean-scan conclusion')
        file_list = folder / 'files.txt'
        file_list.write_text('\n'.join(mapping) + '\n')
        if name == 'yara-x':
            command = [executable, 'scan', '--disable-console-logs', '--output-format', 'ndjson', '--threads', '1',
                       '--timeout', str(args.timeout), '--no-mmap', '--compiled-rules', database['path'], '--scan-list', file_list]
        elif name == 'clamav':
            command = [executable, '--database', BASE / 'databases/clamav', '--file-list', file_list,
                       '--infected', '--no-summary', '--max-filesize', f'{args.max_file_mb}M',
                       '--max-scansize', '64M', '--max-recursion', '8', '--max-files', str(args.max_files)]
        else:
            (folder / 'gitleaks.toml').write_text('[extend]\nuseDefault = true\n')
            (folder / '.gitleaksignore').write_text('')
            command = [executable, 'dir', folder / 'view', '--no-banner', '--no-color', '--redact=100',
                       '--config', folder / 'gitleaks.toml', '--gitleaks-ignore-path', folder / '.gitleaksignore',
                       '--ignore-gitleaks-allow', '--report-format', 'json', '--report-path', folder / 'gitleaks.json',
                       '--max-target-megabytes', str(args.max_file_mb), '--timeout', str(args.timeout)]
    elif name == 'aide':
        command = [executable, '--check', '--config', database['config']]
        coverage = {'scope': database['scopes'], 'baseline_created': database['created_at']}
    else:
        command = [executable, '--json', '--disable_events=true', '--disable_extensions=true', '--disable_logging=true',
                   'SELECT pid,name,path,uid,euid,on_disk FROM processes WHERE on_disk=0 LIMIT 100;']
        coverage = {'scope': 'Additional deleted-executable process indicator only; native socket inventory reused'}
    lynis_cwd = Path(executable).resolve().parent if name == 'lynis' else None
    if name == 'lynis' and not (lynis_cwd / 'include').is_dir() and Path('/usr/share/lynis/include').is_dir():
        lynis_cwd = Path('/usr/share/lynis')
    result = run(command, folder, env, timeout=args.timeout, memory_mb=args.memory_mb, sandbox=name != 'native',
                 working_directory=lynis_cwd)
    good_codes = {'native': (0, 2, 3), 'lynis': (0,), 'grype': (0,), 'yara-x': (0,),
                  'clamav': (0, 1), 'gitleaks': (0, 1), 'aide': tuple(range(8)), 'osquery': (0,)}
    status = result['status']
    findings = []
    if status == 'completed' and result['code'] in good_codes[name]:
        try:
            if name == 'native':
                findings = parse_native(result['stdout'], version)
            elif name == 'lynis':
                findings = parse_lynis((folder / 'lynis-report.dat').read_text(), version)
            elif name == 'grype':
                findings = parse_grype(result['stdout'], version, str(database))
            elif name == 'yara-x':
                findings = parse_yara(result['stdout'], version, database['version'])
            elif name == 'clamav':
                findings = parse_clamav(result['stdout'], version, database.get('version', database['updated_at']))
            elif name == 'gitleaks':
                findings = parse_gitleaks((folder / 'gitleaks.json').read_text(), version)
            elif name == 'aide':
                findings = parse_aide(result['stdout'], result['code'], version, database['sha256'])
            else:
                findings = parse_osquery(result['stdout'], version)
            findings = remap(findings, mapping)
            detected = [f for f in findings if f['verification_status'] not in ('pass', 'skip', 'unsupported')]
            status = 'completed-findings' if detected else 'completed-no-findings'
            if coverage.get('truncated') or coverage.get('skipped') or (name == 'native' and result['code'] == 3):
                status = 'partially-scanned'
        except (ValueError, KeyError, TypeError, OSError):
            status = 'failed'; result['stderr'] = 'Malformed or missing scanner output; no clean-scan claim'
    elif status == 'completed':
        status = 'failed'
    # Persist only parsed/sanitized originals, never raw stdout, secret matches or file content.
    original = dict(scanner=name, code=result['code'], parsed_records=[f['evidence'] for f in findings])
    private_save(folder / 'sanitized-output.json', original)
    for child in folder.iterdir():
        if child.name == 'sanitized-output.json':
            continue
        if child.is_dir(): shutil.rmtree(child, ignore_errors=True)
        else: child.unlink(missing_ok=True)
    return findings, dict(engine=name, status=status, version=version, database=database,
                          findings=len(findings), coverage=coverage, metrics=result['metrics'],
                          error='Execution or parsing incomplete; inspect engine health' if status == 'failed' else None)


def scan(args):
    names = args.engines.split(',') if args.engines else PROFILES.get(args.profile, [])
    if not names or len(set(names)) != len(names) or any(n not in REGISTRY for n in names):
        raise ValueError('select unique approved engines; custom profile requires --engines')
    if not 1 <= args.timeout <= 1800 or not 64 <= args.memory_mb <= 4096 or not 1 <= args.max_files <= 20000 or not 1 <= args.max_file_mb <= 64:
        raise ValueError('scan resource parameters outside supported bounds')
    if os.geteuid() != 0 and names != ['native']:
        raise ValueError('external scan profiles require root read-only sandbox')
    started = time.monotonic()
    run_id = dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ-') + uuid.uuid4().hex[:16]
    findings, engines = [], []
    def perform(folder):
        for index, name in enumerate(names):
            info = detect(name)
            log(f"[RUNNING] {index + 1}/{len(names)} {name} version={info.get('version')} status={info['status']}")
            if info['status'] != 'available':
                engines.append(info); continue
            required = REGISTRY[name]['minimum_memory_mb']
            if name != 'native' and (args.memory_mb < required or available_memory_mb() < required + 128):
                engines.append(dict(engine=name, status='skipped', version=info['version'], limitation='Insufficient safe memory headroom/budget')); continue
            work = folder / name; work.mkdir(mode=0o700)
            try:
                found, report = execute(name, info, args, work)
                findings.extend(found); engines.append(report)
            except (OSError, ValueError, KeyError) as exc:
                # Exception text may contain input fragments; persist the exception type only.
                engines.append(dict(engine=name, status='failed', error=type(exc).__name__, limitation='Engine/data/scope preflight failed; no clean-scan conclusion'))
            finally:
                for private in ('view', 'gitleaks.json', 'lynis.log', 'lynis-report.dat', 'os-packages'):
                    p = work / private
                    if p.is_dir(): shutil.rmtree(p, ignore_errors=True)
                    elif p.exists(): p.unlink()
            log(f"[{engines[-1]['status'].upper()}] {name}; normalized findings={engines[-1].get('findings', 0)}; elapsed={time.monotonic() - started:.1f}s")
        return dict(schema_version=2, run_id=run_id, generated_at=now(), profile=args.profile,
                    duration_seconds=round(time.monotonic() - started, 3), engines=engines,
                    findings=deduplicate(findings), limitations=[
                        'A clean scan does not establish absence of malware or restore system trust.',
                        'Local root can falsify tools, rules, metadata and baselines.',
                        'No scanner installation, database update, remediation, deletion, quarantine, service action or evidence upload is performed by scan.'])
    if os.geteuid() == 0:
        with lock():
            if shutil.disk_usage(BASE).free < 512 * 1024 * 1024:
                raise ValueError('scan requires 512 MiB free disk headroom')
            folder = state.secure_dir(BASE / 'reports' / run_id)
            report = perform(folder)
            save(folder / 'report.json', report)
            checksums = []
            for item in sorted(folder.rglob('*')):
                if item.is_file() and item.name != 'SHA256SUMS' and not item.is_symlink():
                    checksums.append(f"{sha(item.read_bytes())}  {item.relative_to(folder).as_posix()}")
            state.atomic(folder / 'SHA256SUMS', ('\n'.join(checksums) + '\n').encode())
    else:
        with tempfile.TemporaryDirectory(prefix='vpsfortify-scan-') as d:
            report = perform(Path(d))
    return report
