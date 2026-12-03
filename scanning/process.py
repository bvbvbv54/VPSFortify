"""Bounded one-shot execution. External scans require a real systemd sandbox."""
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import tempfile
import time
import uuid


def environment(home, base):
    home = Path(home)
    base = Path(base)
    return dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LANG='C', LC_ALL='C',
                HOME=str(home), TMPDIR=str(home), XDG_CONFIG_HOME=str(home), NO_COLOR='1',
                GRYPE_DB_AUTO_UPDATE='false', GRYPE_CHECK_FOR_APP_UPDATE='false',
                SYFT_CHECK_FOR_APP_UPDATE='false', GRYPE_DB_VALIDATE_AGE='true',
                GRYPE_DB_VALIDATE_BY_HASH_ON_START='true',
                GRYPE_DB_CACHE_DIR=str(base / 'databases/grype'))


def run(*args, **kwargs):
    if kwargs.get('probe'):
        if os.geteuid() != 0:
            raise ValueError('version namespace setup requires administrator authorization')
        with tempfile.TemporaryDirectory(prefix='vpsfortify-probe-', dir='/run') as root:
            Path(root).chmod(0o755)
            return _run(*args, **kwargs, _probe_root=Path(root))
    return _run(*args, **kwargs)


def _run(argv, directory, env, *, timeout=120, memory_mb=512, sandbox=True, online=False, writable=(), working_directory=None,
         private_tmp=False, unprivileged=False, probe=False, _probe_root=None):
    directory = Path(directory)
    if sandbox:
        if os.geteuid() != 0 or not Path('/run/systemd/system').is_dir() or not shutil.which('systemd-run'):
            raise ValueError('external scanning requires root and systemd read-only/network/resource isolation')
        unit = 'vpsfortify-scan-' + uuid.uuid4().hex
        properties = ['ProtectSystem=strict', 'ProtectHome=read-only', f'PrivateTmp={"yes" if private_tmp else "no"}',
                      'NoNewPrivileges=yes', f'MemoryMax={memory_mb}M', 'MemorySwapMax=0',
                      'CPUQuota=25%', 'TasksMax=64', 'Nice=19', 'IOWeight=10', 'UMask=0077',
                      'LimitCORE=0', 'LimitFSIZE=16M', 'OOMScoreAdjust=1000',
                      'TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,size=16M,nr_inodes=2048,mode=1777 /var/tmp:rw,nosuid,nodev,noexec,size=16M,nr_inodes=2048,mode=1777',
                      'ReadWritePaths=' + ' '.join(map(str, [directory, *writable])),
                      f'WorkingDirectory={working_directory or directory}',
                      f'RuntimeMaxSec={timeout}s', 'KillMode=control-group',
                      'CPUAccounting=yes', 'MemoryAccounting=yes', 'IOAccounting=yes']
        # No third-party process launched through this compatibility wrapper receives root.
        properties += ['CapabilityBoundingSet=', 'AmbientCapabilities=', 'PrivateDevices=yes',
                       'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', 'ProtectKernelLogs=yes',
                       'ProtectControlGroups=yes', 'RestrictSUIDSGID=yes', 'RestrictRealtime=yes',
                       'RestrictNamespaces=yes', 'LockPersonality=yes']
        if unprivileged:
            properties.append('User=nobody')
        else:
            properties.append('DynamicUser=yes')
        if probe:
            # Version code is as untrusted as scan code. Give it a minimal read-only
            # namespace, private temporary space and no host application data.
            executable = Path(argv[0]).resolve(strict=True)
            source = executable.parent if executable.name == 'lynis' else executable
            properties += ['RootDirectory=' + str(_probe_root), 'MountAPIVFS=yes',
                           'BindReadOnlyPaths=/usr /bin /sbin /lib -/lib64 -/etc/ld.so.cache -/etc/alternatives',
                           'BindReadOnlyPaths=' + str(source),
                           'BindReadOnlyPaths=-/usr/share/lynis',
                           'PrivateTmp=yes', 'WorkingDirectory=' + str(working_directory or '/tmp')]
            env = dict(env, HOME='/tmp', TMPDIR='/tmp', XDG_CONFIG_HOME='/tmp')
        if not online:
            properties.append('PrivateNetwork=yes')
        command = ['systemd-run', '--quiet', '--pipe', '--wait', '--collect', '--unit', unit]
        for prop in properties:
            command += ['--property', prop]
        # systemd services do not inherit the caller's environment automatically.
        for key, value in env.items():
            command += ['--setenv', key + '=' + value]
        command += ['--', *map(str, argv)]
    else:
        unit = None
        command = list(map(str, argv))
    started = time.monotonic()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    cgroup = {}
    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        child = subprocess.Popen(command, cwd=directory, env=env, stdout=output, stderr=errors,
                                 start_new_session=True, preexec_fn=limits)
        status = 'completed'
        try:
            deadline = started + timeout + 5
            while child.poll() is None:
                if time.monotonic() > deadline:
                    raise subprocess.TimeoutExpired(command, timeout)
                if unit:
                    sample = subprocess.run(['systemctl', 'show', unit + '.service',
                                             '-p', 'CPUUsageNSec', '-p', 'MemoryPeak',
                                             '-p', 'IOReadBytes', '-p', 'IOWriteBytes'],
                                            capture_output=True, text=True, timeout=3)
                    for line in sample.stdout.splitlines():
                        key, _, value = line.partition('=')
                        if value.isdigit() and int(value) < 2**63:
                            cgroup[key] = max(cgroup.get(key, 0), int(value))
                time.sleep(0.3)
            code = child.returncode
            if unit and code == 124:
                status = 'timed-out'
            if unit:
                outcome = subprocess.run(['systemctl', 'show', unit + '.service', '-p', 'Result', '-p', 'ExecMainStatus'],
                                         capture_output=True, text=True, timeout=3).stdout
                if 'Result=timeout' in outcome or 'Result=watchdog' in outcome:
                    status = 'timed-out'
                elif 'Result=oom-kill' in outcome:
                    status = 'resource-limit'
        except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
            status = 'timed-out' if isinstance(exc, subprocess.TimeoutExpired) else 'cancelled'
            if unit:
                subprocess.run(['systemctl', 'stop', unit + '.service'], capture_output=True, timeout=15)
            try:
                os.killpg(child.pid, signal.SIGTERM)
                child.wait(timeout=3)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
            code = child.returncode
        finally:
            if unit and status in ('timed-out', 'cancelled', 'resource-limit'):
                subprocess.run(['systemctl', 'stop', unit + '.service'], capture_output=True, timeout=15)
        output.seek(0); errors.seek(0)
        limit = 16 * 1024 * 1024
        stdout, stderr = output.read(limit + 1), errors.read(limit + 1)
    if len(stdout) > limit or len(stderr) > limit:
        status = 'output-limit'; stdout = b''; stderr = b''
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    metrics = dict(duration_seconds=round(time.monotonic() - started, 3),
                   child_cpu_seconds=round(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, 3),
                   wrapper_peak_rss_kib=after.ru_maxrss,
                   resource_limit_memory_mb=memory_mb if sandbox else None,
                   sampled_cgroup_counters=cgroup,
                   measurement_limit='Cgroup counters sampled during execution; final counters of short-lived services may be unavailable. Wrapper rusage is not scanner RSS.' if sandbox else 'Child process rusage')
    return dict(code=code, status=status, stdout=stdout.decode('utf-8', 'replace'),
                stderr=stderr.decode('utf-8', 'replace'), metrics=metrics)
