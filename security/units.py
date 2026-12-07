"""Generate fixed services from validated policy, never from scanner results."""
from policy import ROOT, STATE, SANDBOXES, ACCOUNTS, SCHEDULES


def identity(j):
    op = j['operation']
    engine = {'grype-db': 'grype', 'clamav-db': 'clamav'}.get(op, op)
    return ACCOUNTS.get(engine, ACCOUNTS['coordinator'])


def workspace(j):
    user = identity(j)
    return STATE / user


def service(j, protected=()):
    op, user = j['operation'], identity(j)
    work = workspace(j)
    elevated = op in ('lynis-comprehensive', 'aide-protected')
    observe = op in ('observe', 'managed-drift')
    lines = [
        '[Unit]', 'Description=VPSFortify approved job ' + j['id'],
        'ConditionPathExists=/etc/vpsfortify/autonomous.json',
        '[Service]', 'Type=oneshot', 'User=' + user, 'Group=' + user, 'Slice=vpsfortify-security.slice',
        'ExecStart=/usr/bin/python3 -B -I -S ' + str(ROOT / 'security/worker.py') + ' ' + j['id'],
        'WorkingDirectory=' + str(work), 'Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C LC_ALL=C',
        'TemporaryFileSystem=/tmp:rw,nosuid,nodev,noexec,size=16M,nr_inodes=2048,mode=1777 /var/tmp:rw,nosuid,nodev,noexec,size=16M,nr_inodes=2048,mode=1777',
        'UMask=0077', 'NoNewPrivileges=yes',
        'CapabilityBoundingSet=' + ('CAP_DAC_READ_SEARCH' if elevated else ''),
        'AmbientCapabilities=' + ('CAP_DAC_READ_SEARCH' if elevated else ''),
        'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes', 'PrivateDevices=yes',
        'ProtectKernelTunables=yes', 'ProtectKernelModules=yes', 'ProtectKernelLogs=yes',
        'ProtectControlGroups=yes', 'ProtectClock=yes', 'ProtectHostname=yes',
        'PrivateIPC=yes', 'RemoveIPC=yes', 'SupplementaryGroups=',
        'RestrictSUIDSGID=yes', 'RestrictRealtime=yes', 'LockPersonality=yes',
        'RestrictNamespaces=yes', 'SystemCallArchitectures=native',
        'SystemCallFilter=~@mount @reboot @swap @module @raw-io @debug @obsolete io_uring_setup io_uring_enter io_uring_register open_by_handle_at name_to_handle_at',
        'SystemCallErrorNumber=EPERM',
        'TasksMax=32', 'MemoryMax=' + str(j['memory_mb']) + 'M', 'MemorySwapMax=0',
        'CPUQuota=25%', 'Nice=19', 'IOWeight=10', 'OOMScoreAdjust=1000', 'LimitCORE=0',
        'LimitFSIZE=' + ('4G' if op in ('grype-db', 'clamav-db') else '16M'),
        'TimeoutStartSec=' + str(j['timeout']) + 's',
        'TimeoutStopSec=5s', 'KillMode=control-group', 'SendSIGKILL=yes',
        'OOMPolicy=stop',
        'CPUAccounting=yes', 'MemoryAccounting=yes', 'IOAccounting=yes',
        # Output stays in private workspace; only a bounded sanitized report is persisted.
        'StandardInput=null', 'StandardOutput=null', 'StandardError=null',
    ]
    if op in ('grype-db', 'clamav-db'):
        lines += ['RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX',
                  'CacheDirectory=vpsfortify-job-' + j['id'], 'CacheDirectoryMode=0700',
                  'ExecStopPost=/usr/bin/python3 -B -I -S ' + str(ROOT / 'security/cleanup.py') + ' ' + j['id']]
    else:
        lines += ['PrivateNetwork=yes', 'RestrictAddressFamilies=none', 'SystemCallFilter=~socket connect']
    if not elevated or op == 'aide-protected':
        # A new mount root: exposing an explicit scope never exposes all host secrets.
        lines += ['RootDirectory=' + str(SANDBOXES / j['id']), 'MountAPIVFS=yes',
                  'BindReadOnlyPaths=/usr /bin /sbin /lib -/lib64 -/etc/ld.so.cache -/etc/alternatives -/etc/os-release /etc/passwd /etc/group /proc',
                  'ProtectProc=invisible', 'ProcSubset=pid',
                  'BindReadOnlyPaths=' + str(ROOT) + ' /etc/vpsfortify',
                  'BindPaths=' + str(work)]
        if observe:
            lines += ['BindReadOnlyPaths=-/etc/passwd -/etc/group -/etc/apt/apt.conf.d/20auto-upgrades -/etc/fail2ban/jail.d/vpsfortify.local']
        if op in ('grype', 'grype-db'):
            lines += ['BindReadOnlyPaths=-/var/lib/dpkg/status']
        if op in ('grype-db', 'clamav-db'):
            lines += ['BindReadOnlyPaths=-/etc/resolv.conf -/etc/ssl/certs -/etc/nsswitch.conf -/etc/hosts',
                      'BindPaths=/var/cache/vpsfortify-job-' + j['id']]
        for path in [j['executable'], j['rules'], *j['scopes']]:
            if path:
                # Lynis is a shell tree, not a standalone binary.
                if op == 'lynis' and path == j['executable']:
                    from pathlib import Path
                    path = str(Path(path).parent)
                lines += ['BindReadOnlyPaths=' + path]
    else:
        lines += ['ReadWritePaths=' + str(work),
                  'TemporaryFileSystem=' + str(STATE) + ':ro',
                  'BindPaths=' + str(work),
                  'TemporaryFileSystem=/run:ro', 'InaccessiblePaths=-/etc/ssl/private -/etc/shadow -/etc/gshadow',
                  'InaccessiblePaths=-/var/lib/vpsfortify/state -/var/lib/vpsfortify/runs -/var/lib/vpsfortify/backups -/var/lib/vpsfortify/baselines -/var/lib/vpsfortify/reports',
                  'InaccessiblePaths=-/var/lib/vpsfortify/scanners/baselines -/var/lib/vpsfortify/scanners/reports',
                  'InaccessiblePaths=-/etc/ssh/ssh_host_ed25519_key -/etc/ssh/ssh_host_rsa_key -/etc/ssh/ssh_host_ecdsa_key']
        # These jobs observe public native metadata or explicitly authorized host metadata.
        # /run is hidden to prevent access to the host service-manager and D-Bus sockets.
    if op == 'lynis':
        lines += ['BindReadOnlyPaths=-/usr/share/lynis']
    for path in protected:
        lines += ['InaccessiblePaths=-' + path]
    return '\n'.join(lines) + '\n'


def timer(j, maintenance_hours=(2, 3)):
    schedule = SCHEDULES[j['schedule']]
    if j['operation'] in ('grype-db', 'clamav-db') and j['schedule'] != 'hourly':
        hour = min(maintenance_hours)
        schedule = ('Mon ' if j['schedule'] == 'weekly' else '') + '*-*-* ' + f'{hour:02}:00:00 UTC'
    return ('[Unit]\nDescription=VPSFortify approved schedule ' + j['id'] +
            '\n[Timer]\nOnCalendar=' + schedule +
            '\nRandomizedDelaySec=15m\nPersistent=yes\nUnit=vpsfortify-job-' + j['id'] +
            '.service\n[Install]\nWantedBy=timers.target\n')


def aggregate_slice():
    return ('[Unit]\nDescription=VPSFortify aggregate scanner resource ceiling\n'
            '[Slice]\nMemoryAccounting=yes\nMemoryHigh=384M\nMemoryMax=512M\n'
            'MemorySwapMax=0\nCPUQuota=25%\nTasksMax=96\nIOWeight=10\n')
