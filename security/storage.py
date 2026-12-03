"""Kernel-enforced per-UID byte and inode quotas. No storage mutation."""
import ctypes
import os
import platform
from pathlib import Path

# Linux quotactl ABI: QCMD(Q_GETQUOTA, USRQUOTA), 1 KiB block units.
class Quota(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in
                ('hard', 'soft', 'used', 'ihard', 'isoft', 'iused', 'btime', 'itime')] + [('valid', ctypes.c_uint32)]


def verify(path, uid, *, large=False):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        device = os.fstat(fd).st_dev
        number = str(os.major(device)) + ':' + str(os.minor(device))
        mounts = Path('/proc/self/mountinfo').read_text().splitlines()
        enforced = False
        for line in mounts:
            fields = line.split()
            tail = fields.index('-')
            if fields[2] == number and fields[tail + 1] == 'ext4' and 'usrquota' in fields[tail + 3].split(','):
                enforced = True
        if not enforced:
            raise ValueError('ext4 with enforced usrquota required; unbounded scanner storage refused')
        libc = ctypes.CDLL(None, use_errno=True)
        query = getattr(libc, 'quotactl_fd', None)
        if query is None:
            if platform.machine() not in ('x86_64', 'aarch64'):
                raise ValueError('kernel quota ABI unavailable; scanner execution refused')
            def query(*args):
                return libc.syscall(ctypes.c_long(443), *args)  # Linux quotactl_fd on these ABIs
        value = Quota()
        if query(fd, ctypes.c_uint32(0x800007 << 8), ctypes.c_uint32(uid), ctypes.byref(value)) != 0:
            raise ValueError('enforced user quota required on worker and updater storage; see docs/STORAGE.md')
        ceiling = (8 * 1024**3 if large else 128 * 1024**2) // 1024
        if not 0 < value.hard <= ceiling or not 0 < value.ihard <= 8192:
            raise ValueError('finite byte/inode hard quota exceeds the scanner storage ceiling')
        return dict(bytes_hard=value.hard * 1024, inodes_hard=value.ihard)
    finally:
        os.close(fd)


def check_job(j):
    import pwd
    from units import identity, workspace
    from policy import MAINTENANCE
    uid = pwd.getpwnam(identity(j)).pw_uid
    result = verify(workspace(j), uid, large=j['operation'] in ('grype', 'grype-db'))
    if j['operation'] in MAINTENANCE:
        # CacheDirectory may not exist until systemd creates it; its trusted parent
        # is on the same filesystem. Kernel quotas apply to the UID, across paths.
        verify(Path('/var/cache/vpsfortify-job-' + j['id']) if Path('/var/cache/vpsfortify-job-' + j['id']).exists() else Path('/var/cache'), uid, large=j['operation'] == 'grype-db')
    return result
