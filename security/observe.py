"""Native bounded metadata observation: no protected-file content and no commands."""
import datetime as dt
import hashlib
from pathlib import Path
import stat


def collect():
    result = {'timestamp': dt.datetime.now(dt.timezone.utc).isoformat(), 'files': []}
    for value in ('/etc/passwd', '/etc/group', '/etc/os-release',
                  '/etc/apt/apt.conf.d/20auto-upgrades', '/etc/fail2ban/jail.d/vpsfortify.local'):
        p = Path(value)
        try:
            s = p.lstat()
            item = dict(path=value, mode=oct(stat.S_IMODE(s.st_mode)), uid=s.st_uid, gid=s.st_gid)
            # These fixed public configuration files have no scanner-controlled paths.
            if stat.S_ISREG(s.st_mode) and s.st_size <= 65536:
                import os
                fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, 'rb') as stream:
                    data = stream.read(65537)
                if len(data) <= 65536:
                    item['sha256'] = hashlib.sha256(data).hexdigest()
            result['files'].append(item)
        except OSError:
            result['files'].append(dict(path=value, status='unavailable'))
    return result
