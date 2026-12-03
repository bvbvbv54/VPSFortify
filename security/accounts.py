"""Explicit, conservative account provisioning; never adopts unrelated accounts."""
import grp
import json
import os
from pathlib import Path
import pwd
import subprocess

from policy import ACCOUNTS, STATE, trusted, read_json

MARKER = Path('/etc/vpsfortify/accounts.json')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C'}


def call(*args):
    return subprocess.run(args, check=True, env=ENV, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=30)


def atomic(path, value, mode=0o600):
    import tempfile
    trusted(path.parent, directory=True)
    if path.is_symlink():
        raise ValueError('symlink destination refused')
    fd, tmp = tempfile.mkstemp(prefix='.vf-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(json.dumps(value, indent=2) + '\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def check(name, uid):
    account = pwd.getpwnam(name)
    group = grp.getgrgid(account.pw_gid)
    if account.pw_uid != uid or uid == 0 or account.pw_dir != '/nonexistent' or account.pw_shell != '/usr/sbin/nologin':
        raise ValueError('account identity drift')
    if (group.gr_name != name or group.gr_mem or any(name in g.gr_mem for g in grp.getgrall()) or
            any(u.pw_gid == account.pw_gid and u.pw_name != name for u in pwd.getpwall())):
        raise ValueError('unexpected supplementary or shared group')
    status = call('/usr/bin/passwd', '--status', name).stdout.decode().split()
    if len(status) < 2 or status[1] != 'L':
        raise ValueError('account password is not locked')
    if Path('/usr/bin/sudo').exists():
        grants = subprocess.run(['/usr/bin/sudo', '-l', '-U', name], env=ENV,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        # sudo -l -U, when queried by root, can return zero even for a user with
        # no grants. Require its explicit C-locale denial, not a success exit code.
        denial = ('User ' + name + ' is not allowed to run sudo on ').encode()
        if grants.returncode not in (0, 1) or not grants.stdout.strip().startswith(denial):
            raise ValueError('unexpected sudo authorization or sudo policy check failure')
    # No policy is added to sudoers or polkit. Existing external grants require review.
    return account


def provision():
    if os.geteuid() != 0:
        raise ValueError('account provisioning is an administrator installation operation')
    trusted(Path('/etc'), directory=True)
    Path('/etc/vpsfortify').mkdir(mode=0o755, exist_ok=True)
    trusted(Path('/etc/vpsfortify'), directory=True)
    # The CLI's umask is 077. Policy is public administrative metadata (0644),
    # while markers remain 0600; workers need traversal to read their fixed policy.
    os.chmod('/etc/vpsfortify', 0o755)
    owned = read_json(MARKER) if MARKER.exists() else {}
    for name in ACCOUNTS.values():
        try:
            present = pwd.getpwnam(name)
        except KeyError:
            present = None
        if present:
            if owned.get(name) != present.pw_uid:
                raise ValueError('refusing to adopt an existing unrelated account')
            check(name, owned[name])
            continue
        if name in owned:
            raise ValueError('managed account disappeared; administrator review required')
        try:
            grp.getgrnam(name)
        except KeyError:
            pass
        else:
            raise ValueError('refusing to reuse an unrelated group')
        call('/usr/sbin/useradd', '--system', '--user-group', '--no-create-home',
             '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', name)
        owned[name] = pwd.getpwnam(name).pw_uid
        atomic(MARKER, owned)
        check(name, owned[name])
    STATE.mkdir(mode=0o711, exist_ok=True)
    trusted(STATE, directory=True)
    os.chmod(STATE, 0o711)
    for name in ACCOUNTS.values():
        account = check(name, owned[name])
        dest = STATE / name
        if dest.exists() or dest.is_symlink():
            info = dest.lstat()
            if dest.is_symlink() or not dest.is_dir() or info.st_uid != account.pw_uid or info.st_mode & 0o077:
                raise ValueError('unsafe existing account workspace')
        else:
            dest.mkdir(mode=0o700)
            os.chown(dest, account.pw_uid, account.pw_gid)
    return owned


def remove():
    if os.geteuid() != 0:
        raise ValueError('account removal requires root')
    owned = read_json(MARKER)
    for name, uid in list(owned.items()):
        if name not in ACCOUNTS.values():
            raise ValueError('unexpected managed account marker')
        account = check(name, uid)
        probe = subprocess.run(['/usr/bin/pgrep', '-u', str(uid)], env=ENV, capture_output=True, timeout=10)
        if probe.returncode != 1:
            raise ValueError('account still has processes or process check failed')
        dest = STATE / name
        if dest.exists() or dest.is_symlink():
            s = dest.lstat()
            if dest.is_symlink() or not dest.is_dir() or s.st_uid != uid:
                raise ValueError('unsafe workspace during account removal')
            # Preserve reports but prevent a future unrelated user reusing this UID
            # from inheriting access. Do not recursively traverse worker-controlled data.
            os.chown(dest, 0, 0)
            os.chmod(dest, 0o700)
        for cache in Path('/var/cache').glob('vpsfortify-job-*'):
            info = cache.lstat()
            if info.st_uid != uid:
                continue
            if cache.is_symlink() or not cache.is_dir():
                raise ValueError('unsafe retained job cache')
            os.chown(cache, 0, 0)
            os.chmod(cache, 0o700)
        call('/usr/sbin/userdel', name)
        try:
            group = grp.getgrnam(name)
        except KeyError:
            group = None
        if group is not None:
            if group.gr_gid != account.pw_gid or group.gr_mem or any(u.pw_gid == group.gr_gid for u in pwd.getpwall()):
                raise ValueError('managed group is no longer exclusively owned')
            call('/usr/sbin/groupdel', name)
        del owned[name]
        atomic(MARKER, owned)
    # Deliberately retain data and do not recursively remove homes or groups.
    return owned
