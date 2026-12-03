"""Strict administrative policy data. This module never executes policy values."""
import json
import os
from pathlib import Path
import re
import stat

_PACKAGED_ROOT = Path('/usr/share/vpsfortify')
ROOT = _PACKAGED_ROOT if Path(__file__).resolve().parent.parent == _PACKAGED_ROOT else Path('/usr/local/lib/vpsfortify')
POLICY = Path('/etc/vpsfortify/autonomous.json')
STATE = Path('/var/lib/vpsfortify-workers')
SANDBOXES = Path('/var/lib/vpsfortify-sandboxes')
ENGINES = ('lynis', 'grype', 'yara-x', 'aide', 'osquery', 'clamav', 'gitleaks')
ACCOUNTS = {'coordinator': 'vpsfortify', **{x: 'vf-' + x for x in ENGINES}}
ACCOUNTS.update({'lynis-comprehensive': 'vf-lynis-audit', 'aide-protected': 'vf-aide-audit'})
OPERATIONS = (*ENGINES, 'lynis-comprehensive', 'aide-protected', 'observe',
              'grype-db', 'clamav-db', 'managed-drift')
MAINTENANCE = ('grype-db', 'clamav-db')
SCHEDULES = {'hourly': 'hourly', 'daily': 'daily', 'weekly': 'weekly'}
DEFAULT_PROTECTED = ('/root', '/home', '/etc/shadow', '/etc/gshadow', '/etc/ssh',
                     '/etc/ssl/private', '/var/lib/vpsfortify', '/var/lib/vpsfortify-workers',
                     '/var/lib/vpsfortify-sandboxes', '/etc/vpsfortify', '/run', '/tmp', '/var/tmp')


def trusted(path, directory=False):
    """No links, non-root ownership, group/world writes, or special files."""
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts:
        raise ValueError('absolute trusted path required')
    for p in [*reversed(path.parents), path]:
        s = p.lstat()
        if s.st_uid != 0 or s.st_mode & 0o022 or stat.S_ISLNK(s.st_mode):
            raise ValueError('untrusted path')
        if not (stat.S_ISDIR(s.st_mode) or (p == path and not directory and stat.S_ISREG(s.st_mode))):
            raise ValueError('unexpected trusted path type')
    return path


def read_json(path, secure=True):
    if secure:
        trusted(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('policy must be regular')
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError('policy too large')
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate policy key')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs)


def exact(value, fields):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError('unknown or missing policy fields')


def path_value(value):
    if not isinstance(value, str) or not re.fullmatch(r'/[A-Za-z0-9_./+-]+', value):
        raise ValueError('unsupported path characters')
    if '..' in Path(value).parts or str(Path(value)) != value or value == '/':
        raise ValueError('noncanonical or broad path')
    return value


def under(path, parent):
    return path == parent or path.startswith(parent + '/')


def validate(p):
    exact(p, ('version', 'enabled', 'profile', 'protected', 'jobs', 'security_updates',
              'remediation', 'maintenance_hours_utc', 'reporting', 'rollback'))
    if type(p['version']) is not int or p['version'] != 1 or type(p['enabled']) is not bool:
        raise ValueError('invalid policy version/enabled')
    if p['profile'] not in ('observer', 'maintenance', 'protection'):
        raise ValueError('invalid profile')
    # Existing OS unattended-upgrades is inspected, never silently reconfigured.
    if p['security_updates'] not in ('existing-os-policy', 'disabled'):
        raise ValueError('unsupported automatic update mechanism')
    if p['profile'] == 'observer' and p['security_updates'] != 'disabled':
        raise ValueError('observer cannot authorize updates')
    if p['remediation'] != [] or p['rollback'] != 'independent-required':
        raise ValueError('autonomous mutation remains disabled pending VM assurance')
    if p['reporting'] != 'local-sanitized':
        raise ValueError('unsupported reporting destination')
    hours = p['maintenance_hours_utc']
    if not isinstance(hours, list) or not hours or len(hours) > 24 or any(type(h) is not int or not 0 <= h <= 23 for h in hours):
        raise ValueError('invalid maintenance window')
    if not isinstance(p['protected'], list) or len(p['protected']) > 64:
        raise ValueError('invalid protected directories')
    protected = (*DEFAULT_PROTECTED, *(path_value(x) for x in p['protected']))
    if not isinstance(p['jobs'], list) or len(p['jobs']) > 16:
        raise ValueError('invalid jobs')
    names = set()
    for j in p['jobs']:
        exact(j, ('id', 'operation', 'schedule', 'scopes', 'executable', 'rules', 'timeout', 'memory_mb'))
        if not isinstance(j['id'], str) or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', j['id']) or j['id'] in names:
            raise ValueError('invalid/duplicate job id')
        names.add(j['id'])
        if j['operation'] not in OPERATIONS or j['schedule'] not in SCHEDULES:
            raise ValueError('unsupported operation/schedule')
        if p['profile'] == 'observer' and j['operation'] in MAINTENANCE:
            raise ValueError('observer cannot authorize maintenance')
        for key, low, high in (('timeout', 10, 1800), ('memory_mb', 128, 768)):
            if type(j[key]) is not int or not low <= j[key] <= high:
                raise ValueError('resource budget out of range')
        if not isinstance(j['scopes'], list) or len(j['scopes']) > 16:
            raise ValueError('invalid scopes')
        for scope in j['scopes']:
            path_value(scope)
            # Deny ancestors as well: /etc must not expose /etc/shadow.
            if any(under(scope, x) or under(x, scope) for x in protected):
                raise ValueError('scope intersects protected data')
            if scope in ('/usr', '/var', '/opt', '/srv', '/etc', '/proc', '/sys', '/dev'):
                raise ValueError('scope too broad')
        for key in ('executable', 'rules'):
            if j[key] is not None:
                path_value(j[key])
        if j['operation'] in (*MAINTENANCE, 'lynis', 'lynis-comprehensive', 'osquery') and (j['scopes'] or j['rules'] is not None):
            raise ValueError('operation does not accept extra file scopes or rules')
        if j['operation'] in ('grype', 'clamav', 'gitleaks') and j['rules'] is not None:
            raise ValueError('operation uses a fixed database/configuration, not caller-selected rules')
        if j['operation'] in ('observe', 'managed-drift'):
            if j['executable'] is not None or j['rules'] is not None or j['scopes']:
                raise ValueError('native observation has no configurable commands or paths')
        elif j['executable'] is None:
            raise ValueError('explicit trusted executable required')
        if j['operation'] in ('yara-x', 'aide', 'aide-protected') and j['rules'] is None:
            raise ValueError('explicit trusted rules/baseline required')
        if j['operation'] in ('yara-x', 'clamav', 'gitleaks', 'aide', 'aide-protected') and not j['scopes']:
            raise ValueError('explicit selected files required')
    return p


def load():
    return validate(read_json(POLICY))


def job(policy, name):
    if not policy['enabled']:
        raise ValueError('policy disabled')
    return next((j for j in policy['jobs'] if j['id'] == name), None) or fail()


def fail():
    raise ValueError('job not authorized')
