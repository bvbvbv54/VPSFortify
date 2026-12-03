"""Scanner trust, normalization and safe local storage utilities."""
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = json.loads((ROOT / 'scanning/registry.json').read_text())['engines']
BASE = Path('/var/lib/vpsfortify/scanners')
spec = importlib.util.spec_from_file_location('vf_state', ROOT / 'core/state.py')
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path, default=None):
    p = Path(path)
    if p.is_symlink():
        raise ValueError('symlink metadata refused')
    if not p.exists():
        return default
    return json.loads(p.read_text())


def save(path, value):
    state.atomic(path, json.dumps(value, indent=2).encode())


def private_save(path, value):
    p = Path(path)
    parent = p.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
        raise ValueError('unsafe private scan directory')
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(json.dumps(sanitize(value), indent=2).encode())
        stream.flush()
        os.fsync(stream.fileno())


def initialize():
    if os.geteuid() != 0:
        raise ValueError('scanner state management requires root')
    for part in ('engines', 'databases', 'rules', 'baselines', 'reports'):
        state.secure_dir(BASE / part)


def clean_text(value):
    return ''.join(c if c.isprintable() or c in '\n\t' else f'\\x{ord(c):02x}' for c in str(value))


def sanitize(value, secrets=()):
    if isinstance(value, dict):
        found = [str(v) for k, v in value.items() if k.lower() in {'secret', 'match', 'line'} and isinstance(v, str) and len(v) >= 4]
        secrets = tuple(set(secrets).union(found))
        return {k: '[REDACTED]' if k.lower() in {'secret', 'match', 'line', 'password', 'token', 'private_key', 'access_key'}
                else sanitize(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v, secrets) for v in value]
    if isinstance(value, str):
        for secret in secrets:
            value = value.replace(secret, '[REDACTED]')
        value = re.sub(r'(?i)((?:password|passwd|api[_-]?key|token|secret)\s*[:=]\s*)[^\s,;]+', r'\1[REDACTED]', value)
        value = re.sub(r'(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----', '[REDACTED]', value)
        return clean_text(value)
    return value


def version_tuple(value):
    m = re.search(r'\b(\d+)\.(\d+)(?:\.(\d+))?', value)
    if not m:
        raise ValueError('unrecognized version')
    return tuple(int(x or 0) for x in m.groups())


def compatible(name, version):
    info = REGISTRY[name]
    try:
        return version_tuple(info['version_min']) <= version_tuple(version) < version_tuple(info['version_max_exclusive'])
    except ValueError:
        return False


def grype_database(info):
    """v0.122.x ProviderStatus JSON uses valid:boolean, not a status string.

    Require the engine's validation, supported schema and a plausible fresh build.
    This function does not substitute a local checksum for Grype's DB validation.
    """
    if not isinstance(info, dict) or info.get('valid') is not True or info.get('error'):
        return dict(status='invalid-database')
    schema = info.get('schemaVersion')
    built = info.get('built')
    if not isinstance(schema, str) or not re.fullmatch(r'v?6(?:\.[0-9]+){0,2}', schema) or not isinstance(built, str):
        return dict(status='invalid-database')
    try:
        stamp = dt.datetime.fromisoformat(built.replace('Z', '+00:00'))
        if stamp.tzinfo is None:
            return dict(status='invalid-database')
        age = (dt.datetime.now(dt.timezone.utc) - stamp).total_seconds() / 86400
    except ValueError:
        return dict(status='invalid-database')
    if age < -5 / 1440:
        return dict(status='invalid-database', limitation='Database build is in the future; verify system clock')
    return dict(status='stale-database' if age > REGISTRY['grype']['max_age_days'] else 'ready',
                version=schema, built=built, integrity='Grype valid=true with checksum/schema/age validation enabled')


def finding(source, category, severity, affected, evidence, remediation, *, control=None,
            cve=None, confidence='medium', verification='indicator', version='unknown', database='unknown', limitation=''):
    advisory = evidence.get('advisory_id', '') if isinstance(evidence, dict) else ''
    identity = control or f'{source}:{category}:{cve or advisory}:{affected}'
    return dict(id=control or 'SCAN-' + sha(identity.encode())[:20], source_scanner=source,
                sources=[source], category=category, severity=severity, confidence=confidence,
                affected=sanitize(affected), cve=cve, evidence=[sanitize(evidence)], remediation=remediation,
                scan_timestamp=now(), scanner_version=version, database_version=database,
                verification_status=verification, limitations=[limitation] if limitation else [])


def deduplicate(findings):
    result = {}
    rank = {'unknown': -1, 'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
    for f in findings:
        if f['cve']:
            key = ('cve', f['cve'], f['affected'])
        elif f['category'] == 'malware':
            key = ('malware', f['affected'])
        else:
            key = ('control', f['id'])
        if key not in result:
            result[key] = f
            continue
        old = result[key]
        old['sources'] = sorted(set(old['sources'] + f['sources']))
        old['source_scanner'] = ','.join(old['sources'])
        for evidence in f['evidence']:
            if evidence not in old['evidence']:
                old['evidence'].append(evidence)
        old['limitations'] = sorted(set(old['limitations'] + f['limitations']))
        if rank.get(f['severity'], -1) > rank.get(old['severity'], -1):
            old['severity'] = f['severity']
        order = {'fail': 0, 'baseline-difference': 0, 'database-match': 1, 'rule-match': 1,
                 'signature-match': 1, 'indicator': 2, 'warning': 3, 'unknown': 4,
                 'pass': 5, 'skip': 6, 'unsupported': 7}
        if order.get(f['verification_status'], 3) < order.get(old['verification_status'], 3):
            old['verification_status'] = f['verification_status']
    return list(result.values())


def regular(path):
    p = Path(path)
    s = p.lstat()
    if not stat.S_ISREG(s.st_mode) or p.is_symlink():
        raise ValueError(f'not a regular file: {p}')
    return p
