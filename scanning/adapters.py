"""Strict output parsers. Indicators are never equated with verified compromise."""
import json
import re
from common import finding, sanitize

SSH_OPTIONS = ('permitrootlogin', 'passwordauthentication', 'kbdinteractiveauthentication',
               'pubkeyauthentication', 'permitemptypasswords', 'allowagentforwarding',
               'x11forwarding', 'maxauthtries', 'logingracetime', 'clientaliveinterval',
               'clientalivecountmax', 'maxstartups')


def lynis_coverage(text):
    result = {}
    for key in ('tests_executed', 'tests_skipped'):
        match = re.search(r'^' + key + r'=(.*)$', text, re.M)
        result[key] = sorted(set(re.findall(r'\b[A-Z]+-[0-9]+\b', match[1]))) if match else []
    result['limitation'] = 'Reported test identifiers do not prove identical observations or successful access to protected resources.'
    return result


def parse_native(text, version):
    data = json.loads(text)
    if data.get('schema_version') != 1 or not isinstance(data.get('findings'), list):
        raise ValueError('invalid native report')
    return [finding('native', f['category'], f['risk'] if f['result'] in ('FAIL', 'WARN') else 'info',
                    f['id'], f, f['remediation'], control=f['id'], confidence='high',
                    verification=f['result'].lower(), version=version, database='native-controls',
                    limitation=f['limitations']) for f in data['findings']]


def parse_lynis(text, version):
    if not re.search(r'^(lynis_version|report_version_major)=', text, re.M):
        raise ValueError('missing Lynis report header')
    findings = []
    for line in text.splitlines():
        m = re.match(r'^(warning|suggestion)\[\]=(.*)$', line)
        if not m:
            continue
        fields = m[2].split('|')
        if len(fields) < 2 or not re.fullmatch(r'[A-Z]+-[0-9]+', fields[0]):
            raise ValueError('malformed Lynis finding')
        control = 'LYNIS-' + fields[0]
        affected = fields[0]
        if fields[0].startswith('SSH-'):
            options = [option for option in SSH_OPTIONS if option in m[2].lower()]
            if len(options) == 1:
                control = 'SSH-' + options[0].upper(); affected = control
        findings.append(finding('lynis', 'ssh' if fields[0].startswith('SSH-') else 'configuration',
                                'high' if m[1] == 'warning' else 'medium', affected,
                                {'test': fields[0], 'recommendation': fields[1], 'details': fields[2:]},
                                'Review recommendation using the existing VPSFortify remediation workflow',
                                control=control, version=version, database='bundled-tests',
                                limitation='Read-only/network-isolated audit; no separate remediation engine'))
    return findings


def parse_grype(text, version, database):
    data = json.loads(text)
    if not isinstance(data, dict) or not isinstance(data.get('matches'), list):
        raise ValueError('missing Grype matches array')
    findings = []
    for match in data['matches']:
        v, a = match['vulnerability'], match['artifact']
        affected = f"{a.get('type', 'unknown')}:{a['name']}@{a['version']}"
        severity = v.get('severity', 'unknown').lower()
        severity = {'negligible': 'info'}.get(severity, severity)
        if severity not in ('critical', 'high', 'medium', 'low', 'info'):
            severity = 'unknown'
        advisory = v['id']
        cve = advisory if re.fullmatch(r'CVE-\d{4}-\d{4,}', advisory) else None
        findings.append(finding('grype', 'vulnerability', severity, affected,
                                {'advisory_id': advisory, 'namespace': v.get('namespace'), 'fix': v.get('fix'),
                                 'match_details': match.get('matchDetails', []), 'purl': a.get('purl')},
                                'Review distribution advisory and available fixed package; respect backported patches',
                                cve=cve, version=version, database=database,
                                verification='database-match', limitation='Known advisory match, not exploitability proof; staged installed-package metadata only unless an explicit archive was selected'))
    return findings


def parse_yara(text, version, database):
    findings = []
    for line in text.splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if not isinstance(record.get('path'), str) or not isinstance(record.get('rules'), list):
            raise ValueError('invalid YARA-X NDJSON')
        for rule in record['rules']:
            name = rule['identifier']
            if not isinstance(name, str):
                raise ValueError('invalid rule identifier')
            findings.append(finding('yara-x', 'malware', 'high', record['path'],
                                    {'rule': name, 'namespace': rule.get('namespace')},
                                    'Preserve evidence and investigate the rule match; do not execute or delete the file',
                                    version=version, database=database, verification='rule-match',
                                    limitation='A rule match is an indicator, not proof of malware; a clean scan cannot exclude compromise'))
    return findings


def parse_gitleaks(text, version):
    data = json.loads(text)
    if data is None:
        data = []
    if not isinstance(data, list):
        raise ValueError('invalid Gitleaks report')
    findings = []
    for record in data:
        # Discard Match/Secret/Line and never persist unredacted scanner evidence.
        fields = {k: record.get(k) for k in ('RuleID', 'File', 'StartLine', 'EndLine')}
        if not isinstance(fields['RuleID'], str) or not isinstance(fields['File'], str):
            raise ValueError('malformed Gitleaks finding')
        findings.append(finding('gitleaks', 'secrets', 'high', f"{fields['File']}:{fields['StartLine']}",
                                fields, 'Review exposure and rotate affected credentials from a trusted device; never validate them online',
                                version=version, database='bundled-rules', verification='pattern-match',
                                limitation='Potential secret only; no external credential validation performed'))
    return findings


def parse_clamav(text, version, database):
    findings = []
    for line in text.splitlines():
        m = re.match(r'^(.+): (.+) FOUND$', line)
        if m:
            findings.append(finding('clamav', 'malware', 'high', m[1], {'signature': m[2], 'workload': 'explicit-documents'},
                                    'Preserve the document and investigate; no automatic quarantine or removal',
                                    version=version, database=database, verification='signature-match',
                                    limitation='Document/archive scope only; no clean-system guarantee'))
    return findings


def parse_osquery(text, version):
    rows = json.loads(text)
    if not isinstance(rows, list) or any(not isinstance(r, dict) or 'pid' not in r for r in rows):
        raise ValueError('invalid osquery result')
    return [finding('osquery', 'runtime', 'medium', f"process:{r['pid']}",
                    {k: r.get(k) for k in ('pid', 'name', 'path', 'uid', 'euid', 'on_disk')},
                    'Review deleted executable with process owner; upgrades can explain this observation',
                    version=version, database='one-shot-query', confidence='low',
                    limitation='Runtime indicator only; process arguments/environments/customer data are not collected') for r in rows]


def parse_aide(text, code, version, baseline):
    if code == 0:
        return []
    if code not in range(1, 8):
        raise ValueError('AIDE execution error')
    paths = sorted(set(re.findall(r': (/[^\n]+)$', text, re.M)))
    return [finding('aide', 'integrity', 'high', path,
                    {'change_mask': code, 'baseline': baseline},
                    'Investigate ownership, permission and content changes against the trusted baseline; preserve original evidence',
                    version=version, database=baseline, verification='baseline-difference',
                    limitation='Local baseline cannot resist root compromise; expected upgrades also change files')
            for path in paths or ['reviewed-baseline-scope']]
