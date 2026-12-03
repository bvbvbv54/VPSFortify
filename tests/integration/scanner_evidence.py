#!/usr/bin/env python3
"""Collect only sanitized metrics/test identifiers from disposable scanner fixtures.

Run after approved grype-scan, lynis-standard, lynis-comprehensive jobs and a bounded
conventional reference with /root/lynis-reference/lynis.dat. No scanner is launched here.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

if os.geteuid() != 0 or not Path('/vpsfortify-disposable').is_file():
    raise SystemExit('marked disposable guest required')
ROOT = Path('/usr/share/vpsfortify') if Path('/usr/share/vpsfortify').is_dir() else Path('/usr/local/lib/vpsfortify')
sys.path.insert(0, str(ROOT / 'scanning'))
from adapters import lynis_coverage


def properties():
    p = subprocess.run(['systemctl', 'show', 'vpsfortify-security.slice', '-p', 'TasksCurrent',
                        '-p', 'MemoryCurrent', '-p', 'CPUUsageNSec'], check=True, capture_output=True, text=True)
    return dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)


def main():
    result = dict(environment='disposable Ubuntu 24.04 KVM; synthetic fixtures',
                  allocated_vcpu=1, allocated_ram_mb=1024, real_vps_installation=False, jobs={})
    reports = {}
    for name, user in (('grype-scan', 'vf-grype'), ('lynis-standard', 'vf-lynis'),
                       ('lynis-comprehensive', 'vf-lynis-audit')):
        p = Path('/var/lib/vpsfortify-workers') / user / (name + '.json')
        report = json.loads(p.read_text())
        assert report['status'] == 'completed-with-coverage-limitations'
        assert report['uid'] != 0
        reports[name] = report
        result['jobs'][name] = dict(uid=report['uid'], version=report['version'], status=report['status'],
                                   findings=len(report['findings']), metrics=report['metrics'],
                                   parser_identity=report.get('parser_identity'), database=report.get('database'))
    grype = reports['grype-scan']
    assert grype['database']['status'] == 'ready'
    assert any(f.get('cve') == 'CVE-2021-3711' for f in grype['findings'])
    assert all(f['affected'] == 'deb:openssl@1.1.1f-1ubuntu2' and f['verification_status'] == 'database-match'
               for f in grype['findings'])
    reference = lynis_coverage(Path('/root/lynis-reference/lynis.dat').read_text())
    result['lynis_reference'] = dict(executed=len(reference['tests_executed']), skipped=len(reference['tests_skipped']))
    for name in ('lynis-standard', 'lynis-comprehensive'):
        c = reports[name]['coverage']
        result['jobs'][name]['coverage'] = dict(executed=len(c['tests_executed']), skipped=len(c['tests_skipped']),
                missing_reference_test_ids=sorted(set(reference['tests_executed']) - set(c['tests_executed'])),
                additional_test_ids=sorted(set(c['tests_executed']) - set(reference['tests_executed'])))
    before = properties()
    assert before['TasksCurrent'] == '0'
    time.sleep(2)
    after = properties()
    assert after['TasksCurrent'] == '0'
    result['idle'] = dict(tasks=0, sampled_seconds=2,
                         cpu_usage_ns_delta=int(after['CPUUsageNSec']) - int(before['CPUUsageNSec']),
                         cgroup_memory_current_bytes=int(after['MemoryCurrent']),
                         limitation='Cgroup memory includes charged file cache; not daemon RSS. No permanent VPSFortify process exists.')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
