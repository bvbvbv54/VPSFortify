"""Independent policy/authorization regression cases; never changes host policy."""
import copy
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'security'))
policy = importlib.import_module('policy')
units = importlib.import_module('units')
control = importlib.import_module('control')


def sample():
    return json.loads((ROOT / 'examples/security-policy.json').read_text())


class PolicyBoundary(unittest.TestCase):
    def test_default_maintenance_requires_explicit_policy(self):
        p = sample()
        self.assertEqual(policy.validate(p)['profile'], 'maintenance')
        self.assertEqual(p['remediation'], [])

    def test_unknown_fields_are_not_an_execution_channel(self):
        for key in ('command', 'environment', 'sudo', 'unit', 'ExecStart', '__proto__'):
            p = sample()
            p[key] = '/bin/sh'
            with self.subTest(key=key), self.assertRaises(ValueError):
                policy.validate(p)

    def test_invalid_job_identifiers(self):
        for value in ('../root', '--all', 'test.service', 'x\nExecStart=/bin/sh', 'x%h', '', 0):
            p = sample()
            p['jobs'][0]['id'] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                policy.validate(p)

    def test_duplicate_jobs_and_unknown_operations(self):
        p = sample()
        p['jobs'].append(copy.deepcopy(p['jobs'][0]))
        with self.assertRaises(ValueError):
            policy.validate(p)
        for op in ('shell', 'harden', 'systemctl', 'ssh', 'firewall', 'reboot', 'userdel'):
            p = sample()
            p['jobs'][0]['operation'] = op
            with self.subTest(op=op), self.assertRaises(ValueError):
                policy.validate(p)

    def test_native_observations_cannot_accept_executable_or_scope(self):
        for key, value in (('executable', '/bin/sh'), ('scopes', ['/srv/fixture']), ('rules', '/etc/rules')):
            p = sample()
            p['jobs'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                policy.validate(p)

    def test_resource_and_schedule_injection(self):
        for key, value in (('memory_mb', True), ('memory_mb', 4096), ('timeout', 0),
                           ('timeout', 1801), ('schedule', '*:*:*'), ('schedule', 'daily\nUser=root')):
            p = sample()
            p['jobs'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                policy.validate(p)

    def test_scope_cannot_include_protected_ancestor_or_escape(self):
        for value in ('/', '/etc', '/etc/shadow', '/etc/ssh/a', '/srv', '/srv/production/data',
                      '/srv/x/../production', '/srv/a b', '/srv/%h', '/proc', 'relative', '/srv//x'):
            p = sample()
            p['jobs'][0].update(operation='yara-x', executable='/usr/bin/yr', rules='/etc/vpsfortify/rules.yar', scopes=[value])
            with self.subTest(value=value), self.assertRaises(ValueError):
                policy.validate(p)

    def test_observer_cannot_enable_updates(self):
        p = sample()
        p['profile'] = 'observer'
        with self.assertRaises(ValueError):
            policy.validate(p)
        p['security_updates'] = 'disabled'
        policy.validate(p)
        p['jobs'][0].update(operation='grype-db', executable='/usr/bin/grype')
        with self.assertRaises(ValueError):
            policy.validate(p)

    def test_updater_cannot_receive_unrelated_scan_scopes(self):
        p = sample()
        p['jobs'][0].update(operation='grype-db', executable='/usr/bin/grype', scopes=['/srv/selected'])
        with self.assertRaises(ValueError):
            policy.validate(p)

    def test_unimplemented_remediation_is_refused(self):
        p = sample()
        p['profile'] = 'protection'
        p['remediation'] = ['arbitrary-remediation']
        with self.assertRaises(ValueError):
            policy.validate(p)

    def test_disabled_and_unknown_requests_are_denied(self):
        p = sample()
        with self.assertRaises(ValueError):
            policy.job(p, 'not-approved')
        p['enabled'] = False
        with self.assertRaises(ValueError):
            policy.job(p, 'public-metadata')

    def test_json_size_duplicate_keys_symlink_and_nonregular(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'p.json'
            for data in ('{"enabled":true,"enabled":false}', ' ' * 65537):
                p.write_text(data)
                with self.assertRaises(ValueError):
                    policy.read_json(p, secure=False)
            link = Path(tmp) / 'link'
            link.symlink_to(p)
            with self.assertRaises(OSError):
                policy.read_json(link, secure=False)
            with self.assertRaises((OSError, ValueError)):
                policy.read_json(Path(tmp), secure=False)

    def test_unprivileged_control_refuses_before_service_manager(self):
        with patch.object(control.os, 'geteuid', return_value=1000), patch.object(control, 'systemctl') as call:
            for args in (['run', 'public-metadata'], ['disable'], ['revoke'], ['accounts-install'], ['accounts-remove']):
                with self.subTest(args=args), self.assertRaises(ValueError):
                    control.main(args)
            call.assert_not_called()

    def test_each_scanner_has_separate_identity_and_minimal_mounts(self):
        identities = set()
        for op in policy.ENGINES:
            j = dict(sample()['jobs'][0], operation=op, executable='/usr/bin/' + op)
            text = units.service(j, ['/srv/production'])
            identities.add(units.identity(j))
            self.assertIn('User=vf-' + op + '\n', text)
            self.assertIn('RootDirectory=/var/lib/vpsfortify-sandboxes/', text)
            self.assertIn('CapabilityBoundingSet=\n', text)
            self.assertIn('NoNewPrivileges=yes', text)
            self.assertIn('PrivateNetwork=yes', text)
            self.assertIn('InaccessiblePaths=-/srv/production', text)
            self.assertNotIn('/bin/sh -c', text)
        self.assertEqual(len(identities), len(policy.ENGINES))

    def test_elevated_lynis_is_explicit_and_timer_is_fixed(self):
        j = dict(sample()['jobs'][0], operation='lynis-comprehensive', executable='/usr/sbin/lynis')
        self.assertEqual(units.identity(j), 'vf-lynis-audit')
        text = units.service(j)
        self.assertIn('User=vf-lynis-audit\n', text)
        self.assertIn('CapabilityBoundingSet=CAP_DAC_READ_SEARCH\n', text)
        self.assertNotIn('User=root\n', text)
        self.assertIn('TemporaryFileSystem=/run:ro', text)
        self.assertIn('ProtectSystem=strict', text)
        self.assertIn('Persistent=yes', units.timer(j))
        self.assertIn('Unit=vpsfortify-job-public-metadata.service', units.timer(j))

    def test_legacy_root_external_scans_refused_before_execution(self):
        sys.path.insert(0, str(ROOT / 'scanning'))
        engine = importlib.import_module('engine')
        from types import SimpleNamespace
        with patch.object(engine.os, 'geteuid', return_value=0), patch.object(engine, 'detect') as detect:
            with self.assertRaisesRegex(ValueError, 'root scanner orchestration is disabled'):
                engine.scan(SimpleNamespace(engines='grype', profile='custom'))
            detect.assert_not_called()

    def test_grype_boolean_validation_schema_and_freshness(self):
        sys.path.insert(0, str(ROOT / 'scanning'))
        common = importlib.import_module('common')
        import datetime as dt
        valid = dict(valid=True, schemaVersion='6.0.3', built=dt.datetime.now(dt.timezone.utc).isoformat())
        self.assertEqual(common.grype_database(valid)['status'], 'ready')
        self.assertEqual(common.grype_database(dict(valid, schemaVersion='v6.1.10'))['status'], 'ready')
        for update in (dict(valid=False), dict(valid='true'), dict(error='checksum mismatch'),
                       dict(schemaVersion='7.0.0'), dict(built='not-a-timestamp'),
                       dict(built=(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)).isoformat())):
            with self.subTest(update=update):
                self.assertEqual(common.grype_database(dict(valid, **update))['status'], 'invalid-database')
        old = dict(valid, built=(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=30)).isoformat())
        self.assertEqual(common.grype_database(old)['status'], 'stale-database')
        self.assertEqual(common.grype_database(dict(status='valid', schemaVersion='6.0.3', built=valid['built']))['status'], 'invalid-database')

    def test_bounded_executor_timeout_and_excess_output(self):
        execution = importlib.import_module('execution')
        env = {'PATH': '/usr/bin:/bin'}
        with tempfile.TemporaryDirectory() as tmp:
            for code, status, timeout in (("import time; time.sleep(5)", 'timed-out', 0.2),
                                          ("print('x'*10000)", 'output-limit', 5)):
                with self.subTest(status=status):
                    result = execution.run([sys.executable, '-I', '-c', code], env=env, cwd=tmp, timeout=timeout, limit=1024)
                    self.assertEqual(result['status'], status)
                    self.assertEqual(result['stdout'], '')

    def test_stale_success_report_is_not_latest_success(self):
        sys.path.insert(0, str(ROOT / 'scanning'))
        viewer = importlib.import_module('view_report')
        old = dict(status='completed-with-coverage-limitations', invocation_id='old')
        effective = dict(InvocationID='new', ActiveState='failed', Result='exit-code')
        self.assertEqual(viewer.transform(old, effective)['status'], 'stale-report')

    def test_database_status_timeout_is_not_an_integrity_failure(self):
        sys.path.insert(0, str(ROOT / 'scanning'))
        worker = importlib.import_module('worker')
        with patch.object(worker, 'bounded_run', return_value=dict(status='timed-out', code=-9, stdout='', stderr='')):
            result = worker.grype_status('/trusted/grype', {}, '/tmp', 120)
        self.assertEqual(result['status'], 'database-timed-out')


    def test_missing_disk_quota_refuses_without_mutation(self):
        storage = importlib.import_module('storage')
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises((ValueError, OSError)):
                storage.verify(d, os.geteuid())
            self.assertEqual(list(Path(d).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
