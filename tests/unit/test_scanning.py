"""Scanner data and parser tests; no third-party scanner or network is required."""
import importlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scanning'))
common = importlib.import_module('common')
adapters = importlib.import_module('adapters')
scope = importlib.import_module('scope')
engine = importlib.import_module('engine')
manage = importlib.import_module('manage')
process = importlib.import_module('process')


class ScannerData(unittest.TestCase):
    def test_lynis_runs_supported_groups_individually_within_budget(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d) / 'run'
            folder.mkdir(mode=0o700)
            source = Path(d) / 'source'
            source.mkdir()
            executable = source / 'lynis'
            executable.write_text('#!/bin/sh\n')
            work = Path(d) / 'external-work'
            work.mkdir(mode=0o700)
            observed = []

            def fake_run(command, directory, env, **kwargs):
                observed.append((command, kwargs['timeout'], kwargs))
                report = Path(command[command.index('--report-file') + 1])
                report.write_text('lynis_version=3.1.7\nwarning[]=SSH-7412|review\n')
                return dict(status='completed', code=0, metrics=dict(
                    duration_seconds=1, child_cpu_seconds=0.5, wrapper_peak_rss_kib=1024,
                    sampled_cgroup_counters={}))

            with patch.object(engine, 'run', side_effect=fake_run), \
                    patch.object(engine, 'nobody_ids', return_value=(65534, 65534)), \
                    patch.object(engine.os, 'chown', create=True), \
                    patch.object(engine.tempfile, 'mkdtemp', return_value=str(work)), \
                    patch.object(engine, 'private_save'):
                findings, result = engine.execute_lynis(
                    dict(version='3.1.7', binary=str(executable)),
                    SimpleNamespace(timeout=30, memory_mb=256), folder)

            self.assertEqual(result['status'], 'completed-findings')
            self.assertEqual(result['coverage']['groups'], list(engine.LYNIS_GROUPS))
            self.assertEqual(len(observed), len(engine.LYNIS_GROUPS))
            self.assertEqual([command[command.index('--tests-from-group') + 1]
                              for command, _, _ in observed],
                             list(engine.LYNIS_GROUPS))
            self.assertTrue(all(timeout <= 30 for _, timeout, _ in observed))
            self.assertTrue(all(options['private_tmp'] and options['unprivileged']
                                for _, _, options in observed))
            self.assertEqual(len(findings), len(engine.LYNIS_GROUPS))

    def test_registry_is_explicit_and_uses_yara_x(self):
        self.assertIn('yara-x', common.REGISTRY)
        self.assertNotIn('yara', common.REGISTRY)
        for name, info in common.REGISTRY.items():
            self.assertIn('upstream', info)
            self.assertIn('license', info)
            self.assertIn('architectures', info)

    def test_redaction_propagates_matches_and_known_values(self):
        value = common.sanitize({'Secret': 'superSecret123', 'path': 'contains-superSecret123',
                                 'evidence': 'api_key=abcde'}, ('othersecret987',))
        encoded = json.dumps(value)
        self.assertNotIn('superSecret123', encoded)
        self.assertNotIn('abcde', encoded)
        self.assertNotIn('othersecret987', encoded)

    def test_gitleaks_discards_secret_match_and_fingerprint(self):
        report = [{'RuleID': 'generic-api-key', 'File': 'settings.txt', 'StartLine': 4,
                   'EndLine': 4, 'Fingerprint': 'commit:path:rule:line',
                   'Secret': 'ghp_SUPERSECRETVALUE1234567890', 'Match': 'token=SUPERSECRET'}]
        findings = adapters.parse_gitleaks(json.dumps(report), '8.30.1')
        evidence = json.dumps(findings)
        for secret in ('SUPERSECRETVALUE', 'SUPERSECRET', 'Fingerprint', 'ghp_'):
            self.assertNotIn(secret, evidence)
        self.assertEqual(findings[0]['affected'], 'settings.txt:4')

    def test_grype_rejects_malformed_and_normalizes_cve_package(self):
        with self.assertRaises((ValueError, KeyError, TypeError)):
            adapters.parse_grype('{"matches":[{}]}', '0.122.1', 'db')
        data = {'matches': [{'vulnerability': {'id': 'CVE-2025-12345', 'severity': 'High',
                                                'namespace': 'ubuntu:24.04'},
                             'artifact': {'type': 'deb', 'name': 'openssl', 'version': '3.0.2',
                                          'purl': 'pkg:deb/openssl'}, 'matchDetails': []}]}
        f = adapters.parse_grype(json.dumps(data), '0.122.1', 'db')[0]
        self.assertEqual(f['cve'], 'CVE-2025-12345')
        self.assertEqual(f['affected'], 'deb:openssl@3.0.2')

    def test_deduplicates_exact_cve_and_malware_preserves_sources(self):
        a = common.finding('grype', 'vulnerability', 'medium', 'deb:lib@1', {'id': 'CVE-2025-0001'},
                           'review', cve='CVE-2025-0001', verification='database-match')
        b = common.finding('lynis', 'vulnerability', 'high', 'deb:lib@1', {'id': 'CVE-2025-0001'},
                           'review', cve='CVE-2025-0001', verification='warning')
        records = common.deduplicate([a, b])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['sources'], ['grype', 'lynis'])
        self.assertEqual(records[0]['severity'], 'high')
        self.assertEqual(records[0]['verification_status'], 'database-match')
        self.assertEqual(len(common.deduplicate([
            common.finding('yara-x', 'malware', 'high', '/tmp/a', {'rule': 'x'}, 'review'),
            common.finding('clamav', 'malware', 'high', '/tmp/a', {'signature': 'x'}, 'review')])), 1)

    def test_version_compatibility_bounds(self):
        self.assertTrue(common.compatible('grype', '0.122.1'))
        self.assertFalse(common.compatible('grype', '0.123.0'))
        self.assertFalse(common.compatible('grype', 'garbage'))

    def test_scanner_temporary_files_use_private_work_area(self):
        env = process.environment('/private/work/home', '/private/scanners')
        self.assertEqual(env['TMPDIR'], '/private/work/home')
        self.assertEqual(env['GRYPE_DB_AUTO_UPDATE'], 'false')

    def test_explicit_scope_uses_private_copy_and_exclusion(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d); source = base / 'input'; source.mkdir()
            (source / 'one.txt').write_text('benign fixture')
            (source / 'excluded.txt').write_text('skip me')
            dest = base / 'view'
            mapping, coverage = scope.create_view([str(source)], [str(source / 'excluded.txt')], dest)
            self.assertEqual(coverage['files'], 1)
            self.assertEqual(len(mapping), 1)
            copy = Path(next(iter(mapping)))
            self.assertEqual(copy.read_text(), 'benign fixture')
            self.assertEqual(copy.stat().st_mode & 0o777, 0o600)

    def test_scope_refuses_virtual_filesystem_and_symlink_root(self):
        with tempfile.TemporaryDirectory() as d:
            link = Path(d) / 'link'; link.symlink_to('/etc')
            for index, value in enumerate(('/', '/proc', '/sys', '/dev', str(link))):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    scope.create_view([value], [], Path(d) / ('out' + str(index)))

    def test_path_remap_handles_quoted_and_nested_evidence(self):
        findings = [dict(affected='/tmp/view/a"b', evidence=[{'path': '/tmp/view/a"b'}])]
        self.assertEqual(engine.remap(findings, {'/tmp/view': '/srv/customer'}),
                         [dict(affected='/srv/customer/a"b', evidence=[{'path': '/srv/customer/a"b'}])])

    def test_safe_release_extraction_ignores_links_and_rejects_traversal(self):
        with tempfile.TemporaryDirectory() as d:
            content = io.BytesIO()
            with tarfile.open(fileobj=content, mode='w:gz') as tar:
                data = b'executable'
                item = tarfile.TarInfo('release/osqueryd'); item.size = len(data); item.mode = 0o755
                tar.addfile(item, io.BytesIO(data))
                link = tarfile.TarInfo('release/osqueryi'); link.type = tarfile.SYMTYPE; link.linkname = 'osqueryd'
                tar.addfile(link)
            dest = Path(d) / 'out'; dest.mkdir()
            manage.safe_extract(content.getvalue(), dest)
            self.assertEqual((dest / 'release/osqueryd').read_bytes(), b'executable')
            self.assertFalse((dest / 'release/osqueryi').exists())
        content = io.BytesIO()
        with tarfile.open(fileobj=content, mode='w:gz') as tar:
            item = tarfile.TarInfo('../escape'); item.size = 1
            tar.addfile(item, io.BytesIO(b'x'))
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            manage.safe_extract(content.getvalue(), Path(d))

    def test_scanner_cli_is_separate_and_has_no_install_side_effect_by_default(self):
        run = __import__('subprocess').run([str(ROOT / 'bin/vpsfortify'), 'scanner', 'scan', '--help'],
                                           text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('--profile', run.stdout)
        self.assertIn('--scope', run.stdout)


if __name__ == '__main__':
    unittest.main()
