"""CLI streams, report safety and terminal navigation regressions."""
import importlib.util
import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]


class Terminal(unittest.TestCase):
    def cli(self, *args, **kwargs):
        return subprocess.run(['bash', str(ROOT / 'bin/vpsfortify'), *args],
                              capture_output=True, text=True, timeout=60, **kwargs)

    def test_command_help_does_not_observe_or_mutate_host(self):
        for command in ('audit', 'verify', 'status', 'report', 'plan', 'harden', 'confirm',
                        'rollback', 'backup', 'updates', 'recover', 'monitor', 'menu'):
            with self.subTest(command=command):
                p = self.cli(command, '--help', '--config', '/no-such-configuration')
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn('Usage: vpsfortify ' + command, p.stdout)
                self.assertEqual(p.stderr, '')

    def test_unused_positional_arguments_are_refused(self):
        for command in ('audit', 'plan', 'report', 'harden', 'rollback'):
            p = self.cli(command, 'unexpected')
            self.assertEqual(p.returncode, 1)
            self.assertEqual(p.stdout, '')
            self.assertIn('Unexpected argument', p.stderr)

    def test_global_options_and_redirected_menu(self):
        p = self.cli('--no-color', '--non-interactive', '--quiet', 'audit', '--module', 'tls', '--format', 'json')
        self.assertEqual(p.returncode, 3)
        self.assertEqual(json.loads(p.stdout)['summary']['UNKNOWN'], 1)
        self.assertNotIn('\x1b', p.stdout + p.stderr)
        p = self.cli(input='')
        self.assertEqual(p.returncode, 0)
        self.assertIn('Usage:', p.stdout)
        self.assertNotIn('select a workflow', p.stdout)

    def test_monitor_persistent_changes_require_approval(self):
        for action in ('baseline', 'disable'):
            p = self.cli('monitor', action)
            self.assertEqual(p.returncode, 1)
            self.assertIn('--approve', p.stderr)

    def test_scanner_and_security_context_help(self):
        for args in (('scanner',), ('scanner', 'list'), ('scanner', 'scan'),
                     ('security',), ('security', 'run'), ('security', 'apply')):
            p = self.cli(*args, '--help')
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn('usage:', p.stdout)
        p = self.cli('scanner', '--help')
        self.assertIn('rules-import', p.stdout)

    def test_static_completion_has_no_operation_side_effects(self):
        script = '''source "$1/completions/vpsfortify.bash"
COMP_WORDS=(vpsfortify scanner scan --profile q)
COMP_CWORD=4
_vpsfortify
printf '%s\\n' "${COMPREPLY[@]}"
'''
        p = subprocess.run(['bash', '-c', script, 'completion', str(ROOT)], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(p.stdout.strip(), 'quick')

    def test_documented_safe_examples(self):
        usage = (ROOT / 'docs/USAGE.md').read_text()
        for command in ('plan --profile recommended', 'plan --config examples/config.conf --module ssh',
                        'audit --module ssh,firewall --format json'):
            self.assertIn('vpsfortify ' + command, usage)
            import shlex
            p = self.cli(*shlex.split(command), cwd=ROOT)
            self.assertIn(p.returncode, (0, 2, 3), p.stderr)
            if '--format json' in command:
                self.assertIn('findings', json.loads(p.stdout))

    def test_scanner_inventory_is_machine_readable_and_read_only(self):
        p = self.cli('scanner', 'list')
        self.assertEqual(p.returncode, 0, p.stderr)
        records = json.loads(p.stdout)
        self.assertEqual(len(records), 8)
        for record in records:
            self.assertIn(record['version_source'], ('release', 'installer-receipt', 'not-probed'))
            self.assertEqual(record['last_execution_status'], 'not-inspected')
            self.assertIn('modes', record)
            self.assertIn('required_privileges', record)
        p = self.cli('scanner', 'health', '--format', 'terminal', env=dict(os.environ, COLUMNS='44'))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(all(len(line) <= 44 for line in p.stdout.splitlines()))

    def session(self, keys, term='dumb', columns=80):
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe('bash', ['bash', str(ROOT / 'bin/vpsfortify')],
                      dict(os.environ, TERM=term, COLUMNS=str(columns), NO_COLOR='1'))
        output = bytearray()
        deadline = time.monotonic() + 20
        status = None
        try:
            # Wait for the actual menu before sending navigation input.
            while b'q to return:' not in output and time.monotonic() < deadline:
                if select.select([fd], [], [], .2)[0]:
                    output.extend(os.read(fd, 65536))
            steps = keys if isinstance(keys, list) else []
            if not steps:
                os.write(fd, keys)
            cursor = len(output)
            if steps:
                os.write(fd, steps.pop(0)[1])
            while time.monotonic() < deadline:
                if select.select([fd], [], [], .2)[0]:
                    try:
                        data = os.read(fd, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    output.extend(data)
                    if steps and steps[0][0] in output[cursor:]:
                        cursor = len(output)
                        os.write(fd, steps.pop(0)[1])
                done, status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
            else:
                self.fail('terminal navigation timed out')
        finally:
            os.close(fd)
            try:
                done, status = os.waitpid(pid, os.WNOHANG)
                if not done:
                    os.kill(pid, signal.SIGTERM)
                    os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        return output.decode(errors='replace')

    def test_real_tui_submenus_and_back_navigation(self):
        output = self.session(b'2\n0\n\n4\n0\n\n5\n0\n\n6\n0\n\n7\n0\n\n0\n')
        for title in ('Hardening profiles (experimental)', 'Security scanners', 'Scheduled assessments',
                      'Findings and reports', 'Backup and recovery'):
            self.assertIn(title, output)
        self.assertNotIn('command not found', output)
        self.assertNotIn('\x1b', output)

    def test_arrow_navigation_and_quit(self):
        output = self.session([(b'', b'\x1b[B\x1b[B\n'),
                               (b'Custom configuration', b'q'),
                               (b'Press Enter to return:', b'\n'),
                               (b'Configuration and diagnostics', b'q')], term='xterm', columns=44)
        self.assertIn('Hardening profiles', output)

    def test_narrow_plain_terminal_layout(self):
        output = self.session(b'0\n', columns=32)
        self.assertTrue(all(len(line) <= 32 for line in output.splitlines()), output)


class Reports(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('native_report', ROOT / 'reporting/report.py')
        self.report = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.report)
        f = dict(zip(self.report.FIELDS, ['TEST-1', 'ssh', 'info', 'SKIP', 'Observation', 'review',
                                         '<script>alert(1)</script>\x1b[31m\u202e', 'synthetic fixture',
                                         '[link](javascript:alert(1))', 'unavailable']))
        self.data = dict(score=None, findings=[f])

    def test_exports_escape_untrusted_evidence_and_controls(self):
        for fmt in ('terminal', 'markdown', 'html'):
            with self.subTest(fmt=fmt):
                output = self.report.render(self.data, fmt)
                self.assertNotIn('\x1b', output)
                self.assertNotIn('\u202e', output)
                self.assertNotIn('None/100', output)
                if fmt != 'terminal':
                    self.assertNotIn('<script>', output)
                if fmt == 'markdown':
                    self.assertNotIn('[link](', output)

    def test_skip_is_an_incomplete_observation(self):
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl') as stream:
            stream.write(json.dumps(self.data['findings'][0]) + '\n')
            stream.flush()
            p = subprocess.run(['python3', str(ROOT / 'reporting/report.py'), 'exit', stream.name])
        self.assertEqual(p.returncode, 3)


if __name__ == '__main__':
    unittest.main()
