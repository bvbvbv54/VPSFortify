#!/usr/bin/env python3
"""Behavior tests run unprivileged where possible, root state tests in disposable CI only."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class CLI(unittest.TestCase):
    def cli(self, *args, **kwargs):
        return subprocess.run(['bash', str(ROOT / 'bin/vpsfortify'), *args],
                              capture_output=True, text=True, timeout=90, **kwargs)

    def test_help_and_version(self):
        self.assertEqual(self.cli('--help').returncode, 0)
        self.assertIn('0.1.0', self.cli('--version').stdout)

    def test_native_python_does_not_load_administrator_user_site(self):
        import sys
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            marker = base / 'executed'
            site = base / ('lib/python%d.%d/site-packages' % sys.version_info[:2])
            site.mkdir(parents=True)
            (site / 'usercustomize.py').write_text('open(%r, "w").write("synthetic")' % str(marker))
            env = dict(os.environ, PYTHONUSERBASE=str(base), PYTHONPATH=str(site), HOME=str(base))
            result = self.cli('audit', '--module', 'backups', '--format', 'json', env=env)
            self.assertIn(result.returncode, (0, 2, 3), result.stderr)
            self.assertFalse(marker.exists())

    def test_unknown_options_modules_and_profiles(self):
        for args in [('audit', '--module', '../anything'), ('plan', '--profile', '../bad'),
                     ('audit', '--format', 'invalid'), ('plan', '--yes'), ('plan', '--config'),
                     ('plan', '--module', 'ssh,ssh'), ('plan', '--module', ',ssh'), ('plan', '--module', '')]:
            with self.subTest(args=args):
                self.assertEqual(self.cli(*args).returncode, 1)

    def test_malicious_configuration_is_data(self):
        with tempfile.TemporaryDirectory() as d:
            cfg, marker = Path(d) / 'config', Path(d) / 'executed'
            for payload in [f'ADMIN_USER=$(touch {marker})', 'UNKNOWN=value',
                            'ADMIN_USER=valid;id', ' SSH_PORT=22', 'SSH_PORT=0',
                            'APP_TCP_PORTS=443,,80', 'ROLLBACK_SECONDS=9', 'SSH_PORT=99999']:
                cfg.write_text(payload + '\n')
                result = self.cli('plan', '--config', str(cfg))
                self.assertEqual(result.returncode, 1, (payload, result.stdout, result.stderr))
                self.assertFalse(marker.exists())

    def test_crlf_config_and_ports(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / 'config'
            cfg.write_bytes(b'# comment\r\nADMIN_USER=operator\r\nSSH_PORT=2222\r\nAPP_TCP_PORTS=80,443\r\n')
            result = self.cli('plan', '--config', str(cfg))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_dry_run_is_read_only_and_does_not_require_root(self):
        base = Path('/var/lib/vpsfortify')
        existed = base.exists()
        result = self.cli('harden', '--dry-run')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(existed, base.exists())

    def test_ssh_safety_refusal_without_admin(self):
        result = self.cli('harden', '--module', 'ssh', '--approve')
        self.assertEqual(result.returncode, 1)
        self.assertIn('non-root ADMIN_USER', result.stderr)

    def test_unapproved_apply_refused(self):
        result = self.cli('harden', '--module', 'updates')
        self.assertEqual(result.returncode, 1)
        self.assertIn('--approve', result.stderr)

    def test_audit_json_and_exit_status(self):
        result = self.cli('audit', '--module', 'tls', '--format', 'json', '--quiet')
        self.assertEqual(result.returncode, 3, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(len(report['findings']), 2)
        self.assertEqual(report['findings'][1]['result'], 'UNKNOWN')

    def test_audit_does_not_create_state(self):
        base = Path('/var/lib/vpsfortify')
        existed = base.exists()
        result = self.cli('audit', '--module', 'backups', '--format', 'json', '--quiet')
        self.assertIn(result.returncode, (2, 3))
        self.assertEqual(existed, base.exists())

    def test_assessment_only_module_cannot_apply(self):
        result = self.cli('harden', '--module', 'users', '--approve')
        self.assertEqual(result.returncode, 1)
        self.assertIn('assessment-only', result.stderr)

    def test_complete_audit_is_structured_even_without_systemd(self):
        result = self.cli('audit', '--format', 'json', '--quiet')
        self.assertIn(result.returncode, (0, 2, 3), result.stderr)
        findings = json.loads(result.stdout)['findings']
        self.assertTrue({'ssh', 'firewall', 'updates', 'backups', 'monitoring'}.issubset({f['category'] for f in findings}))
        for finding in findings:
            self.assertTrue({'id', 'category', 'risk', 'result', 'verification', 'limitations'}.issubset(finding))
            self.assertIn(finding['result'], ('PASS', 'FAIL', 'WARN', 'UNKNOWN', 'SKIP', 'UNSUPPORTED'))
        self.assertNotIn('command not found', result.stderr)


class PackageGuards(unittest.TestCase):
    def check(self, mocks, message):
        script = 'set -Eeuo pipefail\nsource "$1/core/logger.sh"\nsource "$1/adapters/packages/apt.sh"\n' + mocks + '\napt_preflight'
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)

    def test_low_disk_refuses_maintenance(self):
        self.check("df() { printf 'Filesystem 1K-blocks Used Available Use%% Mounted\\nfixture 1000 999 1 99%% /var\\n'; }", '512 MiB')

    def test_existing_lock_refuses_without_killing_processes(self):
        self.check("df() { printf 'Filesystem 1K-blocks Used Available Use%% Mounted\\nfixture 9999999 1 9999998 1%% /var\\n'; }\nfuser() { return 0; }", 'lock is in use')

    def test_rollback_never_reports_success_after_restore_error(self):
        script = '''set -Eeuo pipefail
source "$1/core/logger.sh"
source "$1/core/transaction.sh"
state() {
    if [[ $1 == get && $3 == status ]]; then printf staged;
    elif [[ $1 == restore ]]; then return 1;
    elif [[ $1 == set ]]; then printf 'WRONG-SUCCESS'; fi
}
if rollback_run synthetic; then exit 99; else exit 0; fi
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn('WRONG-SUCCESS', result.stdout)
        self.assertNotIn('[ROLLBACK]', result.stderr)

    def test_cancel_timer_accepts_an_expired_transient_unit(self):
        script = '''set -Eeuo pipefail
source "$1/core/transaction.sh"
state() { [[ $1 == get && $3 == timer ]] && printf 'vpsfortify-rollback-synthetic'; }
systemctl() { [[ $1 == show ]] && { printf 'not-found'; return 0; }; return 99; }
cancel_timer synthetic
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_cancel_timer_stops_a_loaded_transient_unit(self):
        script = '''set -Eeuo pipefail
source "$1/core/transaction.sh"
state() { [[ $1 == get && $3 == timer ]] && printf 'vpsfortify-rollback-synthetic'; }
systemctl() {
    case $1 in
        show) printf 'loaded' ;;
        stop) [[ $2 == vpsfortify-rollback-synthetic.timer ]] ;;
        *) return 99 ;;
    esac
}
cancel_timer synthetic
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_update_verification_reads_complete_configuration(self):
        script = '''set -Eeuo pipefail
source "$1/modules/updates/module.sh"
apt-config() { printf 'APT::Periodic::Unattended-Upgrade "1";\\n'; head -c 200000 /dev/zero | tr '\\0' ' '; }
systemctl() { return 0; }
updates_verify
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_automatic_updates_require_service_restart_review(self):
        script = '''set -Eeuo pipefail
source "$1/core/logger.sh"
source "$1/modules/updates/module.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SECURITY_UPDATES=automatic SERVICE_REVIEWED=no PACKAGE_MANAGER=apt
have() { return 0; }
apt-config() { printf 'Unattended-Upgrade::Automatic-Reboot "false";\\n'; }
systemctl() { return 0; }
updates_verify() { return 0; }
write_config() { printf 'WRITE\\n'; }
updates_apply
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn('SERVICE_REVIEWED=yes', result.stderr)
        self.assertNotIn('WRITE', result.stdout)

    def test_automatic_updates_preserve_explicit_reboot_policy(self):
        script = '''set -Eeuo pipefail
source "$1/core/logger.sh"
source "$1/modules/updates/module.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SECURITY_UPDATES=automatic SERVICE_REVIEWED=yes PACKAGE_MANAGER=apt
have() { return 0; }
apt-config() { printf 'Unattended-Upgrade::Automatic-Reboot "true";\\n'; }
systemctl() { return 0; }
updates_verify() { return 0; }
write_config() { printf 'WRITE\\n'; }
updates_apply
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn('will not run unattended-upgrades', result.stderr)
        self.assertNotIn('WRITE', result.stdout)

    def test_explicit_updates_refuse_administrator_enabled_reboot(self):
        script = '''set -Eeuo pipefail
source "$1/core/logger.sh"
source "$1/modules/updates/module.sh"
PACKAGE_MANAGER=apt SERVICE_REVIEWED=yes APPROVE=yes
apt-config() { printf 'Unattended-Upgrade::Automatic-Reboot "true";\\n'; }
lock_state() { printf 'UNEXPECTED LOCK\\n'; }
apt_preflight() { printf 'UNEXPECTED PREFLIGHT\\n'; }
apt_security_plan() { printf 'UNEXPECTED PLAN\\n'; }
unattended-upgrade() { printf 'UNEXPECTED UPDATE\\n'; }
updates_command apply
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn('will not run unattended-upgrades', result.stderr)
        self.assertNotIn('UNEXPECTED', result.stdout)

    def test_automatic_updates_leave_reboot_setting_unmanaged(self):
        script = '''set -Eeuo pipefail
source "$1/core/logger.sh"
source "$1/modules/updates/module.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SECURITY_UPDATES=automatic SERVICE_REVIEWED=yes PACKAGE_MANAGER=apt
have() { return 0; }
apt-config() { printf 'Unattended-Upgrade::Automatic-Reboot "false";\\n'; }
systemctl() { return 0; }
updates_verify() { return 0; }
write_config() { cp "$2" "$WORK/effective-vpsfortify-file"; }
updates_apply
cat "$WORK/effective-vpsfortify-file"
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('APT::Periodic::Unattended-Upgrade "1";', result.stdout)
        self.assertNotIn('Automatic-Reboot', result.stdout)

    def test_update_audit_warns_about_administrator_enabled_reboot(self):
        script = '''set -Eeuo pipefail
source "$1/modules/updates/module.sh"
PACKAGE_MANAGER=apt
probe() {
    case $1 in
        apt) printf ''; return 0 ;;
        dpkg) printf ''; return 0 ;;
        apt-config) printf 'Unattended-Upgrade::Automatic-Reboot "true";\\n'; return 0 ;;
    esac
    return 1
}
have() { [[ $1 == dpkg || $1 == systemctl ]]; }
apt-config() { printf 'Unattended-Upgrade::Automatic-Reboot "true";\\n'; }
systemctl() { [[ $1 == is-enabled && $3 == apt-daily-upgrade.timer ]]; }
finding() { printf '%s %s\\n' "$1" "$4"; }
updates_audit
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PATCH-AUTO-REBOOT WARN', result.stdout)

    def test_update_audit_marks_unreadable_reboot_policy_unknown(self):
        script = '''set -Eeuo pipefail
source "$1/modules/updates/module.sh"
PACKAGE_MANAGER=apt
probe() { case $1 in apt|dpkg|apt-config) return 0 ;; esac; return 1; }
have() { [[ $1 == dpkg || $1 == systemctl ]]; }
apt-config() { return 1; }
systemctl() { [[ $1 == is-enabled && $3 == apt-daily-upgrade.timer ]]; }
finding() { printf '%s %s\\n' "$1" "$4"; }
updates_audit
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PATCH-AUTO-REBOOT UNKNOWN', result.stdout)

    def test_fail2ban_apply_requires_service_impact_review(self):
        script = '''set -Eeuo pipefail
source "$1/core/logger.sh"
source "$1/modules/fail2ban/module.sh"
SERVICE_REVIEWED=no
systemctl() { printf 'UNEXPECTED SYSTEMCTL\\n'; }
fail2ban_apply
'''
        result = subprocess.run(['bash', '-c', script, 'test', str(ROOT)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn('SERVICE_REVIEWED=yes', result.stderr)
        self.assertNotIn('UNEXPECTED SYSTEMCTL', result.stdout)

    def test_product_runtime_contains_no_reboot_command(self):
        import re
        paths = [ROOT / name for name in ('bin', 'core', 'adapters', 'modules', 'tui', 'scripts', 'security', 'scanning')]
        if (ROOT / 'debian').is_dir():
            paths.append(ROOT / 'debian')
        command = re.compile(r'(?im)^\s*(?:exec\s+)?(?:sudo\s+)?(?:systemctl\s+)?(?:reboot|shutdown|poweroff)\b|\bsystemctl\s+(?:reboot|poweroff|halt)\b')
        violations = []
        for base in paths:
            for path in base.rglob('*'):
                if path.is_file() and (path.suffix in ('.sh', '.bash', '.py', '.service', '.timer') or
                                       path.name in ('vpsfortify', 'preinst', 'postinst', 'prerm', 'postrm')):
                    try:
                        if command.search(path.read_text(errors='replace')):
                            violations.append(str(path.relative_to(ROOT)))
                    except OSError:
                        pass
        self.assertEqual(violations, [])


class Reports(unittest.TestCase):
    def setUp(self):
        self.report = module('report', 'reporting/report.py')

    def test_html_escaping(self):
        data = dict(score=0, findings=[dict.fromkeys(self.report.FIELDS, '<script>alert(1)</script>')])
        output = self.report.render(data, 'html')
        self.assertNotIn('<script>', output)
        self.assertIn('&lt;script&gt;', output)

    def test_unknown_cannot_inflate_score(self):
        with tempfile.NamedTemporaryFile(mode='w+', suffix='.jsonl') as f:
            for status in ['PASS', 'UNKNOWN', 'SKIP', 'UNSUPPORTED']:
                f.write(json.dumps(dict(risk='high', result=status)) + '\n')
            f.flush()
            self.assertEqual(self.report.load(f.name)['score'], 33)

    def test_terminal_control_characters_are_inert(self):
        data = dict(score=0, findings=[dict.fromkeys(self.report.FIELDS, '\x1b]52;untrusted\x07')])
        output = self.report.render(data, 'terminal')
        self.assertNotIn('\x1b', output)
        self.assertNotIn('\x07', output)
        self.assertIn('\\x1b', output)


class TLS(unittest.TestCase):
    def test_network_failure_is_unknown_without_following_redirects(self):
        from contextlib import redirect_stdout
        import io
        endpoint = module('endpoint', 'modules/tls/endpoint.py')
        output = io.StringIO()
        connection = mock.MagicMock()
        connection.getresponse.return_value.status = 301
        connection.getresponse.return_value.getheader.return_value = 'https://example.test/'
        with mock.patch.object(endpoint.socket, 'create_connection', side_effect=OSError('offline')), \
             mock.patch.object(endpoint.http.client, 'HTTPConnection', return_value=connection), \
             redirect_stdout(output):
            endpoint.assess('example.test', 443)
        findings = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(findings[0]['result'], 'UNKNOWN')
        self.assertEqual(findings[1]['result'], 'PASS')
        connection.request.assert_called_once()
        connection.close.assert_called_once()

    def test_invalid_certificate_is_failure(self):
        from contextlib import redirect_stdout
        import io
        endpoint = module('endpoint', 'modules/tls/endpoint.py')
        output = io.StringIO()
        with mock.patch.object(endpoint.socket, 'create_connection',
                               side_effect=endpoint.ssl.SSLCertVerificationError(1, 'invalid')), \
             mock.patch.object(endpoint.http.client, 'HTTPConnection') as http, \
             redirect_stdout(output):
            http.return_value.request.side_effect = OSError('offline')
            endpoint.assess('example.test', 443)
        findings = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(findings[0]['result'], 'FAIL')
        self.assertEqual(findings[1]['result'], 'UNKNOWN')


@unittest.skipUnless(os.geteuid() == 0 and Path('/vpsfortify-disposable').exists(),
                     'root filesystem tests require disposable container sentinel')
class Transactions(unittest.TestCase):
    def setUp(self):
        self.state = module('state', 'core/state.py')
        self.temp = tempfile.TemporaryDirectory(prefix='vpsfortify-unit-', dir='/run')
        self.base = Path(self.temp.name)
        self.state.BASE = self.base / 'state'
        self.state.ALLOWED = (str(self.base / 'etc') + '/',)
        (self.base / 'etc').mkdir()
        self.target = self.base / 'etc/control.conf'

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, *args):
        from contextlib import redirect_stdout
        import io
        import sys
        old = sys.argv
        output = io.StringIO()
        try:
            sys.argv = ['state.py', *args]
            with redirect_stdout(output):
                self.state.main()
            return output.getvalue().strip()
        finally:
            sys.argv = old

    def test_backup_write_idempotence_and_restore(self):
        self.target.write_bytes(b'original\n')
        self.target.chmod(0o640)
        run = self.invoke('create')
        source = self.base / 'candidate'
        source.write_bytes(b'hardened\n')
        self.assertEqual(self.invoke('write', run, str(self.target), str(source)), 'changed')
        original_mtime = self.target.stat().st_mtime_ns
        self.assertEqual(self.invoke('write', run, str(self.target), str(source)), 'unchanged')
        self.assertEqual(self.target.stat().st_mtime_ns, original_mtime)
        self.invoke('restore', run)
        self.assertEqual(self.target.read_bytes(), b'original\n')
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o640)

    def test_new_file_removed_on_restore(self):
        run = self.invoke('create')
        source = self.base / 'candidate'
        source.write_bytes(b'new')
        self.invoke('write', run, str(self.target), str(source))
        self.invoke('restore', run)
        self.assertFalse(self.target.exists())

    def test_symlink_and_traversal_rejected(self):
        outside = self.base / 'outside'
        outside.write_text('untouched')
        self.target.symlink_to(outside)
        with self.assertRaises(ValueError):
            self.state.target(str(self.target))
        with self.assertRaises(ValueError):
            self.state.target(str(self.base / 'etc/../outside'))
        self.assertEqual(outside.read_text(), 'untouched')

    def test_tampered_backup_not_restored(self):
        self.target.write_text('original')
        run = self.invoke('create')
        source = self.base / 'candidate'
        source.write_text('changed')
        self.invoke('write', run, str(self.target), str(source))
        record = self.state.read(run)['files'][0]
        Path(record['backup']).write_text('corrupt')
        with self.assertRaises(ValueError):
            self.invoke('restore', run)
        self.assertEqual(self.target.read_text(), 'changed')

    def test_insecure_parent_rejected(self):
        parent = self.base / 'writable'
        parent.mkdir(mode=0o777)
        parent.chmod(0o777)
        with self.assertRaises(ValueError):
            self.state.secure_dir(parent / 'child')

    def test_pending_transaction_visibility(self):
        run = self.invoke('create')
        self.assertIn(run, self.invoke('pending'))
        self.invoke('set', run, 'status', 'committed')
        self.assertNotIn(run, self.invoke('pending'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
