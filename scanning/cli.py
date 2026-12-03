#!/usr/bin/env python3
"""Explicit CLI for scanner installation, offline data lifecycle and scans."""
import argparse
import html
import json
import os
from pathlib import Path
import shutil
import sys
import uuid

# Isolated Python invocation ignores caller-supplied import paths and user packages.
sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import BASE, REGISTRY, initialize, load, now, save, sha, state, sanitize
from engine import PROFILES, database_status, scan
from manage import detect, import_rules, install, lock, log, remove
from process import environment, run


def parser():
    p = argparse.ArgumentParser(prog='vpsfortify scanner')
    commands = p.add_subparsers(dest='action', required=True)
    for name in ('list', 'health'):
        q = commands.add_parser(name, help='Inspect dependency metadata without executing scanner code')
        q.add_argument('--format', choices=('json', 'terminal'), default='json')
    q = commands.add_parser('install'); q.add_argument('engine', choices=REGISTRY); q.add_argument('--version'); q.add_argument('--approve', action='store_true'); q.add_argument('--allow-network', action='store_true')
    q = commands.add_parser('update'); q.add_argument('target', choices=('grype-db', 'clamav-db', 'rules')); q.add_argument('--approve', action='store_true'); q.add_argument('--allow-network', action='store_true')
    q = commands.add_parser('remove'); q.add_argument('engine', choices=REGISTRY); q.add_argument('--approve', action='store_true')
    q = commands.add_parser('rules-import'); q.add_argument('source'); q.add_argument('--sha256', required=True); q.add_argument('--version', required=True); q.add_argument('--license', required=True); q.add_argument('--coverage', required=True); q.add_argument('--positive-control', required=True); q.add_argument('--approve', action='store_true')
    q = commands.add_parser('aide-baseline'); q.add_argument('--scope', action='append', required=True); q.add_argument('--approve', action='store_true')
    q = commands.add_parser('scan'); q.add_argument('--profile', choices=(*PROFILES, 'custom'), default='quick'); q.add_argument('--engines'); q.add_argument('--scope', action='append', default=[]); q.add_argument('--document-scope', action='append', default=[]); q.add_argument('--secret-scope', action='append', default=[]); q.add_argument('--exclude', action='append', default=[]); q.add_argument('--container-archive'); q.add_argument('--timeout', type=int, default=120); q.add_argument('--memory-mb', type=int, default=512); q.add_argument('--max-files', type=int, default=2000); q.add_argument('--max-file-mb', type=int, default=16); q.add_argument('--format', choices=('json', 'markdown', 'html', 'terminal'), default='terminal')
    return p


def aide_baseline(args):
    if os.geteuid() != 0 or not args.approve:
        raise ValueError('trusted AIDE baseline requires root and --approve after independent clean-host review')
    if detect('aide')['status'] != 'available':
        raise ValueError('compatible AIDE required')
    scopes = sorted({str(Path(x).resolve(strict=True)) for x in args.scope})
    if not scopes or any(any(ord(c) < 32 for c in x) or x in ('/', '/etc', '/var', '/home') for x in scopes):
        raise ValueError('select narrow, reviewed paths; broad roots are refused')
    with lock():
        root = state.secure_dir(BASE / 'baselines' / ('aide-' + sha('\n'.join(scopes).encode())[:16]))
        db = root / 'aide.db'
        config = root / 'aide.conf'
        lines = [f'database=file:{db}', f'database_out=file:{db}.new', 'report_url=stdout', 'NORMAL= p+i+n+u+g+s+m+c+sha256']
        lines += [f'{path} NORMAL' for path in scopes]
        state.atomic(config, ('\n'.join(lines) + '\n').encode())
        with __import__('tempfile').TemporaryDirectory(prefix='vpsfortify-aide-') as home:
            result = run([detect('aide')['binary'], '--init', '--config', config], root,
                         environment(Path(home), BASE), timeout=600, memory_mb=768, writable=(root,))
        if result['status'] != 'completed' or result['code'] != 0 or not (root / 'aide.db.new').is_file():
            raise ValueError('AIDE baseline initialization failed')
        (root / 'aide.db.new').replace(db)
        record = dict(database=str(db), config=str(config), scopes=scopes, created_at=now(),
                      sha256=sha(db.read_bytes()), trust='operator-designated baseline; host cleanliness not independently established')
        save(BASE / 'baselines/aide.json', record)
        print(json.dumps(record, indent=2))


def update(args):
    if not args.approve or not args.allow_network or os.geteuid() != 0:
        raise ValueError('database update requires root, --approve and --allow-network; scans never update data')
    with lock():
        if args.target == 'grype-db':
            info = detect('grype')
            if info['status'] != 'available': raise ValueError('compatible Grype required')
            if shutil.disk_usage(BASE).free < 8 * 1024**3:
                raise ValueError('Grype database refresh needs at least 8 GiB free for a staged, verified update')
            parent = BASE / 'databases'; parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            stage = Path(__import__('tempfile').mkdtemp(prefix='.grype-update-', dir=parent))
            cache = parent / 'grype'
            try:
                with __import__('tempfile').TemporaryDirectory(prefix='vpsfortify-grype-home-') as home:
                    env = environment(Path(home), BASE)
                    env['GRYPE_DB_CACHE_DIR'] = str(stage)
                    result = run([info['binary'], 'db', 'update'], Path(home), env,
                                 timeout=900, memory_mb=768, online=True, writable=(stage,))
                    if result['status'] != 'completed' or result['code'] != 0:
                        detail = sanitize(result['stderr'][:240]).replace('\n', ' ')
                        raise ValueError(f"Grype database updater failed ({result['status']}, exit {result['code']}): {detail}")
                    health = database_status('grype', Path(home), env, 768)
                size = sum(p.stat().st_size for p in stage.rglob('*') if p.is_file() and not p.is_symlink())
                if health['status'] != 'ready' or size > 4 * 1024**3:
                    raise ValueError('Grype staged database failed validation or exceeded its 4 GiB size ceiling')
                prior = parent / ('.grype-previous-' + uuid.uuid4().hex)
                if cache.exists(): cache.rename(prior)
                try:
                    stage.rename(cache)
                except BaseException:
                    if prior.exists(): prior.rename(cache)
                    raise
                if prior.exists(): shutil.rmtree(prior)
                print('Grype database updated and verified. The staged database is capped at 4 GiB.')
            finally:
                if stage.exists(): shutil.rmtree(stage, ignore_errors=True)
        elif args.target == 'clamav-db':
            info = detect('clamav')
            if info['status'] != 'available': raise ValueError('compatible ClamAV required')
            freshclam = __import__('shutil').which('freshclam', path='/usr/sbin:/usr/bin:/sbin:/bin')
            if not freshclam: raise ValueError('freshclam updater is not installed')
            parent = BASE / 'databases'; parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            stage = Path(__import__('tempfile').mkdtemp(prefix='.clamav-update-', dir=parent))
            cache = parent / 'clamav'
            try:
                with __import__('tempfile').TemporaryDirectory(prefix='vpsfortify-clam-home-') as home:
                    result = run([freshclam, '--log=no', '--datadir=' + str(stage)], Path(home), environment(Path(home), BASE),
                                 timeout=900, memory_mb=512, online=True, writable=(stage,))
                if result['status'] != 'completed' or result['code'] != 0 or not any(stage.glob('*.c[vl]d')):
                    detail = sanitize(result['stderr'][:240]).replace('\n', ' ')
                    raise ValueError(f"ClamAV definition updater failed ({result['status']}, exit {result['code']}): {detail}")
                prior = parent / ('.clamav-previous-' + uuid.uuid4().hex)
                if cache.exists(): cache.rename(prior)
                try: stage.rename(cache)
                except BaseException:
                    if prior.exists(): prior.rename(cache)
                    raise
                if prior.exists(): shutil.rmtree(prior)
                save(BASE / 'databases/clamav.json', dict(updated_at=now(), version=info['version'], source='freshclam HTTPS updater'))
                print('ClamAV definitions updated; no clamd service started.')
            finally:
                if stage.exists(): shutil.rmtree(stage, ignore_errors=True)
        else:
            raise ValueError('use scanner rules-import to validate and activate a local YARA-X ruleset')


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.action in ('list', 'health'):
            from inventory import inventory, render
            print(render(inventory(), args.format)); return 0
        if args.action == 'install': print(json.dumps(install(args.engine, args.version, args.approve, args.allow_network), indent=2)); return 0
        if args.action == 'remove': remove(args.engine, args.approve); return 0
        if args.action == 'update': update(args); return 0
        if args.action == 'rules-import':
            print(json.dumps(import_rules(args.source, args.sha256, args.version, args.license, args.coverage,
                                         args.positive_control, args.approve), indent=2)); return 0
        if args.action == 'aide-baseline': aide_baseline(args); return 0
        report = scan(args)
        if args.format == 'json': print(json.dumps(report, indent=2))
        elif args.format == 'html':
            engines = ''.join('<tr><td>' + html.escape(str(e['engine'])) + '</td><td>' + html.escape(str(e['status'])) + '</td><td>' + html.escape(str(e.get('version', 'unknown'))) + '</td><td>' + html.escape(str(e.get('findings', 0))) + '</td></tr>' for e in report['engines'])
            findings = ''.join('<tr><td>' + html.escape(str(f['severity'])) + '</td><td>' + html.escape(str(f['category'])) + '</td><td>' + html.escape(str(f['affected'])) + '</td><td>' + html.escape(', '.join(f['sources'])) + '</td><td><pre>' + html.escape(json.dumps(f['evidence'], ensure_ascii=False)) + '</pre></td></tr>' for f in report['findings'])
            print('<!doctype html><meta charset="utf-8"><title>VPSFortify scan</title><h1>VPSFortify scanner report</h1><p>Run ' + html.escape(report['run_id']) + ' · ' + html.escape(report['profile']) + ' · ' + str(report['duration_seconds']) + ' s</p><h2>Engines</h2><table><tr><th>Engine</th><th>Status</th><th>Version</th><th>Findings</th></tr>' + engines + '</table><h2>Findings</h2><table><tr><th>Severity</th><th>Category</th><th>Affected</th><th>Sources</th><th>Evidence</th></tr>' + findings + '</table><h2>Limitations</h2><ul>' + ''.join('<li>' + html.escape(x) + '</li>' for x in report['limitations']) + '</ul>')
        elif args.format == 'markdown':
            print('# VPSFortify scanner report\n')
            print(f"Run `{report['run_id']}` · {report['profile']} · {report['duration_seconds']} s\n")
            for engine in report['engines']: print(f"- **{engine['engine']}**: {engine['status']} ({engine.get('findings', 0)} findings)")
            for finding in report['findings']: print(f"\n## {finding['severity'].upper()} — {finding['category']}\n\n- Affected: `{finding['affected']}`\n- Source: {', '.join(finding['sources'])}\n- Evidence: `{json.dumps(finding['evidence'])}`")
            print('\n## Limitations\n'); print('\n'.join('- ' + x for x in report['limitations']))
        else:
            print(f"VPSFortify {report['profile']} scan {report['run_id']} ({report['duration_seconds']}s)")
            for engine in report['engines']: print(f"{engine['status']:24} {engine['engine']:12} findings={engine.get('findings', 0)}")
            for f in report['findings']: print(f"{f['severity'].upper():8} {f['category']:18} {f['affected']} [{', '.join(f['sources'])}]")
        return 0 if all(e['status'] in ('completed-no-findings', 'completed-findings') for e in report['engines']) else 3
    except (ValueError, OSError, KeyError, RuntimeError) as exc:
        log(f'[FAIL] {type(exc).__name__}: {exc}')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
