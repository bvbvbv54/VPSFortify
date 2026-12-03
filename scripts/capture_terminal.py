#!/usr/bin/env python3
"""Record synthetic terminal sessions in a disposable Linux guest; never edits output."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import termios
import time

ROOT = Path(__file__).resolve().parents[1]


def capture(arguments, steps=()):
    master, slave = pty.openpty()
    attributes = termios.tcgetattr(slave)
    attributes[3] &= ~termios.ECHO
    termios.tcsetattr(slave, termios.TCSANOW, attributes)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 32, 100, 0, 0))
    command = [str(ROOT / 'bin/vpsfortify'), *arguments]
    child = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave,
                             env=dict(os.environ, TERM='dumb', COLUMNS='100', LINES='32', NO_COLOR='1'),
                             cwd=ROOT, start_new_session=True)
    os.close(slave)
    output = bytearray()
    pending = list(steps)
    cursor = 0
    try:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if select.select([master], [], [], .1)[0]:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                output.extend(data)
                if pending and pending[0][0] in output[cursor:]:
                    marker, response = pending.pop(0)
                    cursor = len(output)
                    os.write(master, response)
            elif child.poll() is not None:
                break
        else:
            raise RuntimeError('capture timed out')
        code = child.wait(timeout=3)
        if pending:
            raise RuntimeError('capture did not reach a required terminal prompt')
        text = output.decode('utf-8', errors='strict').replace('\r\n', '\n')
        if '\x1b' in text or 'Traceback' in text:
            raise RuntimeError('unexpected terminal control sequence or application exception')
        return dict(command='vpsfortify' + (' ' + ' '.join(arguments) if arguments else ''),
                    input=[response.decode() for marker, response in steps],
                    exit_code=code, output=text, viewport_start=0)
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=3)
        os.close(master)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not Path('/vpsfortify-disposable').is_file() or os.geteuid() == 0:
        parser.error('run as an ordinary user inside a marked disposable test guest')
    records = {}
    records['menu'] = capture([], [(b'q to return:', b'0\n')])
    records['audit'] = capture(['audit', '--module', 'ssh,firewall', '--no-color'])
    records['findings'] = capture(['audit', '--module', 'backups', '--no-color'])
    records['plan'] = capture(['plan', '--profile', 'recommended'])
    records['scanners'] = capture(['scanner', 'list', '--format', 'terminal'])
    records['configuration'] = capture(['plan', '--profile', 'audit', '--config', 'examples/config.conf'])
    records['report'] = capture(['report', '--module', 'ssh', '--format', 'markdown'])
    records['rollback'] = capture([], [(b'q to return:', b'7\n'),
                                       (b'Restore a transaction (root)', b'q\n'),
                                       (b'Press Enter to return:', b'\n'),
                                       (b'Configuration and diagnostics', b'0\n')])
    record = records['rollback']
    lines = record['output'].splitlines()
    record['viewport_start'] = next(i for i, line in enumerate(lines)
                                    if i > 0 and line.startswith('VPSFortify 0.'))
    record['viewport_lines'] = 14
    inputs = sorted(p for directory in ('bin', 'core', 'modules', 'reporting', 'scanning', 'tui', 'security')
                    for p in (ROOT / directory).rglob('*') if p.is_file() and p.suffix in ('', '.sh', '.py', '.json'))
    digest = hashlib.sha256()
    for path in inputs:
        digest.update(path.relative_to(ROOT).as_posix().encode() + b'\0' + path.read_bytes())
    document = dict(platform='Disposable Ubuntu 24.04 x86-64 KVM; synthetic host',
                    captured_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                    terminal=dict(columns=100, rows=32, term='dumb', echo=False),
                    runtime_source_sha256=digest.hexdigest(),
                    redactions='none; synthetic guest metadata only', captures=records)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'captures.json').write_text(json.dumps(document, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({name: r['exit_code'] for name, r in records.items()}))


if __name__ == '__main__':
    main()
