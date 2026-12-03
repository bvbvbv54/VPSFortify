#!/usr/bin/env python3
"""Structured findings and escaped reports. Python standard library only."""
import datetime as dt
import html
import json
import sys
import collections
import shutil
import textwrap
import unicodedata

FIELDS = ('id', 'category', 'risk', 'result', 'description', 'expected', 'observed',
          'verification', 'remediation', 'limitations')
WEIGHTS = {'critical': 10, 'high': 5, 'medium': 2, 'low': 1, 'info': 0}


def load(path):
    with open(path, encoding='utf-8') as stream:
        findings = [json.loads(line) for line in stream if line.strip()]
    denominator = sum(WEIGHTS[f['risk']] for f in findings
                      if f['result'] != 'UNSUPPORTED')
    earned = sum(WEIGHTS[f['risk']] for f in findings if f['result'] == 'PASS')
    return dict(schema_version=1, generated_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                score=round(100 * earned / denominator) if denominator else None,
                score_meaning='Weighted verified control coverage; not a probability of safety.',
                weights=WEIGHTS, summary=dict(collections.Counter(f['result'] for f in findings)), findings=findings)


def clean(value):
    return ''.join(c if c in '\n\t' or (c.isprintable() and unicodedata.category(c) != 'Cf')
                   else f'\\x{ord(c):02x}' for c in str(value))


def markdown(value):
    value = html.escape(clean(value), quote=False)
    for character in ('\\', '`', '*', '_', '[', ']', '#', '|'):
        value = value.replace(character, '\\' + character)
    return value.replace('\n', '<br>').replace('\t', '    ')


def render(data, fmt):
    if fmt == 'json':
        return json.dumps(data, indent=2, ensure_ascii=True)
    score = f"{data['score']}/100" if data['score'] is not None else 'not assessed'
    title = 'VPSFortify host assessment'
    note = ('Weighted control coverage is not a measure of system trust. Unknown and skipped '
            'checks earn no points; unsupported checks are excluded. Review evidence and limitations.')
    counts = collections.Counter(f['result'] for f in data['findings'])
    summary = '  '.join(f'{status} {counts[status]}' for status in
                        ('PASS', 'FAIL', 'WARN', 'UNKNOWN', 'SKIP', 'UNSUPPORTED') if counts[status])
    if not summary:
        summary = 'No checks recorded'
    if fmt == 'html':
        rows = ['<tr>' + ''.join('<td>' + html.escape(clean(f[k])) + '</td>' for k in FIELDS) + '</tr>'
                for f in data['findings']]
        return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width"><title>VPSFortify report</title>'
                '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
                '<style>body{font:16px system-ui;margin:2rem;color:#18202b}.table{overflow:auto}'
                'table{border-collapse:collapse}td,th{padding:.6rem;border:1px solid #bbb;vertical-align:top;'
                'white-space:pre-wrap;overflow-wrap:anywhere}th{background:#eef2f6}</style></head><body>'
                f'<h1>{title}</h1><p>{html.escape(summary)}</p><p>Control coverage: {score}</p><p>{note}</p>'
                '<div class="table"><table><thead><tr>' + ''.join('<th scope="col">' + k + '</th>' for k in FIELDS) +
                '</tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div></body></html>')
    if fmt == 'markdown':
        lines = ['# ' + title, '', summary, '', 'Control coverage: ' + score, '', note, '']
        for f in data['findings']:
            lines.extend([f"## {markdown(f['id'])} — {markdown(f['result'])}", '',
                          f"{markdown(f['description'])} ({markdown(f['risk'])})", ''])
            lines.extend(f'- **{key.capitalize()}:** {markdown(f[key])}' for key in FIELDS
                         if key not in ('id', 'result', 'description'))
            lines.append('')
        return '\n'.join(lines)
    width = max(32, min(120, shutil.get_terminal_size((88, 24)).columns))
    lines = [title, '']
    lines.extend(textwrap.wrap(summary, width))
    lines.extend(['Control coverage: ' + score, ''])
    for f in data['findings']:
        f = {k: clean(v) for k, v in f.items()}
        heading = f"[{f['result']}] {f['id']}  {f['risk']}  {f['description']}"
        lines.extend(textwrap.wrap(heading, width, subsequent_indent='  '))
        for label, key in (('Observed', 'observed'), ('Expected', 'expected'),
                           ('Evidence', 'verification'), ('Action', 'remediation'), ('Limits', 'limitations')):
            content = f"  {label}: {f[key]}"
            lines.extend(textwrap.wrap(content, width, subsequent_indent='    ') or [''])
        lines.append('')
    lines.extend(textwrap.wrap(note, width))
    return '\n'.join(lines)


def main():
    if sys.argv[1] == 'finding':
        values = sys.argv[2:]
        if len(values) != len(FIELDS):
            raise SystemExit('finding requires ten fields')
        record = dict(zip(FIELDS, values))
        if record['risk'] not in WEIGHTS or record['result'] not in {
                'PASS', 'FAIL', 'WARN', 'SKIP', 'UNSUPPORTED', 'UNKNOWN'}:
            raise SystemExit('invalid finding status/risk')
        print(json.dumps(record))
    elif sys.argv[1] == 'render':
        print(render(load(sys.argv[2]), sys.argv[3]))
    elif sys.argv[1] == 'exit':
        findings = load(sys.argv[2])['findings']
        raise SystemExit(2 if any(f['result'] == 'FAIL' for f in findings) else
                         3 if any(f['result'] in {'UNKNOWN', 'WARN', 'SKIP', 'UNSUPPORTED'} for f in findings) else 0)
    elif sys.argv[1] == 'compare':
        before, after = load(sys.argv[2]), load(sys.argv[3])
        old = {f['id']: f for f in before['findings']}
        print(json.dumps({'before_score': before['score'], 'after_score': after['score'],
                          'changes': [{'id': f['id'], 'before': old.get(f['id'], {}).get('result'),
                                       'after': f['result']} for f in after['findings']
                                      if old.get(f['id'], {}).get('result') != f['result']]}, indent=2))
    else:
        raise SystemExit('unknown report operation')


if __name__ == '__main__':
    main()
