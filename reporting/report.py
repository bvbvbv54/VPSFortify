#!/usr/bin/env python3
"""Structured findings and escaped reports. Python standard library only."""
import argparse
import datetime as dt
import html
import json
import sys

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
                weights=WEIGHTS, findings=findings)


def render(data, fmt):
    if fmt == 'json':
        return json.dumps(data, indent=2, ensure_ascii=True)
    title = f"VPSFortify — verified control coverage: {data['score']}/100"
    note = ('Unknown, skipped and warning controls earn no points. Unsupported controls '
            'are excluded from the denominator. This report does not establish system trust '
            'or prove freedom from compromise. Critical failures always require review.')
    if fmt == 'html':
        rows = []
        for f in data['findings']:
            rows.append('<tr>' + ''.join('<td>' + html.escape(str(f[k])) + '</td>' for k in FIELDS) + '</tr>')
        return ('<!doctype html><html lang="en"><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width"><title>VPSFortify report</title>'
                '<style>body{font:16px system-ui;margin:2rem;color:#18202b}table{border-collapse:collapse}'
                'td,th{padding:.6rem;border:1px solid #bbb;vertical-align:top}th{background:#eef2f6}</style>'
                f'<h1>{html.escape(title)}</h1><p>{note}</p><table><thead><tr>' +
                ''.join('<th>' + k + '</th>' for k in FIELDS) + '</tr></thead><tbody>' +
                ''.join(rows) + '</tbody></table></html>')
    def clean(value):
        return ''.join(c if c.isprintable() or c in '\n\t' else f'\\x{ord(c):02x}' for c in str(value))
    lines = [title, '', note, '']
    for f in data['findings']:
        f = {k: clean(v) for k, v in f.items()}
        lines.extend([f"[{f['result']}] {f['id']} ({f['risk']}): {f['description']}",
                      f"  Expected: {f['expected']}; observed: {f['observed']}",
                      f"  Verification: {f['verification']}",
                      f"  Remediation: {f['remediation']}", f"  Limitations: {f['limitations']}", ''])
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
                         3 if any(f['result'] in {'UNKNOWN', 'WARN', 'UNSUPPORTED'} for f in findings) else 0)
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
