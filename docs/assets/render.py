#!/usr/bin/env python3
"""Render the published synthetic PTY captures using a distribution-managed free font."""
import argparse
import json
from pathlib import Path
import re
import textwrap
from PIL import Image, ImageDraw, ImageFont

parser = argparse.ArgumentParser()
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--font', default='/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf')
args = parser.parse_args()
source = Path(__file__).resolve().parent
records = json.loads((source / 'captures.json').read_text())['captures']
args.output.mkdir(parents=True, exist_ok=True)
font, small = (ImageFont.truetype(args.font, size) for size in (18, 14))
for name, record in records.items():
    if not re.fullmatch(r'[a-z]+', name):
        raise ValueError('invalid capture name')
    clean = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', record['output']).replace('\r', '')
    lines = []
    for line in clean.splitlines():
        lines.extend(textwrap.wrap(line, 100, replace_whitespace=False, drop_whitespace=False) or [''])
    truncated = len(lines) > 32
    lines = lines[:32]
    width, height = 1280, 104 + len(lines) * 25
    canvas = Image.new('RGB', (width, height), '#0e1825')
    draw = ImageDraw.Draw(canvas)
    draw.rounded_rectangle((0, 0, width - 1, height - 1), radius=14, outline='#2d4357', width=2)
    draw.text((25, 18), 'VPSFortify | Ubuntu 24.04 disposable guest | ' + name, fill='#67d5b5', font=small)
    for n, line in enumerate(lines):
        draw.text((25, 56 + n * 25), line, fill='#e1e8ee', font=font)
    footer = 'Actual PTY capture' + (' | first 32 lines; full output in captures.json' if truncated else '')
    draw.text((25, height - 30), footer, fill='#8ba1b7', font=small)
    canvas.save(args.output / (name + '.png'), optimize=True)
