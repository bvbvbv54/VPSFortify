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
font = ImageFont.truetype(args.font, 18)
cell = font.getlength('M')
for name, record in records.items():
    if not re.fullmatch(r'[a-z]+', name):
        raise ValueError('invalid capture name')
    clean = record['output'].replace('\r\n', '\n')
    if '\x1b' in clean:
        raise ValueError('capture must use plain terminal output')
    original = clean.splitlines()
    start = record.get('viewport_start', 0)
    end = start + record.get('viewport_lines', len(original))
    lines = []
    for line in original[start:end]:
        lines.extend(textwrap.wrap(line, 100, replace_whitespace=False, drop_whitespace=False) or [''])
    width, height = int(cell * 100) + 48, 48 + len(lines) * 25
    canvas = Image.new('RGB', (width, height), '#101820')
    draw = ImageDraw.Draw(canvas)
    for n, line in enumerate(lines):
        draw.text((24, 24 + n * 25), line, fill='#dce3e9', font=font)
    canvas.save(args.output / (name + '.png'), optimize=True)
