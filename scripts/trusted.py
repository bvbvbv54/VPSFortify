#!/usr/bin/env python3
"""Reject code trees writable by non-root or containing links/special files."""
import os
from pathlib import Path
import stat
import sys

root = Path(sys.argv[1])
for path in [*root.parents, root, *root.rglob('*')]:
    s = path.lstat()
    if s.st_uid != 0 or s.st_mode & 0o022 or stat.S_ISLNK(s.st_mode):
        raise SystemExit(f'Untrusted installation path: {path}')
    if not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)):
        raise SystemExit(f'Unexpected installation entry: {path}')
