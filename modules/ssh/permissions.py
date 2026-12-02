#!/usr/bin/env python3
import os
from pathlib import Path
import stat
import sys

home, key, uid = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
for path in [*home.parents, home, key.parent, key]:
    s = path.lstat()
    if stat.S_ISLNK(s.st_mode) or s.st_uid not in (0, uid) or s.st_mode & 0o022:
        raise SystemExit(f'Unsafe administrative SSH path: {path}')
if key.stat().st_mode & 0o077:
    raise SystemExit('Administrative authorized_keys must be 0600 or stricter')
