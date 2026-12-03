#!/usr/bin/env python3
"""Same-identity cleanup of a fixed job cache. Never accepts an arbitrary path."""
import os
from pathlib import Path
import re
import shutil
import stat
import sys


def main():
    if len(sys.argv) != 2 or not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', sys.argv[1]):
        raise ValueError('invalid job identifier')
    root = Path('/var/cache/vpsfortify-job-' + sys.argv[1])
    s = root.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o077:
        raise ValueError('unsafe assigned cache')
    if not shutil.rmtree.avoids_symlink_attacks:
        raise ValueError('safe directory cleanup unavailable')
    for child in root.iterdir():
        if child.is_symlink() or not child.is_dir():
            child.unlink()
        else:
            shutil.rmtree(child)


if __name__ == '__main__':
    main()
