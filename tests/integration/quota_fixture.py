#!/usr/bin/env python3
"""Enable quotas ONLY inside a marked disposable Ubuntu guest. Never a host setup tool."""
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys

if os.geteuid() != 0 or not Path('/vpsfortify-disposable').is_file():
    raise SystemExit('requires a marked disposable guest as root')
assert any('ID=' + os_id + '\n' in Path('/etc/os-release').read_text() for os_id in ('ubuntu', 'debian'))
ROOT = Path('/usr/share/vpsfortify') if Path('/usr/share/vpsfortify').is_dir() else Path('/usr/local/lib/vpsfortify')
sys.path.insert(0, str(ROOT / 'security'))
from policy import ACCOUNTS


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=120)


run([str(ROOT / 'bin/vpsfortify'), 'security', 'accounts-install'])
policy = Path('/root/quota-negative.json')
policy.write_text(Path('/opt/examples/security-policy.json').read_text())
policy.chmod(0o600)
p = subprocess.run([str(ROOT / 'bin/vpsfortify'), 'security', 'apply', str(policy), '--approve'], capture_output=True)
assert p.returncode != 0 and b'quota' in p.stderr
assert not Path('/etc/systemd/system/vpsfortify-job-public-metadata.service').exists()
if 'ID=ubuntu\n' in Path('/etc/os-release').read_text():
    run(['/usr/bin/apt-get', 'install', '-y', '--no-install-recommends', 'linux-modules-extra-' + os.uname().release])
run(['/usr/sbin/modprobe', 'quota_v2'])
run(['/usr/bin/mount', '-o', 'remount,usrquota', '/'])
run(['/usr/sbin/quotacheck', '-cum', '/'])
run(['/usr/sbin/quotaon', '-u', '/'])
for name in ACCOUNTS.values():
    run(['/usr/sbin/setquota', '-u', name, '0', '8192', '0', '8192', '/'])
# Actual harmless write reaches EDQUOT at 8 MiB despite each individual file being small.
workspace = '/var/lib/vpsfortify-workers/vf-yara-x'
code = '''import errno,os
from pathlib import Path
p=Path("/var/lib/vpsfortify-workers/vf-yara-x")
created=[]
try:
 for n in range(12):
  f=p/("quota-canary-"+str(n));created.append(f)
  try: f.write_bytes(b"x"*1048576)
  except OSError as e:
   assert e.errno==errno.EDQUOT,e
   print("PASS: effective aggregate per-UID disk quota denied small-file growth")
   break
 else: raise AssertionError("quota not enforced")
finally:
 for f in created: f.unlink(missing_ok=True)
'''
run(['/usr/sbin/runuser', '-u', 'vf-yara-x', '--', '/usr/bin/python3', '-I', '-S', '-c', code])
inode_code = 'import errno\nfrom pathlib import Path\np=Path("/var/lib/vpsfortify-workers/vf-yara-x")\ncreated=[]\ntry:\n for n in range(8193):\n  f=p/("inode-canary-"+str(n));created.append(f)\n  try: f.touch(exist_ok=False)\n  except OSError as e:\n   assert e.errno==errno.EDQUOT,e\n   break\n else: raise AssertionError("inode quota not enforced")\nfinally:\n for f in created: f.unlink(missing_ok=True)\n'
run(['/usr/sbin/runuser', '-u', 'vf-yara-x', '--', '/usr/bin/python3', '-I', '-S', '-c', inode_code])
print('PASS: missing quota refused before activation; effective byte and inode limits reached EDQUOT')
