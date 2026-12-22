"""Operator-only correction for a confirmed sshd preflight refusal.
No network rule/key changes except those already approved in the pinned script.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

p = Path('/root/work46.py')
expected = 'be31bb750c2bf06858cf500b46dc3c4f7ff576d0c80f375a9f4f5f6076d3dd1a'
assert os.geteuid() == 0, 'ROOT_REQUIRED'
s = p.lstat()
assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022, 'UNSAFE_SCRIPT'
assert hashlib.sha256(p.read_bytes()).hexdigest() == expected, 'SCRIPT_DIFFERS_DO_NOT_RUN'
ips = subprocess.check_output(['ip', '-4', '-o', 'address', 'show']).decode()
assert ' 80.66.72.65/' in ips, 'WRONG_VPS'

r = subprocess.run(['/usr/sbin/sshd', '-t'], capture_output=True)
if r.returncode:
    error = r.stderr.decode().strip()
    if error != 'Missing privilege separation directory: /run/sshd':
        print('WORK46_STOP_SSHD_PREFLIGHT', error)
        sys.exit(1)
    runtime = Path('/run/sshd')
    root = Path('/run').lstat()
    assert stat.S_ISDIR(root.st_mode) and root.st_uid == 0 and not root.st_mode & 0o022, 'UNSAFE_RUN'
    assert not runtime.exists() and not runtime.is_symlink(), 'RUNTIME_REVIEW'
    runtime.mkdir(mode=0o755)
    runtime.chmod(0o755)
    subprocess.run(['/usr/sbin/sshd', '-t'], check=True)
    print('WORK46_SSHD_RUNTIME_CREATED')

sys.exit(subprocess.run(['/usr/bin/python3', str(p)]).returncode)
