"""Isolated conformance; Linux children race on a fresh private fake store."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

executable, os_name = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix='archx-adapter-') as directory:
    env = os.environ.copy()
    env['XDG_DATA_HOME'] = directory
    env['HOME'] = directory
    processes = [subprocess.Popen([executable], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
                 for _ in range(12 if os_name == 'linux' else 1)]
    for process in processes:
        stdout, stderr = process.communicate(timeout=30)
        if process.returncode:
            raise SystemExit(f'adapter conformance failed: {stdout} {stderr}')
    paths = list(Path(directory).rglob('*'))
    if os_name == 'linux':
        data = Path(directory, 'archx', 'device_id').read_bytes()
        assert len(data) == 64 and all(c in b'0123456789abcdef' for c in data)
        assert sorted(p.relative_to(directory).as_posix() for p in paths) == ['archx', 'archx/device_id']
    else:
        assert not paths, 'limited adapter must not persist an identifier'
print('isolated adapter conformance passed')
