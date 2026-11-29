"""Exercise a failing entropy provider against a disposable private store."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory(prefix='archx-entropy-fault-') as directory:
    env = dict(os.environ, XDG_DATA_HOME=directory, LOCALAPPDATA=directory)
    subprocess.run([sys.argv[1]], env=env, check=True, capture_output=True, timeout=30)
    assert not (Path(directory) / 'archx' / 'device_id').exists()
print('private fallback entropy failure leaves no ID')
