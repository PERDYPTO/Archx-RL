"""Exercise bounded lock-open retry with isolated synthetic directories."""
import os
import subprocess
import sys
import tempfile

for scenario in ('transient-enoent', 'transient-eintr', 'persistent-enoent', 'permission'):
    with tempfile.TemporaryDirectory(prefix='archx-lock-retry-') as directory:
        env = dict(os.environ, XDG_DATA_HOME=directory)
        subprocess.run([sys.argv[1], scenario], env=env, check=True, timeout=30)
