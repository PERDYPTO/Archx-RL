"""Native CLI/artifact smoke: capture and validate, never print host values."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

probe = sys.argv[1]
expected = sys.argv[2]
with tempfile.TemporaryDirectory(prefix='archx-native-product-') as tmp:
    env = dict(os.environ, XDG_DATA_HOME=tmp, LOCALAPPDATA=tmp)
    def run(command):
        result = subprocess.run([probe, command, '--pepper', 'synthetic-pepper'], env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        if result.returncode:
            raise RuntimeError('native CLI failed')
        return json.loads(result.stdout)
    capabilities = run('collect')
    assert capabilities['platform'] == expected
    assert all(set(item) == {'name', 'weight', 'readable'} for item in capabilities['signals'])
    first, second = run('identify'), run('identify')
    assert first == second and len(first['device_hash']) == 64
print('native CLI and relocated artifact passed; no host identifiers logged')
