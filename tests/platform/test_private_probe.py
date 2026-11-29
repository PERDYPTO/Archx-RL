"""Run the opt-in native ABI against a disposable fallback, not host signals."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

probe = sys.argv[1]
with tempfile.TemporaryDirectory(prefix='archx-private-probe-') as directory:
    env = dict(os.environ, XDG_DATA_HOME=directory, LOCALAPPDATA=directory)
    def identify():
        result = subprocess.run([probe, 'identify', '--pepper', 'synthetic-pepper'],
                                env=env, check=True, capture_output=True, text=True, timeout=20)
        return json.loads(result.stdout)
    first, second = identify(), identify()
    assert first == second
    assert first['tier'] == 'fallback'
    assert (Path(directory) / 'archx' / 'device_id').is_file()
print('opt-in native ABI fallback passed')
