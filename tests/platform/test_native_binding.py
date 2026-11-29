"""Native product ABI through Python; no real host data is logged."""
import os
from pathlib import Path
import sys
import tempfile

root = Path(os.environ.get('ARCHX_BINDINGS_ROOT', str(Path(__file__).resolve().parents[2])))
sys.path.insert(0, str(root / 'bindings/python'))
from archx_native import Core

if os.environ['ARCHX_NATIVE_OS'] == 'macos':
    assert os.geteuid() != 0, 'macOS native test requires a non-root process'

config = {'app_id':'synthetic-native-bindings', 'pepper':'synthetic-pepper',
          'rate_limit': {'capacity':1, 'refill_per_sec':0},
          'match': {'mode':'threshold', 'min_matches':1, 'signals':{'ip':'required'}}}
with tempfile.TemporaryDirectory(prefix='archx-native-binding-') as tmp:
    os.environ['LOCALAPPDATA'] = tmp
    os.environ['XDG_DATA_HOME'] = tmp
    with Core(os.environ['ARCHX_NATIVE_LIB'], config) as core:
        collection = core.collect()
        capability = core.capabilities()
        assert collection['platform'] == os.environ['ARCHX_NATIVE_OS']
        assert capability['platform'] == os.environ['ARCHX_NATIVE_OS']
        assert capability['signals']['machine_id']['status'] == 'unsupported'
        assert len(core.identify()['device_hash']) == 64
        profile = core.profile('192.0.2.17')
        assert core.compare(profile, profile)['result'] == 'match'
        assert core.check('synthetic')['decision'] == 'allow'
        assert core.check('synthetic')['decision'] == 'rate_limited'
        core.reset('synthetic')
        assert core.check('synthetic')['decision'] == 'allow'
print('native Python binding and ABI exercised; no host identifiers logged')
