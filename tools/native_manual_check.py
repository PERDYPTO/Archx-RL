"""Opt-in physical-host check for an extracted research native artifact.

Runs as the logged-in ordinary user; never use sudo/administrator. Real device
properties are accessed transiently by the collector. Subprocess output is
captured and not forwarded: it can contain identifiers, paths or errors.
"""
import argparse
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


class CheckFailure(Exception):
    """Fixed, non-sensitive failure stage only; never expose underlying errors."""


def target_info():
    os_name = platform.system()
    machine = platform.machine().lower()
    if os_name == 'Windows':
        details = sys.getwindowsversion()
        if machine not in ('amd64', 'x86_64') or details.product_type != 1 or details.build < 22000:
            raise ValueError('Only Windows 11 x64 workstation is in this check')
        return 'windows', 'windows-11-x64', str(details.build)
    if os_name == 'Darwin':
        version = platform.mac_ver()[0]
        if os.geteuid() == 0 or machine not in ('arm64', 'x86_64') or not version.startswith('15.'):
            raise ValueError('Only non-root macOS 15 ARM64/Intel is in this check')
        if not all(part.isdigit() for part in version.split('.')):
            raise ValueError('Unexpected OS version')
        return 'macos', 'macos-15-' + machine, version
    raise ValueError('Unsupported host')


def artifact_paths(root, os_name):
    root = Path(root).resolve(strict=True)
    package = root / 'build' / 'native-relocated'
    bindings = root / 'bindings'
    if os_name == 'windows':
        probe, library, fixture = (package / 'bin' / 'archx-probe.exe',
                                   package / 'bin' / 'archx.dll',
                                   package / 'fixtures' / 'archx_private_fallback.exe')
    else:
        probe, library, fixture = (package / 'bin' / 'archx-probe',
                                   package / 'lib' / 'libarchx.dylib',
                                   package / 'fixtures' / 'archx_private_fallback')
    required = (probe, library, fixture, bindings / 'python' / 'archx_native' / '__init__.py',
                bindings / 'node' / 'index.js', bindings / 'node' / 'node_modules' / 'koffi' / 'package.json')
    if any(not path.is_file() for path in required):
        raise ValueError('Incomplete artifact or Node dependencies')
    return root, probe, library, fixture


def check_stage(stage, command, env, *, timeout=120):
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False)
        if result.returncode != 0:
            raise RuntimeError('Stage failed')
        return result.stdout
    except Exception:
        raise CheckFailure(stage) from None


def run(root, os_name):
    try:
        root, probe, library, fixture = artifact_paths(root, os_name)
    except Exception:
        raise CheckFailure('artifact-layout') from None
    if os_name == 'macos':
        # GitHub artifact archives do not preserve Unix executable bits.
        try:
            for executable in (probe, fixture):
                executable.chmod(executable.stat().st_mode | 0o100)
        except OSError:
            raise CheckFailure('executable-permission') from None
    node = shutil.which('node')
    if not node:
        raise CheckFailure('node-runtime')
    env = dict(os.environ, ARCHX_BINDINGS_ROOT=str(root), ARCHX_NATIVE_LIB=str(library),
               ARCHX_NATIVE_OS=os_name)
    # This manual check never requests sudo or changes file ownership.
    env.pop('ARCHX_TEST_PRIVILEGED_OWNERSHIP', None)
    with tempfile.TemporaryDirectory(prefix='archx-manual-standard-') as tmp:
        env.update(LOCALAPPDATA=tmp, XDG_DATA_HOME=tmp)
        if os_name == 'windows':
            result = check_stage('standard-user', [str(fixture), '--require-standard-user'], env)
            if len(result.strip()) != 64:
                raise CheckFailure('standard-user')
        test_dir = ROOT / 'tests' / 'platform'
        check_stage('fallback', [sys.executable, str(test_dir / 'test_private_fallback.py'), str(fixture),
                                 'windows' if os_name == 'windows' else 'posix'], env)
        check_stage('cli', [sys.executable, str(test_dir / 'test_native_product.py'), str(probe), os_name], env)
        check_stage('python-binding', [sys.executable, str(test_dir / 'test_native_binding.py')], env)
        check_stage('node-binding', [node, str(test_dir / 'test_native_binding.cjs')], env)


def main():
    parser = argparse.ArgumentParser(description='Private, ordinary-user native research checks')
    parser.add_argument('--artifact', required=True, help='directory containing the extracted Actions artifact')
    parser.add_argument('--acknowledge-device-collection', action='store_true',
                        help='acknowledge transient native device-signal collection')
    args = parser.parse_args()
    if not args.acknowledge_device_collection:
        print('Device-collection acknowledgment required.', file=sys.stderr)
        return 2
    try:
        try:
            os_name, target, version = target_info()
        except Exception:
            raise CheckFailure('target') from None
        run(args.artifact, os_name)
    except CheckFailure as exc:
        # CheckFailure is created only with fixed stage names in this module.
        allowed = {'target', 'artifact-layout', 'executable-permission', 'node-runtime',
                   'standard-user', 'fallback', 'cli', 'python-binding', 'node-binding'}
        stage = exc.args[0] if exc.args and exc.args[0] in allowed else 'unknown'
        print('Native manual check failed at stage: ' + stage, file=sys.stderr)
        return 1
    except Exception:
        # Never print captured subprocess output, exception text, paths or IDs.
        print('Native manual check failed; details withheld.', file=sys.stderr)
        return 1
    print('Native manual check passed.')
    print('Target: ' + target)
    print('OS version/build: ' + version)
    print('Checks: ordinary user, private fallback, relocated CLI, Python and Node bindings')
    print('No raw or derived device identifiers were printed.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
