"""Synthetic native persistence checks; captured identifiers are never printed."""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

exe, platform = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix='archx-private-fallback-') as directory:
    root = Path(directory)
    env = dict(os.environ, XDG_DATA_HOME=directory, LOCALAPPDATA=directory)
    def run():
        return subprocess.run([exe], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    peers, values, failures = [], [], []
    try:
        for _ in range(12):
            peers.append(subprocess.Popen([exe], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        for proc in peers:
            stdout, stderr = proc.communicate(timeout=30)
            if proc.returncode != 0:
                # Only fixed numeric fixture stages may leave the harness;
                # arbitrary stderr could contain sensitive paths or values.
                categories = re.findall(rb'fallback-stage=([0-9]{1,3})\b', stderr)
                failures.extend('fallback-stage=' + value.decode('ascii') for value in categories)
                if not categories: failures.append('unspecified')
            else:
                values.append(stdout.strip())
    finally:
        for proc in peers:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)
    if failures:
        raise RuntimeError('parallel fallback creation failed: ' + ', '.join(sorted(set(failures))))
    assert len(set(values)) == 1 and len(values[0]) == 64
    storage = root / 'archx'
    file = storage / 'device_id'
    assert file.read_bytes() == values[0]
    assert run().stdout.strip() == values[0]
    # A malformed or empty prior file must not be regenerated silently.
    for invalid in (b'', b'malformed', b'Z' * 64):
        file.write_bytes(invalid)
        assert run().returncode != 0
        assert file.read_bytes() == invalid
    file.write_bytes(values[0])
    # A second hard link makes the file unsuitable for private storage.
    alias = root / 'alias'
    os.link(file, alias)
    assert run().returncode != 0
    alias.unlink()
    if platform != 'windows':
        file.chmod(0o644)
        assert run().returncode != 0
        file.chmod(0o600)
        if sys.platform == 'darwin':
            for path in (file, storage, storage / 'lock'):
                subprocess.run(['chmod', '+a', 'everyone allow read', str(path)], check=True)
                assert run().returncode != 0
                subprocess.run(['chmod', '-N', str(path)], check=True)
            if os.environ.get('ARCHX_TEST_PRIVILEGED_OWNERSHIP') == '1':
                for path in (file, storage, storage / 'lock'):
                    try:
                        subprocess.run(['sudo', '-n', 'chown', '65534', str(path)], check=True, capture_output=True)
                        assert run().returncode != 0
                    finally:
                        subprocess.run(['sudo', '-n', 'chown', str(os.getuid()), str(path)], check=True, capture_output=True)
        storage.chmod(0o750)
        assert run().returncode != 0
        storage.chmod(0o700)
        lock = storage / 'lock'
        lock.unlink()
        os.symlink('/dev/null', lock)
        assert run().returncode != 0
        lock.unlink()
        # A fresh private lock can be created after the explicit removal.
        assert run().returncode == 0
        file.unlink()
        os.symlink('/dev/null', file)
        assert run().returncode != 0
        file.unlink()
    else:
        # A protected descriptor must reject granting Everyone additional read.
        subprocess.run(['icacls', str(file), '/grant', '*S-1-1-0:R'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        assert run().returncode != 0
        file.unlink()
    # A fresh new ID is created only after explicit file deletion.
    fresh = run()
    assert fresh.returncode == 0 and len(fresh.stdout.strip()) == 64
    if platform != 'windows':
        home = root / 'synthetic-home'
        home.mkdir(mode=0o700)
        home_env = dict(env, HOME=str(home))
        home_env.pop('XDG_DATA_HOME', None)
        fallback = subprocess.run([exe], env=home_env, capture_output=True, timeout=30)
        assert fallback.returncode == 0 and (home / '.archx' / 'device_id').is_file()
    # Redirecting the final application directory must not redirect storage.
    other = root / 'other'
    other.mkdir()
    (other / 'target').mkdir()
    alias_dir = other / 'archx'
    if platform == 'windows':
        subprocess.run(['cmd', '/c', 'mklink', '/J', str(alias_dir), str(other / 'target')],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    else:
        alias_dir.symlink_to(other / 'target', target_is_directory=True)
    alternate = dict(env, XDG_DATA_HOME=str(other), LOCALAPPDATA=str(other))
    assert subprocess.run([exe], env=alternate, capture_output=True, timeout=30).returncode != 0
    assert list((other / 'target').iterdir()) == []
    if platform == 'windows': os.rmdir(alias_dir)
    else: alias_dir.unlink()
print('private fallback: concurrent creation, malformed input, permissions and links passed')
