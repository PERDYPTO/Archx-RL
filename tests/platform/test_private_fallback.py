"""Synthetic native persistence checks; captured identifiers are never printed."""
import os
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
    peers = [subprocess.Popen([exe], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(12)]
    values = []
    for proc in peers:
        stdout, stderr = proc.communicate(timeout=30)
        if proc.returncode != 0:
            raise RuntimeError('parallel fallback creation failed: ' + stderr.decode(errors='replace'))
        values.append(stdout.strip())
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
        storage.chmod(0o750)
        assert run().returncode != 0
        storage.chmod(0o700)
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
