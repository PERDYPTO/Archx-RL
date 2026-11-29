"""Single-host offline backup and conservative stale-restore quarantine.

This component requires the operator to stop and drain every writer before
restoration and keep them stopped throughout a full continuous quarantine.
It is not a distributed fence, a production release, or a defense against an
untrusted operator, clock, process, filesystem, or previously unknown policy.
"""
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import sqlite3
import tempfile
import time

from frozen_backup import _hash_file, _open_private, _parent, _refuse_sidecars, _sync_dir, _validate
from policy_migration import _validated
from replay import REPLAY_MARKER
from sqlite_engine import SQLiteEngine, persistent_checks
from sqlite_snapshot import snapshot

_DOMAIN = b'archx-quarantine-backup-v1\0'


def _tag(secret, digest):
    return hmac.new(secret, _DOMAIN + bytes.fromhex(digest), hashlib.sha256).hexdigest()


def _manifest(path, secret, digest):
    fd = _open_private(path)
    try:
        raw = os.read(fd, 1025)
    finally:
        os.close(fd)
    try:
        value = json.loads(raw)
        if (len(raw) > 1024 or type(value) is not dict or set(value) != {'version', 'sha256', 'tag'} or
                type(value['version']) is not int or value['version'] != 1 or
                any(type(value[k]) is not str or len(value[k]) != 64 or
                    any(c not in '0123456789abcdef' for c in value[k]) for k in ('sha256', 'tag')) or
                not hmac.compare_digest(value['sha256'], digest) or
                not hmac.compare_digest(value['tag'], _tag(secret, digest))):
            raise ValueError()
    except (ValueError, TypeError, UnicodeError):
        raise ValueError('Backup authentication failed') from None


def create_backup(engine, backup_path, manifest_path):
    """Create an authenticated snapshot; stop/drain historical writers first.

    The manifest authenticates bytes, not freshness. Failure after publication
    can leave an incomplete pair; never restore without both valid files.
    """
    if not isinstance(engine, SQLiteEngine):
        raise ValueError('SQLiteEngine required')
    database, backup, manifest = map(_parent, (engine.db_path, backup_path, manifest_path))
    if len({database, backup, manifest}) != 3 or os.path.lexists(backup) or os.path.lexists(manifest):
        raise ValueError('Backup and manifest must be distinct new paths')
    _refuse_sidecars(backup)
    checks = persistent_checks(engine.secret, engine.settings)
    if checks != engine._persistent_checks:
        raise ValueError('Persistent metadata changed')
    snapshot(engine, backup)
    _refuse_sidecars(backup)
    source = sqlite3.connect(backup.as_uri() + '?mode=ro&immutable=1', uri=True, isolation_level=None)
    try:
        source.execute('PRAGMA foreign_keys=ON')
        _validate(source, checks)
    finally:
        source.close()
    if persistent_checks(engine.secret, engine.settings) != checks:
        raise ValueError('Persistent metadata changed')
    digest = _hash_file(backup)
    record = json.dumps({'version': 1, 'sha256': digest, 'tag': _tag(engine.secret, digest)},
                        sort_keys=True, separators=(',', ':')).encode('ascii')
    fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as out:
        out.write(record)
        out.flush()
        os.fsync(out.fileno())
    _sync_dir(manifest.parent)


def _wait_full_quarantine(seconds):
    """Wait a complete uninterrupted monotonic interval; failures restart it.

    There is intentionally no caller-provided clock or shortcut. On Linux the
    monotonic clock excludes suspend, which only makes the wait conservative.
    """
    try:
        initial = time.monotonic()
        if type(initial) not in (int, float) or not math.isfinite(initial):
            raise ValueError()
        end = initial + seconds
        if not math.isfinite(end) or end <= initial:
            raise ValueError()
        previous = initial
        while True:
            now = time.monotonic()
            if type(now) not in (int, float) or not math.isfinite(now) or now < previous:
                raise ValueError()
            if now >= end:
                return
            previous = now
            time.sleep(min(end - now, 5))
    except Exception:
        raise ValueError('Quarantine clock unavailable; restart the entire wait') from None


def restore_after_quarantine(backup_path, manifest_path, destination, secret, settings):
    """Restore to a new DB only after all possible prior state has aged out.

    The host MUST stop and drain all old/new writers before invoking this API
    and keep them stopped until the new database is published and selected.
    The secret and canonical settings MUST be the current ones, and time and
    maximum retention/replay lifetimes MUST have been correct while the old
    service ran. This API cannot verify those external assertions. A full wait
    restarts after any process exit, error or interruption; no progress is saved.
    It deliberately clears expired quota, observation and replay rows after the
    wait, because a stale backup cannot reconstruct later writes. Never use this
    if these assumptions or a full outage are unacceptable.
    """
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError('Persistent secret must be at least 32 bytes')
    settings = _validated(settings)
    checks = persistent_checks(secret, settings)
    backup, manifest, destination = map(_parent, (backup_path, manifest_path, destination))
    if len({backup, manifest, destination}) != 3 or os.path.lexists(destination):
        raise ValueError('Restore destination must be a distinct new path')
    _refuse_sidecars(backup)
    _refuse_sidecars(destination)
    digest = _hash_file(backup)
    _manifest(manifest, secret, digest)
    source = sqlite3.connect(backup.as_uri() + '?mode=ro&immutable=1', uri=True, isolation_level=None)
    try:
        source.execute('PRAGMA foreign_keys=ON')
        _validate(source, checks)
    finally:
        source.close()
    # Quota windows and observations expire within configured durations; the
    # public replay constructor caps TTL at 300 seconds. Even if replay was not
    # present in the snapshot, it may have been enabled later before shutdown.
    _wait_full_quarantine(max(settings['window_seconds'], settings['history_seconds'], 300))
    _refuse_sidecars(backup)
    _refuse_sidecars(destination)
    if _hash_file(backup) != digest:
        raise ValueError('Backup changed during quarantine')
    _manifest(manifest, secret, digest)
    fd, temporary = tempfile.mkstemp(prefix='.archx-quarantine-', dir=destination.parent)
    os.close(fd)
    try:
        source = sqlite3.connect(backup.as_uri() + '?mode=ro&immutable=1', uri=True, isolation_level=None)
        try:
            dest = sqlite3.connect(Path(temporary).as_uri() + '?mode=rw', uri=True, isolation_level=None)
            try:
                source.execute('PRAGMA foreign_keys=ON')
                dest.execute('PRAGMA foreign_keys=ON')
                _validate(source, checks)
                source.backup(dest)
                _validate(dest, checks)
                dest.execute('BEGIN IMMEDIATE')
                dest.execute('DELETE FROM signals')
                dest.execute('DELETE FROM observations')
                dest.execute('DELETE FROM windows')
                if dest.execute('SELECT 1 FROM meta WHERE name=?', (REPLAY_MARKER,)).fetchone():
                    dest.execute('DELETE FROM replay_challenges_v1')
                _validate(dest, checks)
                dest.commit()
                if dest.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
                    raise ValueError('Cannot make standalone restored database')
            finally:
                dest.close()
        finally:
            source.close()
        # Reverify after the copy before publishing; the backup is immutable
        # only under the documented trusted-operator/filesystem assumption.
        _refuse_sidecars(backup)
        _refuse_sidecars(destination)
        if _hash_file(backup) != digest:
            raise ValueError('Backup changed during restore')
        _manifest(manifest, secret, digest)
        fd = _open_private(temporary)
        try: os.fsync(fd)
        finally: os.close(fd)
        os.link(temporary, destination, follow_symlinks=False)
        os.unlink(temporary); temporary = None
        _sync_dir(destination.parent)
    finally:
        if temporary is not None:
            for suffix in ('', '-journal', '-wal', '-shm'):
                try: os.unlink(temporary + suffix)
                except FileNotFoundError: pass
