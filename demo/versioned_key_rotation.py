"""Experimental, explicit version IDs for offline empty-store key rotation.

Stop and drain every worker, including older binaries, before adoption or a
key change; keep them stopped until all hosts have the new version. This does
not re-key active pseudonyms, provide online rotation, or fence old binaries.
"""
import hmac
import re

from frozen_backup import _validate
from replay import REPLAY_MARKER
from sqlite_engine import KEY_VERSION_MARKER, SQLiteEngine, persistent_checks

_VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z', re.ASCII)
_VERSION_FIELD = KEY_VERSION_MARKER


def _version(value):
    if type(value) is not str or not _VERSION.fullmatch(value):
        raise ValueError('Invalid pseudonym key version')
    return value


def _checks(secret, settings, version):
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError('Persistent secret must be at least 32 bytes')
    return {**persistent_checks(secret, settings), _VERSION_FIELD: _version(version)}


class VersionedSQLiteEngine(SQLiteEngine):
    """Explicit key version bound to the persistent check on every writer.

    New databases are initialized with this version. Existing unversioned
    databases must be explicitly adopted before constructing this engine.
    """
    def __init__(self, db_path, settings, secret, *, key_version, **kwargs):
        self.key_version = _version(key_version)
        super().__init__(db_path, settings, secret, **kwargs)

    def _current_persistent_checks(self):
        return _checks(self.secret, self.settings, self.key_version)


def adopt_version(engine, version):
    """Record the initial version without changing any quota or replay rows.

    All old processes MUST be stopped. Existing rows remain under the same
    secret, not transformed; a mismatch or unexpected schema fails closed.
    """
    if type(engine) is not SQLiteEngine:
        raise ValueError('An unversioned SQLiteEngine is required')
    version = _version(version)
    con = engine.connect()
    try:
        engine._begin_writer(con)
        _validate(con, engine._persistent_checks)
        con.execute('INSERT INTO meta(name,value) VALUES(?,?)', (_VERSION_FIELD, version))
        from policy_migration import _advance_epoch
        _advance_epoch(con, engine._policy_epoch)
        _validate(con, _checks(engine.secret, engine.settings, version))
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


def rotate_empty_version(engine, new_version, new_secret):
    """Atomically change version and secret without discarding any rows.

    Refuse all quota/history/replay rows, even expired ones. Run documented
    cleanup after their natural expiry; any missed state aborts rotation.
    Restart with the selected ID and secret. A rollback to the old ID/secret
    is the same operation, after the new-key state has also expired and been
    cleaned. Never restore an old database as rollback.
    """
    if type(engine) is not VersionedSQLiteEngine:
        raise ValueError('VersionedSQLiteEngine required')
    next_checks = _checks(new_secret, engine.settings, new_version)
    if new_version == engine.key_version or hmac.compare_digest(engine.secret, new_secret):
        raise ValueError('New key and version must both differ')
    con = engine.connect()
    try:
        engine._begin_writer(con)
        _validate(con, engine._persistent_checks)
        tables = ['windows', 'observations', 'signals']
        if con.execute('SELECT 1 FROM meta WHERE name=?', (REPLAY_MARKER,)).fetchone():
            tables.append('replay_challenges_v1')
        if any(con.execute('SELECT 1 FROM ' + table + ' LIMIT 1').fetchone() for table in tables):
            raise ValueError('Key rotation requires an entirely empty store')
        for name in ('key_check', _VERSION_FIELD):
            if con.execute('UPDATE meta SET value=? WHERE name=?', (next_checks[name], name)).rowcount != 1:
                raise ValueError('Version metadata missing')
        from policy_migration import _advance_epoch
        _advance_epoch(con, engine._policy_epoch)
        _validate(con, next_checks)
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()
