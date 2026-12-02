"""Experimental offline frozen SQLite backup, restore and single-use resume.

Stop and drain *all* writers, including old versions, for the entire procedure.
The DB, backup, anchor and all their parent paths must be operator-controlled;
rollback or replacement of the independent anchor invalidates the guarantees.
This is not a production recovery service or protection from a hostile owner.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import tempfile
from contextlib import contextmanager

from replay import REPLAY_MARKER, REPLAY_SCHEMA
from sqlite_engine import (BACKUP_FREEZE_MARKER, EXPECTED_SCHEMA, POLICY_EPOCH_MARKER,
                           SQLiteEngine, persistent_checks, policy_epoch)


def _parent(path):
    path = Path(path).absolute()
    parent = path.parent
    if parent.resolve(strict=True) != parent:
        raise ValueError('Directory path must not traverse symlinks')
    st = parent.stat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError('Directory must be private and owned by the service user')
    return path


def _open_private(path, flags=os.O_RDONLY):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or
                st.st_mode & 0o077 or st.st_nlink != 1):
            raise ValueError('Expected a private singly-linked regular file')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _refuse_sidecars(path):
    if any(os.path.lexists(str(path) + suffix) for suffix in ('-journal', '-wal', '-shm')):
        raise ValueError('SQLite sidecars must not accompany a standalone backup or restore destination')


def _hash_file(path):
    fd = _open_private(path)
    try:
        h = hashlib.sha256()
        while True:
            block = os.read(fd, 65536)
            if not block:
                return h.hexdigest()
            h.update(block)
    finally:
        os.close(fd)


def _validate(con, checks, freeze=None):
    objects = {name: (kind, sql) for kind, name, sql in con.execute(
        'SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL')}
    expected = {name: ('table' if sql.startswith('CREATE TABLE ') else 'index', sql)
                for name, sql in EXPECTED_SCHEMA.items()}
    metadata = dict(con.execute('SELECT name,value FROM meta'))
    replay = metadata.pop(REPLAY_MARKER, None)
    if replay is not None:
        if replay != '1':
            raise ValueError('Unrecognized replay metadata')
        expected.update({name: ('table' if sql.startswith('CREATE TABLE ') else 'index',
                                sql.replace(' IF NOT EXISTS', ''))
                         for name, sql in REPLAY_SCHEMA.items()})
    frozen = metadata.pop(BACKUP_FREEZE_MARKER, None)
    # An optional policy epoch is validated as part of the snapshot but is not
    # derivable from settings. It does not make a stale backup fresh.
    policy_epoch(con)
    metadata.pop(POLICY_EPOCH_MARKER, None)
    if frozen != freeze or objects != expected or metadata != checks:
        raise ValueError('Schema, metadata or freeze marker mismatch')
    if (con.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or
            con.execute('PRAGMA foreign_key_check').fetchone() is not None):
        raise ValueError('Database integrity check failed')
    _validate_numeric_rows(con, replay is not None)


def _validate_numeric_rows(con, has_replay):
    # SQLite's flexible typing permits text and infinity in REAL columns and
    # non-positive or non-integer counts, even when the schema is unchanged.
    # Maintenance must not bless such rows or silently reset enforcement.
    # This is an offline scan, not proof of freshness or semantic authenticity.
    finite = 'typeof({0}) IN (\'integer\',\'real\') AND {0} BETWEEN -1.7976931348623157e308 AND 1.7976931348623157e308'
    checks_sql = [
        'SELECT 1 FROM windows WHERE NOT (' + finite.format('start') +
        ") OR typeof(count) != 'integer' OR count <= 0 LIMIT 1",
        'SELECT 1 FROM observations WHERE NOT (' + finite.format('expires') + ') LIMIT 1',
    ]
    if has_replay:
        checks_sql.append('SELECT 1 FROM replay_challenges_v1 WHERE NOT (' +
                          finite.format('expires') + ') LIMIT 1')
    if any(con.execute(query).fetchone() is not None for query in checks_sql):
        raise ValueError('Invalid persistent numeric state')


@contextmanager
def _anchor(path):
    path = _parent(path)
    fd = _open_private(path, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        current = os.stat(path, follow_symlinks=False)
        held = os.fstat(fd)
        if (current.st_dev, current.st_ino, held.st_nlink) != (held.st_dev, held.st_ino, 1):
            raise ValueError('Anchor has been consumed or replaced')
        raw = os.read(fd, 1025)
        value = json.loads(raw)
        if (len(raw) > 1024 or type(value) is not dict or set(value) != {'version', 'freeze', 'sha256'} or
                type(value['version']) is not int or value['version'] != 1 or
                any(type(value[k]) is not str or len(value[k]) != 64 or
                    any(c not in '0123456789abcdef' for c in value[k]) for k in ('freeze', 'sha256'))):
            raise ValueError('Invalid backup anchor')
        yield path, value
    finally:
        os.close(fd)


def _engine_checks(engine):
    # Import lazily: the versioned rotation module also uses _validate here.
    from versioned_key_rotation import VersionedSQLiteEngine
    if type(engine) not in (SQLiteEngine, VersionedSQLiteEngine):
        raise ValueError('Only schema-3 SQLite engines are supported by this experiment')
    checks = engine._current_persistent_checks()
    if checks != engine._persistent_checks:
        raise ValueError('Persistent metadata changed')
    return checks


def _restore_checks(secret, settings, key_version):
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError('Persistent secret must be at least 32 bytes')
    if key_version is None:
        return persistent_checks(secret, settings)
    from versioned_key_rotation import _checks
    return _checks(secret, settings, key_version)


def freeze_and_backup(engine, backup_path, anchor_path):
    """Freeze an offline store and publish a backup plus independent anchor.

    Once the freeze commits, failures leave the database frozen. Errors after
    publication can leave a backup or anchor; inspect them before recovery.
    Do not start any old writers, operate on clones, or roll back the anchor.
    """
    _engine_checks(engine)
    database, backup, anchor = map(_parent, (engine.db_path, backup_path, anchor_path))
    if (len({database, backup, anchor}) != 3 or anchor.parent in (database.parent, backup.parent) or
            os.path.lexists(backup) or os.path.lexists(anchor)):
        raise ValueError('Database and backup must be new paths with a separately controlled anchor directory')
    _refuse_sidecars(backup)
    fd = _open_private(database, os.O_RDWR)
    os.close(fd)
    freeze = secrets.token_hex(32)
    con = engine.connect()
    try:
        engine._begin_writer(con)
        _validate(con, engine._persistent_checks)
        con.execute('INSERT INTO meta(name,value) VALUES(?,?)', (BACKUP_FREEZE_MARKER, freeze))
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()
    # From here failures must not remove the freeze marker.
    fd, temporary = tempfile.mkstemp(prefix='.archx-frozen-', dir=backup.parent)
    os.close(fd)
    lock = source = None
    try:
        lock = engine.connect()
        lock.execute('BEGIN IMMEDIATE')
        _validate(lock, engine._persistent_checks, freeze)
        source = engine.connect()
        dest = sqlite3.connect(Path(temporary).as_uri() + '?mode=rw', uri=True, isolation_level=None)
        try:
            source.backup(dest)
            _validate(dest, engine._persistent_checks, freeze)
            if dest.execute('PRAGMA journal_mode=DELETE').fetchone() != ('delete',):
                raise ValueError('Cannot make standalone backup')
        finally:
            dest.close()
        source.close(); source = None
        fd = _open_private(temporary)
        try: os.fsync(fd)
        finally: os.close(fd)
        digest = _hash_file(temporary)
        _refuse_sidecars(backup)
        os.link(temporary, backup, follow_symlinks=False)
        os.unlink(temporary); temporary = None
        _sync_dir(backup.parent)
        data = json.dumps({'version': 1, 'freeze': freeze, 'sha256': digest},
                          sort_keys=True, separators=(',', ':')).encode('ascii')
        fd = os.open(anchor, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _sync_dir(anchor.parent)
        lock.commit()
    except BaseException:
        if lock is not None: lock.rollback()
        raise
    finally:
        if source is not None: source.close()
        if lock is not None: lock.close()
        if temporary is not None:
            for suffix in ('', '-journal', '-wal', '-shm'):
                try: os.unlink(temporary + suffix)
                except FileNotFoundError: pass


def restore_frozen(backup_path, anchor_path, destination, secret, settings, *, key_version=None):
    """Copy an anchored frozen snapshot to a new path; never overwrite a DB.

    Versioned stores require the exact key version. This is not a stale-backup
    recovery protocol; the separate, non-rollbackable anchor is mandatory.
    """
    checks = _restore_checks(secret, settings, key_version)
    backup, destination = map(_parent, (backup_path, destination))
    if backup == destination or os.path.lexists(destination):
        raise ValueError('Restore destination must be a new path')
    _refuse_sidecars(backup)
    _refuse_sidecars(destination)
    with _anchor(anchor_path) as (anchor, record):
        if anchor in (backup, destination) or _hash_file(backup) != record['sha256']:
            raise ValueError('Backup does not match its anchor')
        fd, temporary = tempfile.mkstemp(prefix='.archx-restore-', dir=destination.parent)
        os.close(fd)
        try:
            # Immutable mode ignores SQLite sidecars; only the file whose
            # bytes were hashed may contribute state to this restore.
            src = sqlite3.connect(backup.as_uri() + '?mode=ro&immutable=1', uri=True, isolation_level=None)
            try:
                dest = sqlite3.connect(Path(temporary).as_uri() + '?mode=rw', uri=True, isolation_level=None)
                try:
                    src.execute('PRAGMA foreign_keys=ON')
                    dest.execute('PRAGMA foreign_keys=ON')
                    _validate(src, checks, record['freeze'])
                    src.backup(dest)
                    _validate(dest, checks, record['freeze'])
                finally:
                    dest.close()
            finally:
                src.close()
            if _hash_file(backup) != record['sha256']:
                raise ValueError('Backup changed while copying')
            fd = _open_private(temporary)
            try: os.fsync(fd)
            finally: os.close(fd)
            _refuse_sidecars(backup)
            _refuse_sidecars(destination)
            os.link(temporary, destination, follow_symlinks=False)
            os.unlink(temporary); temporary = None
            _sync_dir(destination.parent)
        finally:
            if temporary is not None:
                for suffix in ('', '-journal', '-wal', '-shm'):
                    try: os.unlink(temporary + suffix)
                    except FileNotFoundError: pass


def resume_frozen(engine, anchor_path):
    """Consume the independent anchor and resume exactly one frozen DB.

    Anchor removal is durable before the database is unfrozen. An interruption
    may leave a frozen store with no anchor; it never authorizes a stale backup.
    """
    _engine_checks(engine)
    database = _parent(engine.db_path)
    fd = _open_private(database, os.O_RDWR)
    os.close(fd)
    with _anchor(anchor_path) as (anchor, record):
        if anchor == database:
            raise ValueError('Anchor must be separate from database')
        con = engine.connect()
        try:
            con.execute('BEGIN IMMEDIATE')
            _validate(con, engine._persistent_checks, record['freeze'])
            os.unlink(anchor)
            _sync_dir(anchor.parent)
            if con.execute('DELETE FROM meta WHERE name=? AND value=?',
                           (BACKUP_FREEZE_MARKER, record['freeze'])).rowcount != 1:
                raise ValueError('Freeze marker changed')
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()
