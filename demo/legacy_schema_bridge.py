"""Experimental offline active-state schema-2 compatibility bridge.

This does NOT migrate historical pre-hashed client signals to the current raw
signal protocol. It runs only an explicitly separate legacy client interface
and HMAC domain. Operators must stop and drain all old workers during each
transition: historical code does not recheck metadata in each transaction.
Never expose this as a production service or use it as a backup protocol.
"""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3

from empty_schema_migration import _HISTORICAL_FIELDS
from engine import policy
from frozen_backup import _open_private, _parent, _validate, _validate_numeric_rows
from signal_validation import SIGNALS
from sqlite_engine import EXPECTED_SCHEMA, POLICY_EPOCH_MARKER, SQLiteEngine, persistent_checks, policy_epoch

_LEGACY_VALUE = re.compile(r'[0-9a-f]{64}\Z', re.ASCII)
_BRIDGE_SCHEMA = '3-legacy-v1'


def _checks(secret, settings):
    if (not isinstance(secret, bytes) or len(secret) < 32 or
            not isinstance(settings, dict) or set(settings) != _HISTORICAL_FIELDS):
        raise ValueError('Historical canonical policy and secret are required')
    try:
        normalized = policy(settings['name'], {k: v for k, v in settings.items() if k != 'name'})
    except (TypeError, ValueError, KeyError):
        raise ValueError('Invalid historical policy') from None
    if normalized != settings:
        raise ValueError('Historical canonical policy required')
    current = persistent_checks(secret, settings)
    historical = dict(current)
    historical['schema'] = '2'
    historical['policy_check'] = hashlib.sha256(json.dumps(
        settings, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    bridge = dict(current)
    bridge['schema'] = _BRIDGE_SCHEMA
    return historical, bridge


def transition(path, secret, settings, *, to_bridge):
    """Transition schema 2 <-> legacy bridge without transforming any rows.

    All old and new processes must be stopped throughout the transition and
    subsequent switch. Only the historical exact schema and metadata are
    accepted: no replay tables or unknown extensions. Existing state stays in
    the historical HMAC domain. This cannot upgrade clients to raw signals.
    """
    if type(to_bridge) is not bool:
        raise ValueError('Explicit transition direction required')
    historical, bridge = _checks(secret, settings)
    before, after = (historical, bridge) if to_bridge else (bridge, historical)
    path = _parent(path)
    fd = _open_private(path, os.O_RDWR)
    os.close(fd)
    con = sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=5, isolation_level=None)
    try:
        con.execute('PRAGMA foreign_keys=ON')
        con.execute('BEGIN IMMEDIATE')
        objects = {name: (kind, sql) for kind, name, sql in con.execute(
            'SELECT type,name,sql FROM sqlite_master WHERE sql IS NOT NULL')}
        expected = {name: ('table' if sql.startswith('CREATE TABLE ') else 'index', sql)
                    for name, sql in EXPECTED_SCHEMA.items()}
        metadata = dict(con.execute('SELECT name,value FROM meta'))
        old_epoch = policy_epoch(con)
        metadata.pop(POLICY_EPOCH_MARKER, None)
        if objects != expected or metadata != before:
            raise ValueError('Schema, secret or policy mismatch')
        if (con.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or
                con.execute('PRAGMA foreign_key_check').fetchone() is not None):
            raise ValueError('Database integrity check failed')
        _validate_numeric_rows(con, has_replay=False)
        for name in ('schema', 'policy_check'):
            if con.execute('UPDATE meta SET value=? WHERE name=?', (after[name], name)).rowcount != 1:
                raise ValueError('Required metadata missing')
        from policy_migration import _advance_epoch
        _advance_epoch(con, old_epoch)
        con.commit()
    except BaseException:
        con.rollback()
        raise
    finally:
        con.close()


class LegacyBridgeEngine(SQLiteEngine):
    """Current SQLite operation logic behind a frozen historical input scheme.

    Only open an already-transitioned, private database. It cannot initialize
    a new store and intentionally rejects the modern raw-signal protocol. Avoid
    adding replay/other schemas if a rollback to historical code is needed.
    """
    def __init__(self, db_path, settings, secret, **kwargs):
        path = _parent(db_path)
        fd = _open_private(path, os.O_RDWR)
        os.close(fd)
        super().__init__(path, settings, secret, **kwargs)

    def _current_persistent_checks(self):
        return _checks(self.secret, self.settings)[1]

    def _initialize(self, created):
        if created:
            raise ValueError('Bridge cannot initialize a new database')
        con = self.connect()
        try:
            con.execute('BEGIN')
            _validate(con, self._persistent_checks)
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()
        return super()._initialize(created)

    def token(self, name, value):
        return hmac.new(self.secret, (name + '\0' + value).encode(), hashlib.sha256).hexdigest()

    def prepare(self, raw, peer):
        now = self._state_time()
        ip = ipaddress.ip_address(peer)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not isinstance(raw, dict) or set(raw) - {'account', 'signals', 'timezone', 'timestamp'}:
            raise ValueError('Invalid legacy request')
        account = raw.get('account')
        if not isinstance(account, str) or not 1 <= len(account) <= 128 or any(ord(c) < 32 for c in account):
            raise ValueError('Invalid legacy request')
        signals = raw.get('signals')
        if not isinstance(signals, dict) or len(signals) > len(SIGNALS):
            raise ValueError('Invalid legacy request')
        selected = set(self.settings['required'] + self.settings['conditional'])
        if set(signals) - selected or any(type(v) is not str or not _LEGACY_VALUE.fullmatch(v)
                                         for v in signals.values()):
            raise ValueError('Invalid legacy request')
        missing = [name for name in self.settings['required'] if name not in signals]
        zone, clock_status = self.timezone_status(ip, raw.get('timezone'), raw.get('timestamp'), now)
        tokens = {name: self.token(name, value) for name, value in signals.items()}
        tokens['ip'] = self.ip_key(ip)
        return now, tokens, missing, zone, clock_status
