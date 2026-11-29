"""Experimental explicit versioned pseudonym-key rotation on SQLite."""
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from replay import SQLiteReplay, ReplayUnavailable
from signal_validation import synthetic_signal
from sqlite_engine import SQLiteEngine
from versioned_key_rotation import VersionedSQLiteEngine, adopt_version, rotate_empty_version

OLD = b'old-synthetic-key-0123456789-abcdef'
NEW = b'new-synthetic-key-0123456789-abcdef'
PEER = '192.0.2.44'


class VersionedRotationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'state'
        self.now = [1000.0]
        self.settings = policy(override={'max_requests': 1, 'window_seconds': 60, 'history_seconds': 60})
        self.request = {'signals': {'machine_id': synthetic_signal('machine_id', 'versioned')}}

    def open(self, version, key):
        return VersionedSQLiteEngine(self.path, self.settings, key, key_version=version, clock=lambda:self.now[0])

    def snapshot(self):
        with sqlite3.connect(self.path) as con:
            return tuple(tuple(con.execute('SELECT * FROM ' + table + ' ORDER BY 1'))
                         for table in ('windows', 'observations', 'signals', 'replay_challenges_v1'))

    def cleanup(self, engine):
        engine.cleanup_expired()
        SQLiteReplay(engine).cleanup_expired()

    def test_adopt_live_state_rotate_after_expiry_and_rollback_without_orphaning(self):
        original = SQLiteEngine(self.path, self.settings, OLD, clock=lambda:self.now[0])
        replay = SQLiteReplay(original)
        token = replay.issue(PEER)
        self.assertEqual(original.check(self.request, PEER)['decision'], 'allow')
        rows = self.snapshot()
        adopt_version(original, 'old-1')
        self.assertEqual(original.check(self.request, PEER)['decision'], 'storage_error')
        with self.assertRaises(ReplayUnavailable): replay.issue(PEER)
        old = self.open('old-1', OLD)
        with self.assertRaises(ValueError):
            SQLiteEngine(self.path, self.settings, OLD, clock=lambda:self.now[0])
        self.assertEqual(rows, self.snapshot())
        with self.assertRaises(ValueError): self.open('wrong', OLD)
        with self.assertRaises(ValueError): self.open('old-1', NEW)
        with self.assertRaisesRegex(ValueError, 'empty'): rotate_empty_version(old, 'new-2', NEW)
        self.assertEqual(old.check(self.request, PEER)['decision'], 'rate_limited')
        self.assertTrue(SQLiteReplay(old).consume(token, PEER))
        self.now[0] += 301
        self.cleanup(old)
        rotate_empty_version(old, 'new-2', NEW)
        self.assertEqual(old.check(self.request, PEER)['decision'], 'storage_error')
        with self.assertRaises(ReplayUnavailable): SQLiteReplay(old)
        with self.assertRaises(ValueError): self.open('old-1', OLD)
        new = self.open('new-2', NEW)
        self.assertEqual(new.check(self.request, PEER)['decision'], 'allow')
        with self.assertRaisesRegex(ValueError, 'empty'): rotate_empty_version(new, 'old-1', OLD)
        self.assertEqual(self.open('new-2', NEW).check(self.request, PEER)['decision'], 'rate_limited')
        self.now[0] += 301
        self.cleanup(new)
        rotate_empty_version(new, 'old-1', OLD)
        self.assertEqual(new.check(self.request, PEER)['decision'], 'storage_error')
        self.assertEqual(old.check(self.request, PEER)['decision'], 'storage_error')
        self.assertEqual(original.check(self.request, PEER)['decision'], 'storage_error')
        self.assertEqual(self.open('old-1', OLD).check(self.request, PEER)['decision'], 'allow')

    def test_generation_failure_rolls_back_adoption_and_rotation(self):
        original = SQLiteEngine(self.path, self.settings, OLD, clock=lambda:self.now[0])
        with patch('policy_migration.secrets.token_hex', side_effect=OSError('entropy failure')):
            with self.assertRaises(OSError): adopt_version(original, 'old-1')
        self.assertEqual(original._policy_epoch, None)
        with self.assertRaises(ValueError): self.open('old-1', OLD)
        adopt_version(original, 'old-1')
        current = self.open('old-1', OLD)
        with patch('policy_migration.secrets.token_hex', side_effect=OSError('entropy failure')):
            with self.assertRaises(OSError): rotate_empty_version(current, 'new-2', NEW)
        self.open('old-1', OLD)
        with self.assertRaises(ValueError): self.open('new-2', NEW)
        self.assertEqual(current.check(self.request, PEER)['decision'], 'allow')

    def test_fresh_store_version_and_secret_mismatch_fail_closed(self):
        engine = self.open('old-1', OLD)
        with self.assertRaises(ValueError): self.open('other', OLD)
        with self.assertRaises(ValueError): self.open('old-1', NEW)
        for name in ('', 'x' * 65, 'bad spaces', '../bad', True):
            with self.subTest(name=name), self.assertRaises(ValueError): self.open(name, OLD)
        with self.assertRaises(ValueError): rotate_empty_version(engine, 'old-1', NEW)
        with self.assertRaises(ValueError): rotate_empty_version(engine, 'new-2', OLD)
        engine.key_version = 'changed'
        self.assertEqual(engine.check(self.request, PEER)['decision'], 'storage_error')

    def test_legacy_rotation_refuses_versioned_engine(self):
        from empty_key_rotation import rotate_empty_key
        engine = self.open('old-1', OLD)
        with self.assertRaises(ValueError): rotate_empty_key(engine, NEW)
        self.assertEqual(engine.check(self.request, PEER)['decision'], 'allow')

    def test_waiting_rotation_sees_concurrent_committed_charge(self):
        engine = self.open('old-1', OLD)
        held = engine.connect()
        held.execute('BEGIN IMMEDIATE')
        held.execute('INSERT INTO windows(key,start,count) VALUES(?,?,?)', ('synthetic', 1000, 1))
        waiting, done = threading.Event(), threading.Event()
        failures = []
        original = engine.connect
        class Traced:
            def __init__(self): self.con = original()
            def __getattr__(self, name): return getattr(self.con, name)
            def execute(self, sql, *args):
                if sql == 'BEGIN IMMEDIATE': waiting.set()
                return self.con.execute(sql, *args)
        def rotate():
            try: rotate_empty_version(engine, 'new-2', NEW)
            except Exception as exc: failures.append(exc)
            finally: done.set()
        try:
            with patch.object(engine, 'connect', side_effect=Traced):
                worker = threading.Thread(target=rotate)
                worker.start()
                self.assertTrue(waiting.wait(2))
                self.assertFalse(done.is_set())
                held.commit()
                self.assertTrue(done.wait(6))
                worker.join(2)
            self.assertEqual(len(failures), 1)
            self.assertIsInstance(failures[0], ValueError)
            self.open('old-1', OLD)
            with self.assertRaises(ValueError): self.open('new-2', NEW)
        finally:
            held.close()

    def test_unknown_objects_and_version_update_failure_leave_state_unchanged(self):
        original = SQLiteEngine(self.path, self.settings, OLD, clock=lambda:self.now[0])
        with original.connect() as con: con.execute('CREATE TABLE extra(value)')
        with self.assertRaises(ValueError): adopt_version(original, 'old-1')
        with original.connect() as con: con.execute('DROP TABLE extra')
        adopt_version(original, 'old-1')
        engine = self.open('old-1', OLD)
        connect = engine.connect
        class Fault:
            def __init__(self): self.con = connect()
            def __getattr__(self, name): return getattr(self.con, name)
            def execute(self, sql, *args):
                result = self.con.execute(sql, *args)
                if sql.startswith('UPDATE meta'): raise sqlite3.OperationalError('synthetic failure')
                return result
        with patch.object(engine, 'connect', side_effect=Fault), self.assertRaises(sqlite3.OperationalError):
            rotate_empty_version(engine, 'new-2', NEW)
        self.assertEqual(self.open('old-1', OLD).check(self.request, PEER)['decision'], 'allow')
        with self.assertRaises(ValueError): self.open('new-2', NEW)


if __name__ == '__main__': unittest.main(verbosity=2)
