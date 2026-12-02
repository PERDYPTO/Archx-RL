"""Narrow offline policy migration for the SQLite prototype, not restore safety."""
import ipaddress
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from empty_key_rotation import rotate_empty_key
from policy_migration import switch_policy, tighten_policy
from replay import ReplayUnavailable, SQLiteReplay
from signal_validation import synthetic_signal
from sqlite_engine import POLICY_EPOCH_MARKER, SQLiteEngine, persistent_checks
from versioned_key_rotation import VersionedSQLiteEngine

SECRET = b'synthetic-migration-secret-0123456789'
NOW = 1700000000.0


class PolicyMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / 'state.sqlite')
        self.old_policy = policy(override={'max_requests': 5})
        self.engine = self.open(self.old_policy)

    def open(self, settings):
        return SQLiteEngine(self.path, settings, SECRET, clock=lambda: NOW)

    @staticmethod
    def request(seed):
        return {'signals': {'machine_id': synthetic_signal('machine_id', seed)}}

    def snapshot(self):
        with sqlite3.connect(self.path) as con:
            return tuple(tuple(con.execute('SELECT * FROM ' + name + ' ORDER BY 1'))
                         for name in ('windows', 'observations', 'signals', 'replay_challenges_v1'))

    def test_tightening_preserves_state_and_stale_workers_fail_closed(self):
        old_worker = self.open(self.old_policy)
        replay = SQLiteReplay(self.engine)
        nonce = replay.issue('192.0.2.1')
        for seed in ('one', 'two'):
            self.assertEqual(self.engine.check(self.request(seed), '192.0.2.1')['decision'], 'allow')
        before = self.snapshot()
        new_policy = policy(override={'max_requests': 1})
        tighten_policy(self.engine, new_policy)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(old_worker.reject_malformed('192.0.2.2')['decision'], 'storage_error')
        self.assertEqual(old_worker.check(self.request('other'), '192.0.2.2')['decision'], 'storage_error')
        with self.assertRaises(ValueError): self.open(self.old_policy)
        current = self.open(new_policy)
        self.assertEqual(current.check(self.request('three'), '192.0.2.1')['decision'], 'rate_limited')
        self.assertTrue(SQLiteReplay(current).consume(nonce, '192.0.2.1'))
        self.assertFalse(SQLiteReplay(current).consume(nonce, '192.0.2.1'))
        self.assertEqual(self.open(new_policy).check(self.request('four'), '192.0.2.1')['decision'], 'rate_limited')
        # A reverse migration would weaken quotas and is explicitly rejected.
        with self.assertRaises(ValueError): tighten_policy(current, self.old_policy)

    def test_explicit_policy_rollback_preserves_new_charges_and_consumption(self):
        peer = '192.0.2.1'
        old_replay = SQLiteReplay(self.engine)
        nonce = old_replay.issue(peer)
        self.assertEqual(self.engine.check(self.request('one'), peer)['decision'], 'allow')
        stricter = policy(override={'max_requests': 2})
        tighten_policy(self.engine, stricter)
        current = self.open(stricter)
        self.assertTrue(SQLiteReplay(current).consume(nonce, peer))
        self.assertEqual(current.check(self.request('two'), peer)['decision'], 'allow')
        before = self.snapshot()
        with self.assertRaises(ValueError):
            switch_policy(current, self.old_policy)
        for value in (1, 'yes', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                switch_policy(current, self.old_policy, allow_weakening=value)
        with self.assertRaises(ValueError):
            switch_policy(current, policy(override={'max_requests': 5, 'window_seconds': 120}),
                          allow_weakening=True)
        switch_policy(current, self.old_policy, allow_weakening=True)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(current.check(self.request('stale'), peer)['decision'], 'storage_error')
        # Returning to A does not revive an A engine created before the change.
        self.assertEqual(self.engine.check(self.request('aba'), '192.0.2.99')['decision'], 'storage_error')
        with self.assertRaises(ReplayUnavailable): old_replay.issue(peer)
        with self.assertRaises(ReplayUnavailable): old_replay.consume(nonce, peer)
        restored = self.open(self.old_policy)
        self.assertFalse(SQLiteReplay(restored).consume(nonce, peer))
        self.assertEqual(restored.check(self.request('three'), peer)['decision'], 'allow')
        self.assertEqual(restored.check(self.request('four'), peer)['decision'], 'allow')
        self.assertEqual(restored.check(self.request('five'), peer)['decision'], 'allow')
        self.assertEqual(restored.check(self.request('six'), peer)['decision'], 'rate_limited')

    def test_stale_process_rejected_after_roundtrip_and_restart(self):
        script = r'''
import sys
sys.path.insert(0, sys.argv[2])
from engine import policy
from sqlite_engine import SQLiteEngine
from replay import SQLiteReplay, ReplayUnavailable
secret = b'synthetic-migration-secret-0123456789'
engine = SQLiteEngine(sys.argv[1], policy(override={'max_requests':5}), secret,
                      clock=lambda: 1700000000.0)
replay = SQLiteReplay(engine)
print('ready', flush=True)
sys.stdin.readline()
print(engine.check({'signals': {}}, '192.0.2.80')['decision'], flush=True)
try:
    replay.issue('192.0.2.80')
    print('unexpected-success', flush=True)
except ReplayUnavailable:
    print('replay-unavailable', flush=True)
'''
        child = subprocess.Popen([sys.executable, '-u', '-c', script, self.path,
                                  str(Path(__file__).resolve().parents[1] / 'demo')],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), 'ready')
            target = policy(override={'max_requests': 1})
            tighten_policy(self.engine, target)
            switch_policy(self.open(target), self.old_policy, allow_weakening=True)
            stdout, stderr = child.communicate('go\n', timeout=10)
            self.assertEqual(child.returncode, 0, stderr)
            self.assertEqual(stdout.splitlines(), ['storage_error', 'replay-unavailable'])
            self.assertEqual(self.open(self.old_policy).check(self.request('fresh'), '192.0.2.80')['decision'], 'allow')
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()

    def test_unknown_schema_and_orphaned_state_abort_policy_change(self):
        alterations = ("CREATE TABLE unexpected(value)",
                       "INSERT INTO meta VALUES ('unknown_extension', '1')",
                       "INSERT INTO signals VALUES (42, 'machine_id', 'synthetic')")
        for number, sql in enumerate(alterations):
            with self.subTest(alteration=sql):
                path = str(Path(self.tmp.name) / ('altered-' + str(number)))
                engine = SQLiteEngine(path, self.old_policy, SECRET, clock=lambda: NOW)
                with sqlite3.connect(path) as con:
                    con.execute(sql)
                    before = tuple(con.execute('SELECT name,value FROM meta ORDER BY name'))
                with self.assertRaises(ValueError):
                    tighten_policy(engine, policy(override={'max_requests': 1}))
                with sqlite3.connect(path) as con:
                    self.assertEqual(before, tuple(con.execute('SELECT name,value FROM meta ORDER BY name')))

    def test_post_update_validation_failure_rolls_back_metadata(self):
        import frozen_backup
        real_validate = frozen_backup._validate
        count = [0]
        def validate(*args, **kwargs):
            count[0] += 1
            if count[0] == 2:
                raise ValueError('synthetic post-update validation failure')
            return real_validate(*args, **kwargs)
        with mock.patch('frozen_backup._validate', side_effect=validate):
            with self.assertRaises(ValueError):
                tighten_policy(self.engine, policy(override={'max_requests': 1}))
        self.assertEqual(count[0], 2)
        self.assertEqual(self.engine.check(self.request('valid'), '192.0.2.1')['decision'], 'allow')
        with self.assertRaises(ValueError): self.open(policy(override={'max_requests': 1}))
        with sqlite3.connect(self.path) as con:
            self.assertIsNone(con.execute('SELECT value FROM meta WHERE name=?',
                                          (POLICY_EPOCH_MARKER,)).fetchone())

    def test_generation_failure_and_corruption_fail_closed(self):
        target = policy(override={'max_requests': 2})
        for bad in ('broken', 'z' * 64, None):
            with self.subTest(bad=bad), mock.patch('policy_migration.secrets.token_hex', return_value=bad):
                with self.assertRaises(ValueError):
                    tighten_policy(self.engine, target)
                self.open(self.old_policy)
                with sqlite3.connect(self.path) as con:
                    self.assertIsNone(con.execute('SELECT value FROM meta WHERE name=?',
                                                  (POLICY_EPOCH_MARKER,)).fetchone())
        tighten_policy(self.engine, target)
        current = self.open(target)
        old_epoch = current._policy_epoch
        with mock.patch('policy_migration.secrets.token_hex', return_value=old_epoch):
            with self.assertRaises(ValueError):
                switch_policy(current, self.old_policy, allow_weakening=True)
        self.open(target)
        with sqlite3.connect(self.path) as con:
            con.execute('UPDATE meta SET value=? WHERE name=?', ('invalid', POLICY_EPOCH_MARKER))
        self.assertEqual(current.check(self.request('corrupt'), '192.0.2.1')['decision'], 'storage_error')
        with self.assertRaises(ValueError): self.open(target)

    def test_versioned_policy_roundtrip_keeps_version_and_state(self):
        path = str(Path(self.tmp.name) / 'versioned.sqlite')
        def open_version(settings, version='v1'):
            return VersionedSQLiteEngine(path, settings, SECRET, key_version=version,
                                         clock=lambda: NOW)
        original = open_version(self.old_policy)
        peer = '192.0.2.8'
        nonce = SQLiteReplay(original).issue(peer)
        self.assertEqual(original.check(self.request('versioned'), peer)['decision'], 'allow')
        stricter = policy(override={'max_requests': 1})
        tighten_policy(original, stricter)
        with self.assertRaises(ValueError): open_version(stricter, 'v2')
        current = open_version(stricter)
        self.assertEqual(current.check(self.request('extra'), peer)['decision'], 'rate_limited')
        self.assertTrue(SQLiteReplay(current).consume(nonce, peer))
        switch_policy(current, self.old_policy, allow_weakening=True)
        restored = open_version(self.old_policy)
        self.assertFalse(SQLiteReplay(restored).consume(nonce, peer))
        self.assertEqual(restored.check(self.request('extra'), peer)['decision'], 'allow')
        with self.assertRaises(ValueError): open_version(self.old_policy, 'v2')

    def test_empty_key_rotation_accepts_recognized_policy_generation(self):
        target = policy(override={'max_requests': 1})
        tighten_policy(self.engine, target)
        current = self.open(target)
        generation = current._policy_epoch
        replacement = b'synthetic-replacement-secret-0123456789'
        rotate_empty_key(current, replacement)
        rekeyed = SQLiteEngine(self.path, target, replacement, clock=lambda: NOW)
        self.assertNotEqual(rekeyed._policy_epoch, generation)
        self.assertEqual(current.check(self.request('old-key'), '192.0.2.1')['decision'], 'storage_error')
        self.assertEqual(rekeyed.check(self.request('new-key'), '192.0.2.1')['decision'], 'allow')

    def test_stale_replay_cannot_issue_consume_cleanup_or_initialize(self):
        stale = SQLiteReplay(self.engine)
        peer = '192.0.2.9'
        nonce = stale.issue(peer)
        before = self.snapshot()
        target = policy(override={'max_requests': 1})
        tighten_policy(self.engine, target)
        for operation in (lambda: stale.issue(peer), lambda: stale.consume(nonce, peer),
                          stale.cleanup_expired, lambda: SQLiteReplay(self.engine)):
            with self.subTest(operation=operation), self.assertRaises(ReplayUnavailable):
                operation()
        self.assertEqual(self.snapshot(), before)
        current = SQLiteReplay(self.open(target))
        self.assertTrue(current.consume(nonce, peer))
        self.assertFalse(current.consume(nonce, peer))

    def test_replay_waiter_checks_metadata_after_acquiring_writer_lock(self):
        stale = SQLiteReplay(self.engine)
        nonce = stale.issue('192.0.2.1')
        target = policy(override={'max_requests': 1})
        waiting = threading.Event()
        done = threading.Event()
        errors = []
        original_connect = self.engine.connect
        class Traced:
            def __init__(self): self.con = original_connect()
            def __getattr__(self, name): return getattr(self.con, name)
            def execute(self, sql, *args):
                if sql == 'BEGIN IMMEDIATE': waiting.set()
                return self.con.execute(sql, *args)
        holder = original_connect()
        holder.execute('BEGIN IMMEDIATE')
        def consume():
            try: stale.consume(nonce, '192.0.2.1')
            except Exception as exc: errors.append(exc)
            finally: done.set()
        try:
            with mock.patch.object(self.engine, 'connect', side_effect=Traced):
                thread = threading.Thread(target=consume)
                thread.start()
                self.assertTrue(waiting.wait(2))
                self.assertFalse(done.is_set())
                # Commit the same metadata change as migration while the stale
                # replay operation is waiting on the SQLite writer lock.
                holder.execute("UPDATE meta SET value=? WHERE name='policy_check'",
                               (persistent_checks(SECRET, target)['policy_check'],))
                holder.commit()
                self.assertTrue(done.wait(6))
                thread.join(2)
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], ReplayUnavailable)
            self.assertTrue(SQLiteReplay(self.open(target)).consume(nonce, '192.0.2.1'))
        finally:
            holder.close()

    def test_replay_secret_mutation_fails_closed(self):
        store = SQLiteReplay(self.engine)
        nonce = store.issue('192.0.2.1')
        before = self.snapshot()
        store.secret = b'changed-synthetic-replay-secret'
        for operation in (lambda: store.issue('192.0.2.1'),
                          lambda: store.consume(nonce, '192.0.2.1'), store.cleanup_expired):
            with self.subTest(operation=operation), self.assertRaises(ReplayUnavailable):
                operation()
        self.assertEqual(self.snapshot(), before)
        self.assertTrue(SQLiteReplay(self.engine).consume(nonce, '192.0.2.1'))

    def test_rejects_semantic_changes_and_quota_weakening(self):
        invalid = [
            policy(override={'max_requests': 6}),
            policy(override={'max_requests': 4, 'ip_max_requests': 6}),
            policy(override={'max_requests': 4, 'device_max_requests': 6}),
            policy(override={'max_requests': 4, 'window_seconds': 120}),
            policy(override={'max_requests': 4, 'history_seconds': 7200}),
            policy(override={'max_requests': 4, 'required': []}),
            policy(override={'max_requests': 4, 'ip_storage': 'raw'}),
            {'max_requests': 1},
        ]
        for target in invalid:
            with self.subTest(target=target), self.assertRaises(ValueError):
                tighten_policy(self.engine, target)
        self.assertEqual(self.open(self.old_policy).check(self.request('valid'), '192.0.2.1')['decision'], 'allow')

    def test_explicit_quotas_and_challenge_cannot_be_weakened(self):
        original = policy(override={'max_requests': 5, 'ip_max_requests': 4,
                                    'device_max_requests': 3, 'ip_challenge_after': 2})
        # Create a separate store with explicit overrides.
        other = SQLiteEngine(str(Path(self.tmp.name) / 'other.sqlite'), original, SECRET)
        for candidate in (
            policy(override={'max_requests': 5, 'ip_max_requests': 5, 'device_max_requests': 3, 'ip_challenge_after': 2}),
            policy(override={'max_requests': 5, 'ip_max_requests': 4, 'device_max_requests': 4, 'ip_challenge_after': 2}),
            policy(override={'max_requests': 5, 'ip_max_requests': 4, 'device_max_requests': 3}),
            policy(override={'max_requests': 5, 'ip_max_requests': 4, 'device_max_requests': 3, 'ip_challenge_after': 3}),
        ):
            with self.subTest(target=candidate), self.assertRaises(ValueError): tighten_policy(other, candidate)
        tighten_policy(other, policy(override={'max_requests': 4, 'ip_max_requests': 3,
                                                'device_max_requests': 2, 'ip_challenge_after': 1}))

    def test_failed_update_rolls_back_without_changing_metadata(self):
        original_connect = self.engine.connect
        class Fault:
            def __init__(self): self.con = original_connect()
            def __getattr__(self, name): return getattr(self.con, name)
            def execute(self, sql, *args):
                result = self.con.execute(sql, *args)
                if sql.startswith('UPDATE meta'): raise sqlite3.OperationalError('synthetic fault after update')
                return result
        with mock.patch.object(self.engine, 'connect', side_effect=Fault):
            with self.assertRaises(sqlite3.OperationalError):
                tighten_policy(self.engine, policy(override={'max_requests': 1}))
        self.assertEqual(self.open(self.old_policy).check(self.request('still-valid'), '192.0.2.1')['decision'], 'allow')
        with self.assertRaises(ValueError): self.open(policy(override={'max_requests': 1}))

    def test_epoch_insert_failure_rolls_back_policy_change(self):
        original_connect = self.engine.connect
        class Fault:
            def __init__(self): self.con = original_connect()
            def __getattr__(self, name): return getattr(self.con, name)
            def execute(self, sql, *args):
                result = self.con.execute(sql, *args)
                if sql.startswith('INSERT INTO meta(name,value)'):
                    raise sqlite3.OperationalError('synthetic epoch fault after insert')
                return result
        with mock.patch.object(self.engine, 'connect', side_effect=Fault):
            with self.assertRaises(sqlite3.OperationalError):
                tighten_policy(self.engine, policy(override={'max_requests': 1}))
        self.open(self.old_policy)
        self.assertEqual(self.engine.check(self.request('intact'), '192.0.2.1')['decision'], 'allow')
        with self.assertRaises(ValueError): self.open(policy(override={'max_requests': 1}))
        with sqlite3.connect(self.path) as con:
            self.assertIsNone(con.execute('SELECT value FROM meta WHERE name=?',
                                          (POLICY_EPOCH_MARKER,)).fetchone())

    def test_mutating_engine_policy_or_secret_fails_closed(self):
        self.engine.settings['max_requests'] = 1
        self.assertEqual(self.engine.check(self.request('mutated'), '192.0.2.1')['decision'], 'storage_error')
        self.engine.settings['max_requests'] = 5
        self.engine.secret = b'a-different-secret-of-32-bytes!!'
        self.assertEqual(self.engine.reject_malformed('192.0.2.1')['decision'], 'storage_error')

    def test_migration_waits_for_writer_and_keeps_its_charge(self):
        acquired, waiting = threading.Event(), threading.Event()
        con = self.engine.connect()
        con.execute('BEGIN IMMEDIATE')
        key = self.engine.ip_key(ipaddress.ip_address('192.0.2.77'))
        con.execute('INSERT INTO windows(key,start,count) VALUES(?,?,?)', (key, NOW, 1))
        real_connect = self.engine.connect
        class Traced:
            def __init__(self): self.con = real_connect()
            def __getattr__(self, name): return getattr(self.con, name)
            def execute(self, sql, *args):
                if sql == 'BEGIN IMMEDIATE': waiting.set()
                return self.con.execute(sql, *args)
        errors = []
        target = policy(override={'max_requests': 1})
        def run():
            try: tighten_policy(self.engine, target)
            except Exception as exc: errors.append(exc)
            finally: acquired.set()
        try:
            with mock.patch.object(self.engine, 'connect', side_effect=Traced):
                thread = threading.Thread(target=run)
                thread.start()
                self.assertTrue(waiting.wait(2))
                self.assertFalse(acquired.is_set())
                con.commit()
                self.assertTrue(acquired.wait(6))
                thread.join(2)
            self.assertEqual(errors, [])
            self.assertEqual(self.open(target).reject_malformed('192.0.2.77')['decision'], 'rate_limited')
        finally:
            con.close()


if __name__ == '__main__': unittest.main(verbosity=2)
