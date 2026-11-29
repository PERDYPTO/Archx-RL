"""Synthetic offline stale-restore safety and monotonic-quarantine tests."""
import json
import math
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from quarantine_backup import create_backup, restore_after_quarantine, _wait_full_quarantine
from replay import SQLiteReplay
from signal_validation import synthetic_signal
from sqlite_engine import SQLiteEngine

SECRET = b'synthetic-quarantine-backup-secret-0123456789'
PEER = '192.0.2.22'


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db, self.backup, self.manifest, self.target = (self.root / p for p in ('db', 'backup', 'manifest', 'target'))
        self.settings = policy(override={'max_requests': 1, 'history_seconds': 60, 'window_seconds': 60})
        self.now = [1700000000.0]
        self.engine = self.open(self.db)
        self.replay = SQLiteReplay(self.engine)
        self.request = {'signals': {'machine_id': synthetic_signal('machine_id', 'quarantine')}}

    def open(self, path, secret=SECRET, settings=None):
        return SQLiteEngine(path, settings or self.settings, secret, clock=lambda: self.now[0])

    def restore(self, **kwargs):
        return restore_after_quarantine(kwargs.get('backup', self.backup), kwargs.get('manifest', self.manifest),
                                        kwargs.get('destination', self.target), kwargs.get('secret', SECRET),
                                        kwargs.get('settings', self.settings))

    def test_stale_backup_requires_full_wait_then_expires_quota_and_replay(self):
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'allow')
        nonce = self.replay.issue(PEER)
        create_backup(self.engine, self.backup, self.manifest)
        self.assertTrue(self.replay.consume(nonce, PEER))
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'rate_limited')
        def wait(seconds):
            self.assertEqual(seconds, 300)
            self.assertFalse(self.target.exists())
            self.now[0] += seconds
        with patch('quarantine_backup._wait_full_quarantine', side_effect=wait): self.restore()
        restored = self.open(self.target)
        self.assertFalse(SQLiteReplay(restored).consume(nonce, PEER))
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'allow')
        with sqlite3.connect(self.target) as con:
            self.assertEqual(con.execute('SELECT COUNT(*) FROM replay_challenges_v1').fetchone(), (0,))

    def test_negative_old_writer_during_wait_can_lose_a_new_charge(self):
        # This proves the function cannot enforce the required external stop.
        create_backup(self.engine, self.backup, self.manifest)
        def broken_operator(_seconds):
            self.now[0] += 299
            self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'allow')
        with patch('quarantine_backup._wait_full_quarantine', side_effect=broken_operator):
            self.restore()
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'rate_limited')
        self.assertEqual(self.open(self.target).check(self.request, PEER)['decision'], 'allow')

    def test_longest_retention_selects_quarantine_and_interruption_does_not_publish(self):
        self.settings = policy(override={'history_seconds': 1000, 'window_seconds': 600})
        self.engine = self.open(self.root / 'long-db', settings=self.settings)
        create_backup(self.engine, self.backup, self.manifest)
        def interrupted(seconds):
            self.assertEqual(seconds, 1000)
            self.assertFalse(self.target.exists())
            raise RuntimeError('synthetic interruption')
        with patch('quarantine_backup._wait_full_quarantine', side_effect=interrupted):
            with self.assertRaises(RuntimeError): self.restore(settings=self.settings)
        self.assertFalse(self.target.exists())
        with patch('quarantine_backup._wait_full_quarantine') as wait:
            self.restore(settings=self.settings)
            wait.assert_called_once_with(1000)

    def test_invalid_backup_or_metadata_fails_before_wait(self):
        create_backup(self.engine, self.backup, self.manifest)
        with patch('quarantine_backup._wait_full_quarantine') as wait:
            for values in ({'secret': b'x' * 32}, {'settings': policy(override={'max_requests': 2})},
                           {'destination': self.db}):
                with self.subTest(values=values), self.assertRaises(ValueError): self.restore(**values)
            wait.assert_not_called()
        original = self.backup.read_bytes()
        self.backup.write_bytes(original + b'tamper')
        with self.assertRaisesRegex(ValueError, 'authentication'): self.restore()
        self.backup.write_bytes(original)
        original_manifest = self.manifest.read_bytes()
        parsed = json.loads(original_manifest)
        parsed['version'] = True
        self.manifest.write_text(json.dumps(parsed))
        with self.assertRaisesRegex(ValueError, 'authentication'): self.restore()
        self.manifest.write_bytes(original_manifest)
        Path(str(self.backup) + '-wal').touch()
        with self.assertRaisesRegex(ValueError, 'sidecars'): self.restore()
        self.assertFalse(self.target.exists())

    def test_backup_modified_during_wait_refused(self):
        create_backup(self.engine, self.backup, self.manifest)
        with patch('quarantine_backup._wait_full_quarantine', side_effect=lambda _: self.backup.write_bytes(b'changed')):
            with self.assertRaisesRegex(ValueError, 'changed'): self.restore()
        self.assertFalse(self.target.exists())

    def test_publication_failure_can_leave_destination(self):
        create_backup(self.engine, self.backup, self.manifest)
        with patch('quarantine_backup._wait_full_quarantine'), patch('quarantine_backup._sync_dir', side_effect=OSError('synthetic fsync')):
            with self.assertRaises(OSError): self.restore()
        self.assertTrue(self.target.exists())

    def test_unknown_schema_does_not_create_manifest(self):
        with self.engine.connect() as con:
            con.execute('CREATE TABLE unexpected(value TEXT)')
        with self.assertRaises(ValueError): create_backup(self.engine, self.backup, self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_monotonic_wait_requires_complete_interval(self):
        now = [50.0]
        sleeps = []
        def sleep(seconds):
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 5)
            sleeps.append(seconds)
            now[0] += seconds
        with patch('quarantine_backup.time.monotonic', side_effect=lambda: now[0]), patch('quarantine_backup.time.sleep', side_effect=sleep):
            _wait_full_quarantine(300)
        self.assertEqual(now[0], 350)
        self.assertEqual(len(sleeps), 60)

    def test_real_monotonic_wait_does_not_return_early(self):
        start = time.monotonic()
        _wait_full_quarantine(.15)
        self.assertGreaterEqual(time.monotonic() - start, .15)

    def test_monotonic_faults_and_backward_time_abort(self):
        for fault in (float('nan'), float('inf'), True, 'bad', 1e300):
            with self.subTest(fault_type=type(fault).__name__), \
                 patch('quarantine_backup.time.monotonic', return_value=fault), \
                 self.assertRaisesRegex(ValueError, 'restart'):
                _wait_full_quarantine(300)
        with patch('quarantine_backup.time.monotonic', side_effect=[10.0, 12.0, 11.0]), \
             patch('quarantine_backup.time.sleep'), self.assertRaisesRegex(ValueError, 'restart'):
            _wait_full_quarantine(300)
        with patch('quarantine_backup.time.monotonic', side_effect=RuntimeError('secret')), \
             self.assertRaisesRegex(ValueError, 'restart'):
            _wait_full_quarantine(300)


if __name__ == '__main__': unittest.main(verbosity=2)
