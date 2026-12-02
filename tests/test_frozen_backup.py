"""Offline backup fencing tests; synthetic inputs and temporary private files."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from frozen_backup import freeze_and_backup, restore_frozen, resume_frozen
from replay import ReplayUnavailable, SQLiteReplay
from signal_validation import synthetic_signal
from sqlite_engine import BACKUP_FREEZE_MARKER, SQLiteEngine

SECRET = b'synthetic-frozen-backup-secret-0123456789'
PEER = '192.0.2.54'


class FrozenBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.anchor_dir = self.root / 'separate-anchor'
        self.anchor_dir.mkdir(mode=0o700)
        self.path, self.backup, self.anchor = self.root / 'db', self.root / 'backup', self.anchor_dir / 'anchor'
        self.settings = policy(override={'max_requests': 1, 'history_seconds': 60})
        self.now = [1700000000.0]
        self.engine = self.open(self.path)
        self.replay = SQLiteReplay(self.engine, ttl=120)
        self.request = {'signals': {'machine_id': synthetic_signal('machine_id', 'frozen')}}

    def open(self, path, secret=SECRET):
        return SQLiteEngine(path, self.settings, secret, clock=lambda: self.now[0])

    def frozen(self, path):
        with sqlite3.connect(path) as con:
            return con.execute('SELECT value FROM meta WHERE name=?', (BACKUP_FREEZE_MARKER,)).fetchone() is not None

    def test_backup_restore_fences_old_and_restored_instances_and_preserves_state(self):
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'allow')
        nonce = self.replay.issue(PEER)
        consumed = self.replay.issue(PEER)
        self.assertTrue(self.replay.consume(consumed, PEER))
        freeze_and_backup(self.engine, self.backup, self.anchor)
        self.assertTrue(self.frozen(self.path))
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'storage_error')
        with self.assertRaises(ReplayUnavailable): self.replay.consume(nonce, PEER)
        with self.assertRaises(ReplayUnavailable): self.replay.issue(PEER)
        restored_path = self.root / 'restored'
        restore_frozen(self.backup, self.anchor, restored_path, SECRET, self.settings)
        restored = self.open(restored_path)
        self.assertTrue(self.frozen(restored_path))
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'storage_error')
        resume_frozen(restored, self.anchor)
        self.assertFalse(self.anchor.exists())
        self.assertFalse(self.frozen(restored_path))
        self.assertTrue(self.frozen(self.path))
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'rate_limited')
        replay = SQLiteReplay(restored, ttl=120)
        self.assertFalse(replay.consume(consumed, PEER))
        self.assertTrue(replay.consume(nonce, PEER))
        self.assertFalse(replay.consume(nonce, PEER))
        with self.assertRaises((FileNotFoundError, ValueError)):
            restore_frozen(self.backup, self.anchor, self.root / 'stale', SECRET, self.settings)
        with self.assertRaises((FileNotFoundError, ValueError)):
            resume_frozen(self.engine, self.anchor)
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'storage_error')

    def test_policy_migration_backup_restore_and_explicit_rollback_lifecycle(self):
        from policy_migration import switch_policy, tighten_policy
        old = policy(override={'max_requests': 3, 'history_seconds': 60})
        new = policy(override={'max_requests': 2, 'history_seconds': 60})
        source = self.root / 'lifecycle-source'
        target = self.root / 'lifecycle-restored'
        def open_at(path, settings):
            return SQLiteEngine(path, settings, SECRET, clock=lambda: self.now[0])
        first = open_at(source, old)
        replay = SQLiteReplay(first, ttl=120)
        pending, consumed = replay.issue(PEER), replay.issue(PEER)
        self.assertTrue(replay.consume(consumed, PEER))
        self.assertEqual(first.check(self.request, PEER)['decision'], 'allow')
        tighten_policy(first, new)
        self.assertEqual(first.check(self.request, PEER)['decision'], 'storage_error')
        with self.assertRaises(ValueError): open_at(source, old)
        upgraded = open_at(source, new)
        freeze_and_backup(upgraded, self.backup, self.anchor)
        wrong_target = self.root / 'wrong-policy'
        with self.assertRaises(ValueError):
            restore_frozen(self.backup, self.anchor, wrong_target, SECRET, old)
        self.assertFalse(wrong_target.exists())
        restore_frozen(self.backup, self.anchor, target, SECRET, new)
        resumed = open_at(target, new)
        resume_frozen(resumed, self.anchor)
        self.assertEqual(upgraded.check(self.request, PEER)['decision'], 'storage_error')
        replay_after_restore = SQLiteReplay(resumed, ttl=120)
        self.assertFalse(replay_after_restore.consume(consumed, PEER))
        self.assertTrue(replay_after_restore.consume(pending, PEER))
        self.assertEqual(resumed.check(self.request, PEER)['decision'], 'allow')
        # Only an explicit authorization permits weakening the policy. The
        # rollback keeps charges and consumed nonces from after the restore.
        with self.assertRaises(ValueError): switch_policy(resumed, old)
        switch_policy(resumed, old, allow_weakening=True)
        self.assertEqual(resumed.check(self.request, PEER)['decision'], 'storage_error')
        rolled_back = open_at(target, old)
        self.assertFalse(SQLiteReplay(rolled_back, ttl=120).consume(pending, PEER))
        self.assertEqual(rolled_back.check(self.request, PEER)['decision'], 'allow')
        self.assertEqual(rolled_back.check(self.request, PEER)['decision'], 'rate_limited')
        with self.assertRaises(FileNotFoundError):
            restore_frozen(self.backup, self.anchor, self.root / 'stale-lifecycle', SECRET, new)

    def test_resume_original_consumes_anchor_and_stale_restore_fails(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        resume_frozen(self.engine, self.anchor)
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'allow')
        with self.assertRaises(FileNotFoundError):
            restore_frozen(self.backup, self.anchor, self.root / 'stale', SECRET, self.settings)

    def test_negative_replaying_anchor_can_resurrect_lost_state(self):
        # Deliberately violate the independent-anchor assumption to show why
        # restoring the anchor itself is never a safe recovery procedure.
        peer = '192.0.2.65'
        nonce = self.replay.issue(peer)
        freeze_and_backup(self.engine, self.backup, self.anchor)
        old_anchor = self.anchor.read_bytes()
        resume_frozen(self.engine, self.anchor)
        self.assertTrue(self.replay.consume(nonce, peer))
        self.assertEqual(self.engine.check(self.request, peer)['decision'], 'allow')
        self.anchor.write_bytes(old_anchor)
        self.anchor.chmod(0o600)
        stale = self.root / 'stale-copy'
        restore_frozen(self.backup, self.anchor, stale, SECRET, self.settings)
        restored = self.open(stale)
        resume_frozen(restored, self.anchor)
        self.assertTrue(SQLiteReplay(restored).consume(nonce, peer))
        self.assertEqual(restored.check(self.request, peer)['decision'], 'allow')

    def test_two_concurrent_resumes_allow_only_one_database(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        copies = [self.root / 'copy1', self.root / 'copy2']
        for path in copies: restore_frozen(self.backup, self.anchor, path, SECRET, self.settings)
        engines = [self.open(path) for path in copies]
        start = threading.Barrier(2)
        def resume(engine):
            start.wait()
            try: resume_frozen(engine, self.anchor); return True
            except (OSError, ValueError): return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(resume, engines))
        self.assertEqual(sorted(results), [False, True])
        self.assertEqual(sum(not self.frozen(path) for path in copies), 1)
        self.assertTrue(self.frozen(self.path))

    def test_rejects_tampering_mismatch_and_existing_destinations(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        with self.assertRaises(ValueError): restore_frozen(self.backup, self.anchor, self.root / 'bad-key', b'x' * 32, self.settings)
        self.assertFalse((self.root / 'bad-key').exists())
        with self.assertRaises(ValueError): restore_frozen(self.backup, self.anchor, self.path, SECRET, self.settings)
        data = self.backup.read_bytes()
        self.backup.write_bytes(data + b'changed')
        with self.assertRaisesRegex(ValueError, 'anchor'): restore_frozen(self.backup, self.anchor, self.root / 'tampered', SECRET, self.settings)
        self.assertTrue(self.frozen(self.path))
        self.backup.write_bytes(data)
        os.chmod(self.anchor, 0o644)
        with self.assertRaises(ValueError): resume_frozen(self.engine, self.anchor)
        os.chmod(self.anchor, 0o600)
        resume_frozen(self.engine, self.anchor)

    def test_freeze_waits_for_current_writer_and_preserves_its_commit(self):
        writer = self.engine.connect()
        self.engine._begin_writer(writer)
        writer.execute('INSERT INTO windows(key,start,count) VALUES(?,?,?)', ('synthetic-held-writer', self.now[0], 7))
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(freeze_and_backup, self.engine, self.backup, self.anchor)
            writer.commit()
            writer.close()
            pending.result(timeout=10)
        with sqlite3.connect(self.backup) as con:
            self.assertEqual(con.execute("SELECT count FROM windows WHERE key='synthetic-held-writer'").fetchone(), (7,))
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'storage_error')
        resume_frozen(self.engine, self.anchor)

    def test_refuses_stray_sqlite_sidecars(self):
        stray = Path(str(self.backup) + '-wal')
        stray.touch()
        with self.assertRaisesRegex(ValueError, 'sidecars'):
            freeze_and_backup(self.engine, self.backup, self.anchor)
        self.assertFalse(self.frozen(self.path))
        stray.unlink()
        freeze_and_backup(self.engine, self.backup, self.anchor)
        target = self.root / 'restored'
        for name in (str(self.backup) + '-wal', str(target) + '-journal', str(target) + '-shm'):
            with self.subTest(sidecar=name):
                Path(name).touch()
                with self.assertRaisesRegex(ValueError, 'sidecars'):
                    restore_frozen(self.backup, self.anchor, target, SECRET, self.settings)
                Path(name).unlink()
        restore_frozen(self.backup, self.anchor, target, SECRET, self.settings)
        resume_frozen(self.open(target), self.anchor)

    def test_invalid_paths_and_anchor_content_fail_closed(self):
        with self.assertRaises(ValueError): freeze_and_backup(self.engine, self.backup, self.root / 'same-dir-anchor')
        self.assertFalse(self.frozen(self.path))
        freeze_and_backup(self.engine, self.backup, self.anchor)
        saved = self.anchor.read_bytes()
        self.anchor.write_text(json.dumps({'version': True, 'freeze': 'a' * 64, 'sha256': 'b' * 64}))
        with self.assertRaises(ValueError): resume_frozen(self.engine, self.anchor)
        self.anchor.write_bytes(saved)
        link = self.anchor_dir / 'link'
        link.symlink_to(self.anchor)
        with self.assertRaises(OSError): resume_frozen(self.engine, link)
        self.assertTrue(self.frozen(self.path))
        resume_frozen(self.engine, self.anchor)

    def test_publication_failure_keeps_database_frozen(self):
        with patch('frozen_backup._sync_dir', side_effect=OSError('synthetic publication fault')):
            with self.assertRaises(OSError): freeze_and_backup(self.engine, self.backup, self.anchor)
        self.assertTrue(self.frozen(self.path))
        self.assertFalse(self.anchor.exists())
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'storage_error')
        with self.assertRaises(FileNotFoundError): resume_frozen(self.engine, self.anchor)

    def test_mutated_engine_settings_do_not_consume_anchor(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        self.engine.settings['max_requests'] += 1
        with self.assertRaisesRegex(ValueError, 'metadata changed'):
            resume_frozen(self.engine, self.anchor)
        self.assertTrue(self.anchor.exists())
        self.assertTrue(self.frozen(self.path))
        self.engine.settings['max_requests'] -= 1
        resume_frozen(self.engine, self.anchor)

    def test_failed_anchor_unlink_does_not_unfreeze(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        actual = os.unlink
        def deny(path, *args, **kwargs):
            if Path(path) == self.anchor: raise OSError('synthetic unlink failure')
            return actual(path, *args, **kwargs)
        with patch('frozen_backup.os.unlink', side_effect=deny):
            with self.assertRaises(OSError): resume_frozen(self.engine, self.anchor)
        self.assertTrue(self.frozen(self.path))
        self.assertTrue(self.anchor.exists())
        resume_frozen(self.engine, self.anchor)

    def test_failure_after_anchor_consumption_remains_frozen(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        with patch('frozen_backup._sync_dir', side_effect=OSError('synthetic fsync failure')):
            with self.assertRaises(OSError): resume_frozen(self.engine, self.anchor)
        self.assertFalse(self.anchor.exists())
        self.assertTrue(self.frozen(self.path))
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'storage_error')


if __name__ == '__main__': unittest.main(verbosity=2)
