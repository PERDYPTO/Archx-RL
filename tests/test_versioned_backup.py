"""Offline frozen and quarantined backup of versioned SQLite test stores."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from frozen_backup import freeze_and_backup, restore_frozen, resume_frozen
from policy_migration import tighten_policy
from quarantine_backup import create_backup, restore_after_quarantine
from replay import SQLiteReplay
from signal_validation import synthetic_signal
from versioned_key_rotation import VersionedSQLiteEngine

SECRET = b'versioned-backup-synthetic-secret-0123456789'
PEER = '192.0.2.51'


class VersionedBackupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.anchor_dir = self.root / 'anchor-dir'
        self.anchor_dir.mkdir(mode=0o700)
        self.settings = policy(override={'max_requests': 1, 'history_seconds': 60, 'window_seconds': 60})
        self.now = [1000.0]
        self.path = self.root / 'db'
        self.backup, self.anchor = self.root / 'backup', self.anchor_dir / 'anchor'
        self.target = self.root / 'restored'
        self.engine = self.open(self.path)
        self.request = {'signals': {'machine_id': synthetic_signal('machine_id', 'versioned-backup')}}
        self.replay = SQLiteReplay(self.engine)

    def open(self, path, version='v1'):
        return VersionedSQLiteEngine(path, self.settings, SECRET, key_version=version, clock=lambda:self.now[0])

    def test_frozen_restore_requires_exact_version_and_preserves_active_state(self):
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'allow')
        used = self.replay.issue(PEER)
        pending = self.replay.issue(PEER)
        self.assertTrue(self.replay.consume(used, PEER))
        freeze_and_backup(self.engine, self.backup, self.anchor)
        for version in (None, 'wrong'):
            with self.subTest(version=version), self.assertRaises(ValueError):
                restore_frozen(self.backup, self.anchor, self.target, SECRET, self.settings, key_version=version)
            self.assertTrue(self.anchor.exists())
            self.assertFalse(self.target.exists())
        restore_frozen(self.backup, self.anchor, self.target, SECRET, self.settings, key_version='v1')
        restored = self.open(self.target)
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'storage_error')
        resume_frozen(restored, self.anchor)
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'rate_limited')
        self.assertFalse(SQLiteReplay(restored).consume(used, PEER))
        self.assertTrue(SQLiteReplay(restored).consume(pending, PEER))
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'storage_error')
        with self.assertRaises((OSError, ValueError)):
            restore_frozen(self.backup, self.anchor, self.root / 'stale', SECRET, self.settings, key_version='v1')

    def test_frozen_backup_after_policy_transition_keeps_generation(self):
        self.settings = policy(override={'max_requests': 2, 'history_seconds': 60, 'window_seconds': 60})
        self.path = self.root / 'policy-db'
        old = self.open(self.path)
        self.assertEqual(old.check(self.request, PEER)['decision'], 'allow')
        nonce = SQLiteReplay(old).issue(PEER)
        new_policy = policy(override={'max_requests': 1, 'history_seconds': 60, 'window_seconds': 60})
        tighten_policy(old, new_policy)
        self.settings = new_policy
        current = self.open(self.path)
        generation = current._policy_epoch
        self.assertIsNotNone(generation)
        freeze_and_backup(current, self.backup, self.anchor)
        restore_frozen(self.backup, self.anchor, self.target, SECRET, self.settings, key_version='v1')
        restored = self.open(self.target)
        self.assertEqual(restored._policy_epoch, generation)
        resume_frozen(restored, self.anchor)
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'rate_limited')
        self.assertTrue(SQLiteReplay(restored).consume(nonce, PEER))
        self.assertEqual(old.check(self.request, PEER)['decision'], 'storage_error')

    def test_stale_quarantine_requires_current_version_and_full_wait(self):
        self.assertEqual(self.engine.check(self.request, PEER)['decision'], 'allow')
        nonce = self.replay.issue(PEER)
        manifest = self.root / 'manifest'
        create_backup(self.engine, self.backup, manifest)
        self.assertTrue(self.replay.consume(nonce, PEER))
        with patch('quarantine_backup._wait_full_quarantine') as wait:
            for version in (None, 'wrong'):
                with self.subTest(version=version), self.assertRaises(ValueError):
                    restore_after_quarantine(self.backup, manifest, self.target, SECRET, self.settings, key_version=version)
            wait.assert_not_called()
        def wait(seconds):
            self.assertEqual(seconds, 300)
            self.assertFalse(self.target.exists())
            self.now[0] += seconds
        with patch('quarantine_backup._wait_full_quarantine', side_effect=wait):
            restore_after_quarantine(self.backup, manifest, self.target, SECRET, self.settings, key_version='v1')
        restored = self.open(self.target)
        self.assertFalse(SQLiteReplay(restored).consume(nonce, PEER))
        self.assertEqual(restored.check(self.request, PEER)['decision'], 'allow')
        with self.assertRaises(ValueError): self.open(self.target, 'wrong')


if __name__ == '__main__': unittest.main(verbosity=2)
