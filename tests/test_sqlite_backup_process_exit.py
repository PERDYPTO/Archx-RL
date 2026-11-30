"""Synthetic process-exit points in the experimental frozen backup protocol.

This does not establish supported disaster recovery, durable unlink after power
loss, external operator fencing, safe stale restores or a production backup.
"""
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from frozen_backup import freeze_and_backup, restore_frozen, resume_frozen
from replay import ReplayUnavailable, SQLiteReplay
from signal_validation import synthetic_signal
from sqlite_engine import BACKUP_FREEZE_MARKER, SQLiteEngine

SECRET = b'synthetic-backup-exit-secret-at-least-32-bytes'
PEER = '192.0.2.1'
SETTINGS = policy(override={'max_requests': 2})
BODY = {'signals': {'machine_id': synthetic_signal('machine_id', 'backup-exit')}}


def crash_after_freeze(path, backup, anchor):
    engine = SQLiteEngine(path, SETTINGS, SECRET, clock=lambda: 1000)
    connect = engine.connect
    class ExitAfterCommit:
        def __init__(self, con): self.con = con
        def __getattr__(self, name): return getattr(self.con, name)
        def commit(self):
            self.con.commit()
            os._exit(74)
    engine.connect = lambda: ExitAfterCommit(connect())
    freeze_and_backup(engine, backup, anchor)
    os._exit(75)


def crash_after_anchor_unlink(path, anchor):
    import frozen_backup
    engine = SQLiteEngine(path, SETTINGS, SECRET, clock=lambda: 1000)
    unlink = frozen_backup.os.unlink
    def interrupted_unlink(name, *args, **kwargs):
        unlink(name, *args, **kwargs)
        if Path(name) == Path(anchor): os._exit(76)
    frozen_backup.os.unlink = interrupted_unlink
    resume_frozen(engine, anchor)
    os._exit(77)


def run_child(target, args, expected):
    process = multiprocessing.get_context('spawn').Process(target=target, args=args)
    process.start()
    try:
        process.join(20)
        if process.is_alive(): raise AssertionError('synthetic backup child did not exit')
        if process.exitcode != expected: raise AssertionError('unexpected synthetic backup exit stage')
    finally:
        if process.is_alive(): process.terminate(); process.join(15)


class FrozenBackupProcessExitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        anchor_dir = root / 'independent-anchor'
        anchor_dir.mkdir(mode=0o700)
        self.path, self.backup = root / 'state.sqlite', root / 'backup.sqlite'
        self.anchor = anchor_dir / 'anchor'
        self.engine = SQLiteEngine(self.path, SETTINGS, SECRET, clock=lambda: 1000)
        self.assertEqual(self.engine.check(BODY, PEER)['decision'], 'allow')
        self.nonce = SQLiteReplay(self.engine).issue(PEER)

    def assert_frozen_closed(self):
        with sqlite3.connect(self.path) as con:
            self.assertEqual(con.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertIsNotNone(con.execute('SELECT 1 FROM meta WHERE name=?', (BACKUP_FREEZE_MARKER,)).fetchone())
            self.assertEqual(con.execute('SELECT COUNT(*) FROM replay_challenges_v1').fetchone()[0], 1)
            self.assertEqual(con.execute('SELECT COUNT(*) FROM windows').fetchone()[0], 2)
        restarted = SQLiteEngine(self.path, SETTINGS, SECRET, clock=lambda: 1000)
        self.assertEqual(restarted.check(BODY, PEER)['decision'], 'storage_error')
        with self.assertRaises(ReplayUnavailable): SQLiteReplay(restarted)
        with self.assertRaises(FileNotFoundError): resume_frozen(restarted, self.anchor)

    def test_exit_after_freeze_commit_leaves_source_frozen(self):
        run_child(crash_after_freeze, (self.path, self.backup, self.anchor), 74)
        self.assertFalse(self.backup.exists())
        self.assertFalse(self.anchor.exists())
        self.assert_frozen_closed()

    def test_exit_after_anchor_unlink_does_not_unfreeze_store(self):
        freeze_and_backup(self.engine, self.backup, self.anchor)
        self.assertTrue(self.backup.exists())
        run_child(crash_after_anchor_unlink, (self.path, self.anchor), 76)
        self.assertFalse(self.anchor.exists())
        self.assert_frozen_closed()
        with self.assertRaises(FileNotFoundError):
            restore_frozen(self.backup, self.anchor, self.path.parent / 'restored', SECRET, SETTINGS)


if __name__ == '__main__': unittest.main(verbosity=2)
