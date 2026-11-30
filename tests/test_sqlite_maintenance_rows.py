"""Offline maintenance refuses malformed numeric state without resetting it.

Synthetic fixtures only. SQLite integrity checks cannot detect every validly
encoded but semantically incorrect value, nor can these tests prove freshness.
"""
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from frozen_backup import freeze_and_backup
from policy_migration import tighten_policy
from replay import SQLiteReplay
from signal_validation import synthetic_signal
from sqlite_engine import BACKUP_FREEZE_MARKER, POLICY_EPOCH_MARKER, SQLiteEngine

SECRET = b'synthetic-maintenance-row-validation-secret'
NOW = 1700000000.0


class MaintenanceRowTests(unittest.TestCase):
    def test_invalid_numeric_rows_refuse_backup_and_migration_without_changes(self):
        cases = [
            ('windows', 'start', 'invalid'),
            ('windows', 'start', float('inf')),
            ('windows', 'start', float('-inf')),
            ('windows', 'count', 0),
            ('windows', 'count', -1),
            ('windows', 'count', 1.5),
            ('windows', 'count', 'invalid'),
            ('observations', 'expires', 'invalid'),
            ('observations', 'expires', float('inf')),
            ('observations', 'expires', float('-inf')),
            ('replay_challenges_v1', 'expires', 'invalid'),
            ('replay_challenges_v1', 'expires', float('inf')),
            ('replay_challenges_v1', 'expires', float('-inf')),
        ]
        for table, column, value in cases:
            with self.subTest(table=table, column=column, value=value), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                anchor_dir = root / 'anchors'
                anchor_dir.mkdir(mode=0o700)
                path, backup, anchor = root / 'db', root / 'backup', anchor_dir / 'anchor'
                settings = policy(override={'max_requests': 5})
                engine = SQLiteEngine(path, settings, SECRET, clock=lambda: NOW)
                peer = '192.0.2.42'
                request = {'signals': {'machine_id': synthetic_signal('machine_id', 'maintenance')}}
                self.assertEqual(engine.check(request, peer)['decision'], 'allow')
                replay = SQLiteReplay(engine)
                replay.issue(peer)
                with sqlite3.connect(path) as con:
                    con.execute(f'UPDATE {table} SET {column}=?', (value,))
                    before = tuple(con.execute('SELECT name,value FROM meta ORDER BY name'))
                    bad = tuple(con.execute(f'SELECT {column} FROM {table} ORDER BY 1'))
                with self.assertRaisesRegex(ValueError, 'Invalid persistent numeric state'):
                    tighten_policy(engine, policy(override={'max_requests': 3}))
                with self.assertRaisesRegex(ValueError, 'Invalid persistent numeric state'):
                    freeze_and_backup(engine, backup, anchor)
                with sqlite3.connect(path) as con:
                    self.assertEqual(tuple(con.execute('SELECT name,value FROM meta ORDER BY name')), before)
                    self.assertEqual(tuple(con.execute(f'SELECT {column} FROM {table} ORDER BY 1')), bad)
                    self.assertIsNone(con.execute('SELECT value FROM meta WHERE name=?', (BACKUP_FREEZE_MARKER,)).fetchone())
                    self.assertIsNone(con.execute('SELECT value FROM meta WHERE name=?', (POLICY_EPOCH_MARKER,)).fetchone())
                self.assertFalse(backup.exists())
                self.assertFalse(anchor.exists())

    def test_valid_negative_and_positive_times_are_not_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'anchors').mkdir(mode=0o700)
            settings = policy(override={'max_requests': 5})
            engine = SQLiteEngine(root / 'db', settings, SECRET, clock=lambda: NOW)
            with sqlite3.connect(root / 'db') as con:
                con.execute('INSERT INTO windows VALUES (?,?,?)', ('synthetic', -10.5, 3))
            tighten_policy(engine, policy(override={'max_requests': 3}))
            updated = SQLiteEngine(root / 'db', policy(override={'max_requests': 3}), SECRET, clock=lambda: NOW)
            freeze_and_backup(updated, root / 'backup', root / 'anchors' / 'anchor')
            with sqlite3.connect(root / 'backup') as con:
                self.assertEqual(con.execute('SELECT start,count FROM windows').fetchall(), [(-10.5, 3)])


if __name__ == '__main__':
    unittest.main(verbosity=2)
