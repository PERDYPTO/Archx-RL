"""Synthetic process-exit fault injection through the actual policy migrator.

This tests a local SQLite process exit at the commit boundary, not machine
power loss, stale restore, old-writer fencing or production backup recovery.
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
from replay import SQLiteReplay
from signal_validation import synthetic_signal
from sqlite_engine import SQLiteEngine

SECRET = b'synthetic-migration-exit-secret-at-least-32-bytes'
PEER = '192.0.2.1'
OLD = policy(override={'max_requests': 2})
NEW = policy(override={'max_requests': 1})
BODY = {'signals': {'machine_id': synthetic_signal('machine_id', 'migration-exit')}}


def migrate_and_exit(path, after_commit):
    from policy_migration import tighten_policy
    engine = SQLiteEngine(path, OLD, SECRET, clock=lambda: 1000)
    original_connect = engine.connect
    class ExitOnCommit:
        def __init__(self, con): self.con = con
        def __getattr__(self, name): return getattr(self.con, name)
        def commit(self):
            if after_commit:
                self.con.commit()
                os._exit(72)
            os._exit(71)
    engine.connect = lambda: ExitOnCommit(original_connect())
    tighten_policy(engine, NEW)
    os._exit(73)  # unreachable if the intended injection point was reached


def state_rows(path):
    with sqlite3.connect(path) as con:
        return tuple(tuple(con.execute('SELECT * FROM ' + table + ' ORDER BY 1'))
                     for table in ('windows', 'observations', 'signals', 'replay_challenges_v1'))


class MigrationProcessExitTests(unittest.TestCase):
    def test_restart_before_and_after_actual_migration_commit(self):
        for committed in (False, True):
            with self.subTest(committed=committed), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'state.sqlite'
                initial = SQLiteEngine(path, OLD, SECRET, clock=lambda: 1000)
                self.assertEqual(initial.check(BODY, PEER)['decision'], 'allow')
                token = SQLiteReplay(initial).issue(PEER)
                before = state_rows(path)
                ctx = multiprocessing.get_context('spawn')
                process = ctx.Process(target=migrate_and_exit, args=(path, committed))
                process.start()
                try:
                    process.join(20)
                    self.assertFalse(process.is_alive(), 'synthetic migration did not exit')
                    self.assertEqual(process.exitcode, 72 if committed else 71)
                finally:
                    if process.is_alive(): process.terminate(); process.join(15)
                with sqlite3.connect(path) as con:
                    self.assertEqual(con.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                self.assertTrue(before == state_rows(path), 'quota, matching and replay rows changed')
                allowed, rejected = (NEW, OLD) if committed else (OLD, NEW)
                with self.assertRaises(ValueError):
                    SQLiteEngine(path, rejected, SECRET, clock=lambda: 1000)
                restarted = SQLiteEngine(path, allowed, SECRET, clock=lambda: 1000)
                replay = SQLiteReplay(restarted)
                self.assertTrue(replay.consume(token, PEER))
                self.assertFalse(replay.consume(token, PEER))
                self.assertEqual(restarted.check(BODY, PEER)['decision'],
                                 'rate_limited' if committed else 'allow')
                self.assertEqual(restarted.check(BODY, PEER)['decision'], 'rate_limited')


if __name__ == '__main__': unittest.main(verbosity=2)
