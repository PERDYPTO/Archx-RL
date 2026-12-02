"""Synthetic process-exit recovery checks for a local SQLite WAL store.

The child bypasses Python cleanup with os._exit. This is not a power-loss,
filesystem-durability, stale-backup or multi-host test.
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

SECRET = b'synthetic-process-exit-secret-only-1234567890'
PEER = '192.0.2.1'
SETTINGS = policy(override={'max_requests': 5})
BODY = {'signals': {'machine_id': synthetic_signal('machine_id', 'process-exit')}}


def child_exit_during_transaction(path, commit, pipe):
    # SQL deliberately changes two related tables in a single transaction;
    # no real device information, provider requests or credentials are used.
    con = sqlite3.connect(path, timeout=5, isolation_level=None)
    con.execute('BEGIN IMMEDIATE')
    con.execute('UPDATE windows SET count = count + 1')
    con.execute('DELETE FROM replay_challenges_v1')
    if commit:
        con.commit()
    pipe.send('ready')  # the transaction or commit completed before abrupt exit
    os._exit(23)


class SQLiteProcessExitTests(unittest.TestCase):
    def test_abrupt_exit_before_and_after_commit(self):
        for commit in (False, True):
            with self.subTest(committed=commit), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / 'state.sqlite'
                engine = SQLiteEngine(path, SETTINGS, SECRET, clock=lambda: 1000)
                self.assertEqual(engine.check(BODY, PEER)['decision'], 'allow')
                replay = SQLiteReplay(engine)
                token = replay.issue(PEER)
                with sqlite3.connect(path) as con:
                    self.assertEqual(con.execute('PRAGMA journal_mode').fetchone()[0], 'wal')
                    before = sorted(row[0] for row in con.execute('SELECT count FROM windows'))
                self.assertEqual(before, [1, 1])
                ctx = multiprocessing.get_context('spawn')
                parent, child = ctx.Pipe(duplex=False)
                process = ctx.Process(target=child_exit_during_transaction, args=(path, commit, child))
                process.start()
                child.close()
                try:
                    self.assertTrue(parent.poll(15), 'child did not reach the synthetic exit point')
                    self.assertEqual(parent.recv(), 'ready')
                    process.join(15)
                    self.assertFalse(process.is_alive(), 'child did not exit')
                    self.assertEqual(process.exitcode, 23)
                finally:
                    if process.is_alive():
                        process.terminate()
                        process.join(15)
                    parent.close()
                with sqlite3.connect(path) as con:
                    self.assertEqual(con.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
                    after = sorted(row[0] for row in con.execute('SELECT count FROM windows'))
                self.assertEqual(after, [2, 2] if commit else before)
                restarted = SQLiteEngine(path, SETTINGS, SECRET, clock=lambda: 1000)
                replay_after = SQLiteReplay(restarted)
                self.assertEqual(replay_after.consume(token, PEER), not commit)
                self.assertFalse(replay_after.consume(token, PEER))
                self.assertEqual(restarted.check(BODY, PEER)['decision'], 'allow')


if __name__ == '__main__': unittest.main(verbosity=2)
