"""Experimental active schema-2 bridge with real historical code fixtures."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from legacy_schema_bridge import LegacyBridgeEngine, transition
from sqlite_engine import SQLiteEngine

SECRET = b'synthetic-bridge-secret-0123456789-abcdef'
SETTINGS = policy(override={'max_requests': 2, 'history_seconds': 60})
LEGACY = hashlib.sha256(b'synthetic-historical-client-input').hexdigest()
REQ = {'account': 'synthetic', 'signals': {'machine_id': LEGACY}}
HISTORICAL = Path(__file__).resolve().parent / 'fixtures/historical_schema2'


class BridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'state'

    def old(self, check=False):
        script = '''from engine import policy
from sqlite_engine import SQLiteEngine
import json,sys
e=SQLiteEngine(sys.argv[1], policy(override={'max_requests':2,'history_seconds':60}),
               b'synthetic-bridge-secret-0123456789-abcdef',clock=lambda:1000)
if sys.argv[2] == 'yes':
 print(json.dumps(e.check({'account':'synthetic','signals':{'machine_id':sys.argv[3]}},'192.0.2.1')))
'''
        return subprocess.run([sys.executable, '-c', script, str(self.path), 'yes' if check else 'no', LEGACY],
                              cwd=HISTORICAL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)

    def bridge(self):
        return LegacyBridgeEngine(self.path, SETTINGS, SECRET, clock=lambda: 1000)

    def rows(self):
        with sqlite3.connect(self.path) as con:
            return tuple(tuple(con.execute('SELECT * FROM ' + name + ' ORDER BY 1'))
                         for name in ('windows', 'observations', 'signals'))

    def test_active_upgrade_restart_and_rollback_preserve_charges_and_history(self):
        result = self.old(check=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)['decision'], 'allow')
        original_rows = self.rows()
        transition(self.path, SECRET, SETTINGS, to_bridge=True)
        self.assertEqual(self.rows(), original_rows)
        self.assertNotEqual(self.old().returncode, 0)
        with self.assertRaises(ValueError): SQLiteEngine(self.path, SETTINGS, SECRET)
        bridge = self.bridge()
        result = bridge.check(REQ, '192.0.2.1')
        self.assertEqual(result['decision'], 'allow')
        self.assertEqual(result['relation'], 'related')
        self.assertEqual(self.bridge().check(REQ, '192.0.2.1')['decision'], 'rate_limited')
        before_rollback = self.rows()
        transition(self.path, SECRET, SETTINGS, to_bridge=False)
        self.assertEqual(self.rows(), before_rollback)
        self.assertEqual(bridge.check(REQ, '192.0.2.1')['decision'], 'storage_error')
        result = self.old(check=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(json.loads(result.stdout)['decision'], 'rate_limited')

    def test_malformed_numeric_state_refuses_both_transition_directions(self):
        for to_bridge, table, column, value in (
                (True, 'windows', 'count', 0),
                (True, 'windows', 'start', float('inf')),
                (False, 'windows', 'count', 1.5),
                (False, 'observations', 'expires', 'invalid')):
            with self.subTest(to_bridge=to_bridge, table=table, column=column):
                self.path = Path(self.tmp.name) / f'case-{to_bridge}-{table}-{column}'
                result = self.old(check=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                if not to_bridge:
                    transition(self.path, SECRET, SETTINGS, to_bridge=True)
                with sqlite3.connect(self.path) as con:
                    con.execute(f'UPDATE {table} SET {column}=?', (value,))
                    metadata = tuple(con.execute('SELECT name,value FROM meta ORDER BY name'))
                before = self.rows()
                with self.assertRaisesRegex(ValueError, 'Invalid persistent numeric state'):
                    transition(self.path, SECRET, SETTINGS, to_bridge=to_bridge)
                self.assertEqual(self.rows(), before)
                with sqlite3.connect(self.path) as con:
                    self.assertEqual(tuple(con.execute('SELECT name,value FROM meta ORDER BY name')), metadata)

    def test_stale_bridge_stays_rejected_after_round_trip(self):
        self.assertEqual(self.old().returncode, 0)
        transition(self.path, SECRET, SETTINGS, to_bridge=True)
        stale = self.bridge()
        self.assertEqual(stale.check(REQ, '192.0.2.1')['decision'], 'allow')
        before = self.rows()
        transition(self.path, SECRET, SETTINGS, to_bridge=False)
        transition(self.path, SECRET, SETTINGS, to_bridge=True)
        self.assertEqual(before, self.rows())
        self.assertEqual(stale.check(REQ, '192.0.2.2')['decision'], 'storage_error')
        self.assertEqual(self.bridge().check(REQ, '192.0.2.1')['decision'], 'allow')

    def test_negative_started_old_writer_is_not_fenced(self):
        script = '''from engine import policy
from sqlite_engine import SQLiteEngine
import sys
e=SQLiteEngine(sys.argv[1], policy(override={'max_requests':2,'history_seconds':60}),
               b'synthetic-bridge-secret-0123456789-abcdef',clock=lambda:1000)
print('ready',flush=True)
sys.stdin.readline()
e.reject_malformed('192.0.2.7')
'''
        proc = subprocess.Popen([sys.executable, '-c', script, str(self.path)], cwd=HISTORICAL,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            self.assertEqual(proc.stdout.readline().strip(), 'ready')
            transition(self.path, SECRET, SETTINGS, to_bridge=True)
            output, errors = proc.communicate('continue\n', timeout=10)
            self.assertEqual(proc.returncode, 0, errors)
            self.assertTrue(self.rows()[0], 'old writer unexpectedly fenced')
        finally:
            if proc.poll() is None:
                proc.kill(); proc.communicate(timeout=5)

    def test_entropy_failure_leaves_historical_state_unchanged(self):
        self.assertEqual(self.old(check=True).returncode, 0)
        before = self.rows()
        with patch('policy_migration.secrets.token_hex', side_effect=OSError('entropy failure')):
            with self.assertRaises(OSError): transition(self.path, SECRET, SETTINGS, to_bridge=True)
        self.assertEqual(before, self.rows())
        self.assertEqual(self.old().returncode, 0)
        with self.assertRaises(ValueError): self.bridge()

    def test_invalid_secret_policy_direction_and_unknown_schema_rejected(self):
        self.assertEqual(self.old().returncode, 0)
        for key, setting, direction in ((b'wrong' * 8, SETTINGS, True),
                                        (SECRET, policy(override={'max_requests': 3}), True),
                                        (SECRET, SETTINGS, 1)):
            with self.subTest(direction=direction), self.assertRaises(ValueError):
                transition(self.path, key, setting, to_bridge=direction)
        with sqlite3.connect(self.path) as con: con.execute('CREATE TABLE unexpected(value)')
        with self.assertRaises(ValueError): transition(self.path, SECRET, SETTINGS, to_bridge=True)
        self.assertEqual(self.old().returncode, 0)

    def test_bridge_rejects_modern_raw_values_and_metadata_mutation(self):
        self.assertEqual(self.old().returncode, 0)
        transition(self.path, SECRET, SETTINGS, to_bridge=True)
        bridge = self.bridge()
        for request in ({'account':'test','signals':{'machine_id':'1234567890abcdef1234567890abcdef'}},
                        {'signals':{'machine_id':LEGACY}},
                        {'account':'test','signals':{'machine_id':LEGACY.upper()}}):
            with self.subTest(request=request), self.assertRaises(ValueError): bridge.check(request, '192.0.2.1')
        bridge.settings['max_requests'] = 3
        self.assertEqual(bridge.check(REQ, '192.0.2.1')['decision'], 'storage_error')

    def test_replay_or_unknown_extensions_refuse_rollback(self):
        self.assertEqual(self.old().returncode, 0)
        transition(self.path, SECRET, SETTINGS, to_bridge=True)
        from replay import SQLiteReplay
        SQLiteReplay(self.bridge()).issue('192.0.2.1')
        with self.assertRaises(ValueError): transition(self.path, SECRET, SETTINGS, to_bridge=False)
        self.assertEqual(self.bridge().check(REQ, '192.0.2.1')['decision'], 'allow')
        self.assertNotEqual(self.old().returncode, 0)

    def test_failure_after_first_metadata_update_rolls_back(self):
        self.assertEqual(self.old().returncode, 0)
        original = sqlite3.connect
        class Fault:
            def __init__(self, *args, **kwargs): self.connection = original(*args, **kwargs)
            def __getattr__(self, name): return getattr(self.connection, name)
            def execute(self, statement, *args):
                result = self.connection.execute(statement, *args)
                if statement.startswith('UPDATE meta'): raise sqlite3.OperationalError('synthetic fault')
                return result
        with patch('legacy_schema_bridge.sqlite3.connect', side_effect=Fault), self.assertRaises(sqlite3.OperationalError):
            transition(self.path, SECRET, SETTINGS, to_bridge=True)
        self.assertEqual(self.old().returncode, 0)
        with self.assertRaises(ValueError): self.bridge()


if __name__ == '__main__': unittest.main(verbosity=2)
