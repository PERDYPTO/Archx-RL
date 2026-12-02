"""Optional real-PostgreSQL experiments; never a production certification.

Run only against a disposable, isolated synthetic loopback database via an
explicit opt-in. SQL/driver exceptions and connection details must not be logged.
"""
import hashlib
import multiprocessing
import os
import random
import socket
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import postgres_atomic_research as experiment
from postgres_history_model import Event, has_linearization
from postgres_commit_drop_proxy import CommitDropProxy


def h(value): return hashlib.sha256(value.encode('ascii')).hexdigest()


def fixture_connect():
    if os.environ.get('ARCHX_ENABLE_POSTGRES_RESEARCH') != '1':
        raise RuntimeError('explicit test opt-in required')
    port = int(os.environ.get('ARCHX_TEST_POSTGRES_PORT', '5432'))
    if not 1024 <= port <= 65535: raise ValueError('invalid fixture port')
    import psycopg
    # Fixed test-only account and loopback endpoint. Never point this fixture at
    # a real database; its tests deliberately modify and delete synthetic rows.
    return psycopg.connect(host='127.0.0.1', port=port, user='archx_test',
                           password='synthetic-test-only', dbname='archx_test', connect_timeout=3)


def process_admit(domain, index, barrier, queue):
    barrier.wait(20)
    result = experiment.admit(fixture_connect, domain, h('op-' + str(index)), h('peer'), h('nonce-' + str(index)),
                              {h('shared-ip'): 5, h('shared-device'): 5}, 120, 120)
    queue.put(result)


class OfflineTests(unittest.TestCase):
    def test_validation_and_failure_are_fixed_categories(self):
        def down(): raise RuntimeError('private-marker')
        self.assertEqual(experiment.issue(down, h('d'), h('p'), h('n'), 10), 'unavailable')
        self.assertEqual(experiment.issue(down, 'not-a-digest', h('p'), h('n'), 10), 'invalid')
        self.assertEqual(experiment.admit(down, h('d'), h('o'), h('p'), h('n'), {h('b'): 2}, 10, 10), 'unavailable')
        self.assertEqual(experiment.admit(down, h('d'), h('o'), h('p'), h('n'), {h('b'): True}, 10, 10), 'invalid')


    def test_history_checker_accepts_overlap_and_rejects_impossible_history(self):
        initial = (frozenset({'n'}), 0, {})
        final = (frozenset(), 1, {'a': 'allowed', 'b': 'invalid_nonce'})
        a = Event('admit', 'a', 'n', 1, 4, 'allowed')
        b = Event('admit', 'b', 'n', 2, 3, 'invalid_nonce')
        self.assertTrue(has_linearization([a, b], initial, final))
        # The second call cannot observe consumption by a later real-time call.
        b = Event('admit', 'b', 'n', 1, 2, 'invalid_nonce')
        a = Event('admit', 'a', 'n', 3, 4, 'allowed')
        self.assertFalse(has_linearization([a, b], initial, final))
        self.assertFalse(has_linearization([a], initial, (frozenset(), 0, {'a': 'allowed'})))


@unittest.skipUnless(os.environ.get('ARCHX_ENABLE_POSTGRES_RESEARCH') == '1', 'isolated PostgreSQL fixture not enabled')
class PostgreSQLTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import psycopg
        cls.psycopg = psycopg
        # Every class run uses a disposable isolated domain; do not log its DSN.
        cls.domain = h('synthetic-domain-' + str(os.getpid()))
        cls.connect = staticmethod(fixture_connect)
        experiment.initialize(cls.connect)

    def setUp(self):
        with self.connect() as con:
            con.execute('DELETE FROM archx_research_state WHERE domain = %s', (self.domain,))

    @classmethod
    def tearDownClass(cls):
        with cls.connect() as con:
            con.execute('DELETE FROM archx_research_state WHERE domain = %s', (cls.domain,))

    def read_state(self):
        with self.connect() as con:
            return con.execute('SELECT payload FROM archx_research_state WHERE domain = %s', (self.domain,)).fetchone()[0]

    def test_concurrent_processes_share_quota_and_replay(self):
        peer = h('peer')
        for i in range(12):
            self.assertEqual(experiment.issue(self.connect, self.domain, peer, h('nonce-' + str(i)), 120), 'issued')
        ctx = multiprocessing.get_context('spawn')
        barrier, queue = ctx.Barrier(12), ctx.Queue()
        processes = [ctx.Process(target=process_admit, args=(self.domain, i, barrier, queue)) for i in range(12)]
        for process in processes: process.start()
        try:
            results = [queue.get(timeout=45) for _ in processes]
            for process in processes:
                process.join(15)
                self.assertEqual(process.exitcode, 0)
        finally:
            for process in processes:
                if process.is_alive(): process.terminate(); process.join(15)
            queue.close(); queue.join_thread()
        self.assertEqual(results.count('allowed'), 5)
        self.assertEqual(results.count('rate_limited'), 7)
        state = self.read_state()
        self.assertEqual(state['windows'][h('shared-ip')]['count'], 5)
        self.assertEqual(state['windows'][h('shared-device')]['count'], 5)
        self.assertEqual(len(state['nonces']), 7)
        self.assertEqual(len(state['receipts']), 12)

    def test_concurrent_duplicate_operation_returns_one_charge(self):
        peer, nonce, op = h('peer'), h('nonce'), h('op')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        def check(_):
            return experiment.admit(self.connect, self.domain, op, peer, nonce, {h('ip'): 3, h('device'): 3}, 120, 120)
        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(check, range(10)))
        self.assertEqual(results, ['allowed'] * 10)
        state = self.read_state()
        self.assertEqual(state['windows'][h('ip')]['count'], 1)
        self.assertEqual(state['windows'][h('device')]['count'], 1)
        self.assertEqual(len(state['receipts']), 1)
        self.assertEqual(experiment.admit(self.connect, self.domain, op, peer, nonce, {h('ip'): 2}, 120, 120), 'conflict')
        self.assertEqual(experiment.admit(self.connect, self.domain, h('other-op'), peer, nonce, {h('ip'): 3}, 120, 120), 'invalid_nonce')

    def test_concurrent_histories_match_bounded_sequential_model(self):
        peer, first, second, bucket = h('peer'), h('first'), h('second'), h('bucket')
        specs = [('issue', '', second), ('issue', '', first),
                 ('admit', h('a'), first), ('admit', h('a'), second),
                 ('admit', h('b'), first), ('admit', h('c'), second)]
        for seed in range(12):
            with self.subTest(seed=seed):
                with self.connect() as con:
                    con.execute('DELETE FROM archx_research_state WHERE domain=%s', (self.domain,))
                self.assertEqual(experiment.issue(self.connect, self.domain, peer, first, 300), 'issued')
                shuffled = specs[:]
                random.Random(seed).shuffle(shuffled)
                barrier = threading.Barrier(len(shuffled))
                def invoke(item):
                    index, (kind, operation, nonce) = item
                    barrier.wait(timeout=15)
                    # Different reproducible offsets encourage varied overlap.
                    time.sleep(((seed * 17 + index * 7) % 5) / 1000)
                    start = time.monotonic_ns()
                    if kind == 'issue':
                        result = experiment.issue(self.connect, self.domain, peer, nonce, 300)
                    else:
                        result = experiment.admit(self.connect, self.domain, operation, peer, nonce,
                                                  {bucket: 2}, 300, 300)
                    return Event(kind, operation, nonce, start, time.monotonic_ns(), result)
                with ThreadPoolExecutor(max_workers=len(shuffled)) as pool:
                    events = list(pool.map(invoke, enumerate(shuffled)))
                state = self.read_state()
                self.assertTrue(set(state['windows']).issubset({bucket}))
                self.assertTrue(all(value['peer'] == peer for value in state['nonces'].values()))
                count = state['windows'].get(bucket, {}).get('count', 0)
                final = (frozenset(state['nonces']), count,
                         {key: value['result'] for key, value in state['receipts'].items()})
                self.assertTrue(has_linearization(events, (frozenset({first}), 0, {}), final),
                                'synthetic history has no real-time-consistent model ordering')

    def test_ambiguous_commit_retry_uses_receipt_without_second_charge(self):
        peer, nonce, operation = h('peer'), h('nonce'), h('operation')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        factory = self.connect
        class AmbiguousCommit:
            def __enter__(self):
                self.con = factory()
                return self.con.__enter__()
            def __exit__(self, kind, value, traceback):
                self.con.__exit__(kind, value, traceback)
                if kind is None: raise OSError('synthetic lost commit response')
        args = (self.domain, operation, peer, nonce, {h('ip'): 2, h('device'): 2}, 120, 120)
        self.assertEqual(experiment.admit(AmbiguousCommit, *args), 'unavailable')
        self.assertEqual(experiment.admit(self.connect, *args), 'allowed')
        state = self.read_state()
        self.assertEqual(state['windows'][h('ip')]['count'], 1)
        self.assertEqual(state['windows'][h('device')]['count'], 1)
        self.assertEqual(len(state['receipts']), 1)

    def test_tcp_commit_response_loss_retry_does_not_double_charge(self):
        peer, nonce, operation = h('peer'), h('nonce'), h('operation')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        database_port = int(os.environ.get('ARCHX_TEST_POSTGRES_PORT', '5432'))
        args = (self.domain, operation, peer, nonce, {h('ip'): 2, h('device'): 2}, 120, 120)
        with CommitDropProxy(database_port) as proxy:
            def proxied():
                # TLS disabled only on this synthetic loopback fixture so that
                # the proxy can identify COMMIT. Never use real credentials.
                return self.psycopg.connect(host='127.0.0.1', port=proxy.port, user='archx_test',
                                            password='synthetic-test-only', dbname='archx_test',
                                            sslmode='disable', connect_timeout=3)
            self.assertEqual(experiment.admit(proxied, *args), 'unavailable')
        committed = self.read_state()
        self.assertEqual(committed['windows'][h('ip')]['count'], 1)
        self.assertEqual(committed['windows'][h('device')]['count'], 1)
        self.assertNotIn(nonce, committed['nonces'])
        self.assertEqual(committed['receipts'][operation]['result'], 'allowed')
        self.assertEqual(experiment.admit(self.connect, *args), 'allowed')
        state = self.read_state()
        self.assertEqual(state['windows'][h('ip')]['count'], 1)
        self.assertEqual(state['windows'][h('device')]['count'], 1)
        self.assertNotIn(nonce, state['nonces'])
        self.assertEqual(len(state['receipts']), 1)

    def test_database_connection_lost_before_commit_can_be_retried(self):
        peer, nonce, operation = h('peer'), h('nonce'), h('operation')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        factory = self.connect
        class LostConnection:
            def __enter__(self):
                self.con = factory()
                self.pid = self.con.execute('SELECT pg_backend_pid()').fetchone()[0]
                return self.con.__enter__()
            def __exit__(self, kind, value, traceback):
                with factory() as terminator:
                    if not terminator.execute('SELECT pg_terminate_backend(%s)', (self.pid,)).fetchone()[0]:
                        raise RuntimeError('synthetic backend termination failed')
                return self.con.__exit__(kind, value, traceback)
        args = (self.domain, operation, peer, nonce, {h('ip'): 2, h('device'): 2}, 120, 120)
        self.assertEqual(experiment.admit(LostConnection, *args), 'unavailable')
        self.assertEqual(experiment.admit(self.connect, *args), 'allowed')
        state = self.read_state()
        self.assertEqual(state['windows'][h('ip')]['count'], 1)
        self.assertEqual(state['windows'][h('device')]['count'], 1)
        self.assertEqual(len(state['receipts']), 1)

    def test_stale_snapshot_can_resurrect_a_consumed_nonce(self):
        # Negative evidence: PostgreSQL transactions alone do not fence an
        # operator-restored or asynchronously replicated old database state.
        peer, nonce = h('peer'), h('nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        snapshot = self.read_state()
        self.assertEqual(experiment.admit(self.connect, self.domain, h('first-op'), peer, nonce,
                                          {h('ip'): 2}, 120, 120), 'allowed')
        with self.connect() as con:
            from psycopg.types.json import Jsonb
            con.execute('UPDATE archx_research_state SET payload=%s WHERE domain=%s', (Jsonb(snapshot), self.domain))
        self.assertEqual(experiment.admit(self.connect, self.domain, h('second-op'), peer, nonce,
                                          {h('ip'): 2}, 120, 120), 'allowed')

    def test_failed_checks_do_not_charge_or_consume(self):
        peer, nonce = h('peer'), h('nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        self.assertEqual(experiment.admit(self.connect, self.domain, h('wrong'), h('other-peer'), nonce,
                                          {h('ip'): 1}, 120, 120), 'invalid_nonce')
        self.assertEqual(len(self.read_state()['windows']), 0)
        self.assertEqual(experiment.admit(self.connect, self.domain, h('ok'), peer, nonce,
                                          {h('ip'): 1}, 120, 120), 'allowed')
        next_nonce = h('next-nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, next_nonce, 120), 'issued')
        # A rate-limited operation must not consume the nonce or partially charge a new second bucket.
        self.assertEqual(experiment.admit(self.connect, self.domain, h('blocked'), peer, next_nonce,
                                          {h('ip'): 1, h('new-device'): 5}, 120, 120), 'rate_limited')
        state = self.read_state()
        self.assertIn(next_nonce, state['nonces'])
        self.assertNotIn(h('new-device'), state['windows'])
        # A changed limit cannot silently reset an active window.
        self.assertEqual(experiment.admit(self.connect, self.domain, h('changed'), peer, next_nonce,
                                          {h('ip'): 2}, 120, 120), 'unavailable')
        self.assertEqual(self.read_state()['windows'][h('ip')]['count'], 1)

    def test_expired_nonce_and_invalid_state_fail_closed(self):
        peer, nonce = h('peer'), h('nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        with self.connect() as con:
            con.execute("UPDATE archx_research_state SET payload = jsonb_set(payload, %s, '0'::jsonb) WHERE domain=%s",
                        (['nonces', nonce, 'expires'], self.domain))
        self.assertEqual(experiment.admit(self.connect, self.domain, h('expired'), peer, nonce,
                                          {h('ip'): 2}, 120, 120), 'invalid_nonce')
        live = h('live')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, live, 120), 'issued')
        with self.connect() as con:
            con.execute("UPDATE archx_research_state SET payload = jsonb_set(payload, %s, '\"bad\"'::jsonb) WHERE domain=%s",
                        (['nonces', live, 'expires'], self.domain))
        self.assertEqual(experiment.admit(self.connect, self.domain, h('corrupt'), peer, live,
                                          {h('ip'): 2}, 120, 120), 'unavailable')
        self.assertEqual(self.read_state()['nonces'][live]['expires'], 'bad')

    def test_oversized_state_is_not_fetched_or_committed(self):
        peer, nonce = h('peer'), h('nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        with self.connect() as con:
            size = con.execute('SELECT octet_length(payload::text) FROM archx_research_state WHERE domain=%s',
                               (self.domain,)).fetchone()[0]
        with patch.object(experiment, 'MAX_PAYLOAD_BYTES', size + 10):
            self.assertEqual(experiment.issue(self.connect, self.domain, peer, h('extra'), 120), 'unavailable')
        self.assertNotIn(h('extra'), self.read_state()['nonces'])
        with self.connect() as con:
            con.execute("UPDATE archx_research_state SET payload = payload || jsonb_build_object('oversized', %s::text) WHERE domain=%s",
                        ('x' * (experiment.MAX_PAYLOAD_BYTES + 1), self.domain))
        queries = []
        factory = self.connect
        class Observe:
            def __enter__(self):
                self.con = factory()
                self.con.__enter__()
                return self
            def execute(self, sql, *args):
                queries.append(sql)
                return self.con.execute(sql, *args)
            def __exit__(self, *args): return self.con.__exit__(*args)
        self.assertEqual(experiment.issue(Observe, self.domain, peer, h('extra'), 120), 'unavailable')
        self.assertFalse(any(sql.startswith('SELECT payload FROM ') for sql in queries))
        self.assertIn(nonce, self.read_state()['nonces'])

    def test_backward_clock_sample_fails_closed_without_erasing_state(self):
        peer, nonce = h('peer'), h('nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        original = self.read_state()['last_time']
        with self.connect() as con:
            from psycopg.types.json import Jsonb
            # A stored future sample simulates a clock moving backwards. It is
            # synthetic state in an isolated fixture, not a real host clock edit.
            con.execute('UPDATE archx_research_state SET payload=jsonb_set(payload, %s, %s) WHERE domain=%s',
                        (['last_time'], Jsonb(original + 3600), self.domain))
        args = (self.domain, h('op'), peer, nonce, {h('ip'): 2}, 120, 120)
        self.assertEqual(experiment.admit(self.connect, *args), 'unavailable')
        self.assertIn(nonce, self.read_state()['nonces'])
        self.assertEqual(len(self.read_state()['windows']), 0)
        with self.connect() as con:
            from psycopg.types.json import Jsonb
            con.execute('UPDATE archx_research_state SET payload=jsonb_set(payload, %s, %s) WHERE domain=%s',
                        (['last_time'], Jsonb(original), self.domain))
        self.assertEqual(experiment.admit(self.connect, *args), 'allowed')
        self.assertEqual(experiment.admit(self.connect, self.domain, h('other'), peer, nonce,
                                          {h('ip'): 2}, 120, 120), 'invalid_nonce')

    def test_locked_or_unreachable_database_fails_closed_then_recovers(self):
        peer, nonce = h('peer'), h('nonce')
        self.assertEqual(experiment.issue(self.connect, self.domain, peer, nonce, 120), 'issued')
        with self.connect() as holder:
            holder.execute('SELECT payload FROM archx_research_state WHERE domain=%s FOR UPDATE', (self.domain,))
            result = experiment.admit(self.connect, self.domain, h('op'), peer, nonce, {h('ip'): 1}, 120, 120)
            self.assertEqual(result, 'unavailable')
        self.assertEqual(experiment.admit(self.connect, self.domain, h('op'), peer, nonce,
                                          {h('ip'): 1}, 120, 120), 'allowed')
        # Connect to a freshly closed loopback socket: no external host is contacted.
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0)); port = listener.getsockname()[1]
        def unreachable(): return self.psycopg.connect(host='127.0.0.1', port=port, connect_timeout=1)
        self.assertEqual(experiment.admit(unreachable, self.domain, h('new'), peer, h('newnonce'),
                                          {h('ip'): 1}, 120, 120), 'unavailable')


if __name__ == '__main__': unittest.main(verbosity=2)
