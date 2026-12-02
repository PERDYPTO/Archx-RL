"""Synthetic sequential replay state-machine traces against both local stores.

This does not establish multi-host, concurrent, crash, clock-trust or provider
behavior. The reference stores semantic test tokens and canonical peer strings,
not production HMACs or SQL.
"""
import ipaddress
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from engine import policy
from replay import MemoryReplay, SQLiteReplay, ReplayUnavailable
from sqlite_engine import SQLiteEngine

SECRET = b'synthetic-replay-model-secret-only'


def peer_key(peer):
    address = ipaddress.ip_address(peer)
    return str(address.ipv4_mapped or address) if isinstance(address, ipaddress.IPv6Address) else str(address)


class Reference:
    def __init__(self, ttl, capacity, per_peer):
        self.ttl, self.capacity, self.per_peer = ttl, capacity, per_peer
        self.pending = {}

    def prune(self, now):
        self.pending = {token: item for token, item in self.pending.items() if item[1] > now}

    def issue(self, peer, token, now):
        peer = peer_key(peer)
        self.prune(now)
        if (len(self.pending) >= self.capacity or
                sum(item[0] == peer for item in self.pending.values()) >= self.per_peer or
                token in self.pending):
            return False
        self.pending[token] = (peer, now + self.ttl)
        return True

    def consume(self, peer, token, now):
        if len(token) != 43 or any(c not in '0123456789' for c in token):
            return False
        self.prune(now)
        if token not in self.pending or self.pending[token][0] != peer_key(peer):
            return False
        del self.pending[token]
        return True


def issue(store, peer, token):
    try:
        with patch('replay.secrets.token_urlsafe', return_value=token):
            actual = store.issue(peer)
        if actual != token:
            raise AssertionError('unexpected synthetic token')
        return True
    except ReplayUnavailable:
        return False


class ReplayModelTests(unittest.TestCase):
    def test_seeded_cross_backend_traces(self):
        observed = set()
        for seed in range(10):
            with self.subTest(seed=seed), tempfile.TemporaryDirectory() as tmp:
                rng = random.Random(seed)
                clock = [1000.0]
                ref = Reference(ttl=5, capacity=7, per_peer=3)
                memory = MemoryReplay(SECRET, lambda: clock[0], ttl=5, capacity=7, per_peer=3)
                path = Path(tmp) / 'state.sqlite'
                def restart():
                    engine = SQLiteEngine(path, policy(), SECRET, clock=lambda: clock[0])
                    return SQLiteReplay(engine, ttl=5, capacity=7, per_peer=3)
                disk = restart()
                peers = ('192.0.2.1', '::ffff:192.0.2.1', '192.0.2.2', '2001:db8::1')
                tokens = []
                for step in range(200):
                    op = rng.randrange(10)
                    peer = rng.choice(peers)
                    if op < 4:
                        # Sometimes collide with an earlier generated token. The
                        # allocator must fail if that token remains outstanding.
                        token = (rng.choice(tokens) if tokens and rng.randrange(4) == 0
                                 else f'{seed * 1000 + step:043d}')
                        tokens.append(token)
                        expected = ref.issue(peer, token, clock[0])
                        observed.add('issue' if expected else 'issue-unavailable')
                        for name, store in (('memory', memory), ('sqlite', disk)):
                            self.assertEqual(issue(store, peer, token), expected, (seed, step, name, 'issue'))
                    elif op < 7:
                        token = rng.choice(tokens) if tokens and rng.randrange(5) else 'malformed'
                        expected = ref.consume(peer, token, clock[0])
                        observed.add('consume' if expected else 'consume-rejected')
                        for name, store in (('memory', memory), ('sqlite', disk)):
                            self.assertEqual(store.consume(token, peer), expected, (seed, step, name, 'consume'))
                    elif op == 7:
                        clock[0] += rng.choice((0.25, 1, 5, 6))
                        observed.add('advance')
                    elif op == 8:
                        disk = restart()
                        observed.add('restart')
                    else:
                        ref.prune(clock[0])
                        for name, store in (('memory', memory), ('sqlite', disk)):
                            self.assertEqual(store.cleanup_expired(), {'challenges_pending': False},
                                             (seed, step, name, 'cleanup'))
                        observed.add('cleanup')
        self.assertEqual(observed, {'issue', 'issue-unavailable', 'consume', 'consume-rejected',
                                    'advance', 'restart', 'cleanup'})

    def test_collision_peer_limit_capacity_and_exact_expiry(self):
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as tmp:
            engine = SQLiteEngine(Path(tmp) / 'state.sqlite', policy(), SECRET, clock=lambda: clock[0])
            stores = (MemoryReplay(SECRET, lambda: clock[0], ttl=5, capacity=3, per_peer=2),
                      SQLiteReplay(engine, ttl=5, capacity=3, per_peer=2))
            one, two, three, four = (f'{n:043d}' for n in range(1, 5))
            for store in stores:
                self.assertTrue(issue(store, '192.0.2.1', one))
                self.assertFalse(issue(store, '192.0.2.2', one))  # collision, not capacity
                self.assertTrue(issue(store, '::ffff:192.0.2.1', two))
                self.assertFalse(issue(store, '192.0.2.1', three))  # same canonical peer
                self.assertTrue(issue(store, '192.0.2.2', three))
                self.assertFalse(issue(store, '2001:db8::1', four))  # global capacity
                self.assertFalse(store.consume(one, '192.0.2.2'))
                self.assertTrue(store.consume(one, '::ffff:192.0.2.1'))
                self.assertFalse(store.consume(one, '192.0.2.1'))
            clock[0] += 5  # exact expiry, not one tick after
            for store in stores:
                self.assertFalse(store.consume(two, '192.0.2.1'))
                self.assertFalse(store.consume(three, '192.0.2.2'))
                self.assertTrue(issue(store, '192.0.2.1', four))

    def test_clock_failure_preserves_pending_challenge(self):
        clock = [1000.0]
        with tempfile.TemporaryDirectory() as tmp:
            engine = SQLiteEngine(Path(tmp) / 'state.sqlite', policy(), SECRET, clock=lambda: clock[0])
            stores = (MemoryReplay(SECRET, lambda: clock[0], ttl=5), SQLiteReplay(engine, ttl=5))
            tokens = []
            for index, store in enumerate(stores):
                token = f'{index:043d}'
                self.assertTrue(issue(store, '192.0.2.1', token))
                tokens.append(token)
            clock[0] = float('nan')
            for store, token in zip(stores, tokens):
                with self.assertRaises(ReplayUnavailable): store.consume(token, '192.0.2.1')
                with self.assertRaises(ReplayUnavailable): store.issue('192.0.2.1')
            clock[0] = 1000.0
            for store, token in zip(stores, tokens):
                self.assertTrue(store.consume(token, '::ffff:192.0.2.1'))
                self.assertFalse(store.consume(token, '192.0.2.1'))


if __name__ == '__main__': unittest.main(verbosity=2)
