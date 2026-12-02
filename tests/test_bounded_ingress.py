"""Bounded WSGI ingress component tests, synthetic response bodies only."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'integrations/wsgi'))
from archx_wsgi import ProtectedApplication
from archx_wsgi.ingress import _bounded_response, serve_bounded_unix


class BoundedIngressTests(unittest.TestCase):
    def start(self, status, headers, exc_info=None):
        self.started.append((status, headers))
        return self.written.append

    def setUp(self):
        self.started, self.written = [], []

    def app(self, inner):
        return ProtectedApplication(inner, resolve_principal=lambda e: 'synthetic',
            authorize=lambda p, op: True, evaluate=lambda e, p: {'decision': 'allow'},
            operation='synthetic.read', max_inflight=1, requests_per_second=100, burst=100)

    def test_stream_and_write_share_one_budget(self):
        def inner(env, start):
            write = start('200 OK', [('Content-Type', 'text/plain')])
            write(b'ab')
            return [b'c', b'de']
        protected = self.app(inner)
        result = _bounded_response(protected, 5)({}, self.start)
        self.assertEqual(self.written, [b'ab'])
        self.assertEqual(list(result), [b'c', b'de'])
        self.assertEqual(protected.active, 0)

    def test_too_large_stream_closes_and_releases_slot(self):
        class Response:
            closed = False
            def __iter__(self): return iter([b'abc', b'def'])
            def close(self): self.closed = True
        body = Response()
        def inner(env, start):
            start('200 OK', [])
            return body
        protected = self.app(inner)
        result = _bounded_response(protected, 5)({}, self.start)
        self.assertEqual(next(result), b'abc')
        with self.assertRaisesRegex(ValueError, 'byte limit'): next(result)
        self.assertTrue(body.closed)
        self.assertEqual(protected.active, 0)
        result.close()
        self.assertEqual(protected.active, 0)

    def test_close_before_iteration_releases_slot(self):
        protected = self.app(lambda env, start: [b'body'])
        result = _bounded_response(protected, 5)({}, self.start)
        self.assertEqual(protected.active, 1)
        result.close(); result.close()
        self.assertEqual(protected.active, 0)

    def test_header_length_and_type_checks_fail_before_publication(self):
        cases = [[('Content-Length', '6')], [('Content-Length', '1'), ('Content-Length', '1')],
                 [('Content-Length', '-1')], [('X-Test', 'v\r\nInjected: y')],
                 [('X-Test', 'x' * 16385)], [('X-Test', '\u2603')], [('X-Test', 3)]]
        for headers in cases:
            with self.subTest(headers=headers):
                def inner(env, start): start('200 OK', headers); return [b'']
                protected = self.app(inner)
                with self.assertRaises(ValueError): _bounded_response(protected, 5)({}, self.start)
                self.assertEqual(protected.active, 0)
                self.assertEqual(self.started, [])

    def test_write_and_nonbytes_errors_release_permit(self):
        def write_excess(env, start):
            start('200 OK', [])(b'123456')
            return []
        protected = self.app(write_excess)
        with self.assertRaises(ValueError): _bounded_response(protected, 5)({}, self.start)
        self.assertEqual(protected.active, 0)
        protected = self.app(lambda env, start: [bytearray(b'x')])
        response = _bounded_response(protected, 5)({}, self.start)
        with self.assertRaises(TypeError): next(response)
        self.assertEqual(protected.active, 0)

    def test_supported_entry_requires_explicit_uid_and_group(self):
        with patch('archx_wsgi.ingress.serve_unix') as serve:
            for uid, gid in ((None, 3), (3, None), (True, 3), (3, True), ('3', 3)):
                with self.subTest(uid=uid, gid=gid), self.assertRaises(ValueError):
                    serve_bounded_unix(object(), '/tmp/socket', proxy_uid=uid, socket_gid=gid)
            serve.assert_not_called()
            serve_bounded_unix('app', '/tmp/socket', proxy_uid=2, socket_gid=3)
            serve.assert_called_once_with('app', '/tmp/socket', proxy_uid=2, socket_gid=3, _response_limit=65536)


if __name__ == '__main__': unittest.main(verbosity=2)
