"""Offline, synthetic tests for redacted invalid-secret diagnostics."""
import contextlib
import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import turnstile_invalid_secret_diagnostic as diagnostic


class Response:
    def __init__(self, body, status=200): self.body, self.status = body, status
    def __enter__(self): return self
    def __exit__(self, *_args): pass
    def read(self, size): return self.body[:size]


class Opener:
    def __init__(self, response): self.response = response
    def open(self, request, timeout):
        self.assertions = (request.data, timeout)
        if isinstance(self.response, Exception): raise self.response
        return self.response


class Terminal(io.StringIO):
    def isatty(self): return True


class DiagnosticTests(unittest.TestCase):
    def test_allowlisted_codes_and_no_sensitive_response_data(self):
        response = Response(json.dumps({'success': False, 'error-codes': ['invalid-input-secret',
            'private-secret-marker'], 'hostname': 'staging-secret-host'}).encode())
        opener = Opener(response)
        result = diagnostic.diagnose('synthetic-private-token', opener)
        self.assertEqual(result, {'transport': 'response', 'status': '200', 'body': 'json-object',
                                  'success': 'false', 'errors': 'invalid-input-secret,other'})
        self.assertNotIn('synthetic-private-token', str(result))
        self.assertNotIn('private-secret-marker', str(result))
        self.assertEqual(opener.assertions[1], 5)
        self.assertIn(b'archx_synthetic_invalid_secret', opener.assertions[0])

    def test_http_error_body_is_observed_but_not_echoed(self):
        body = io.BytesIO(b'{"success":false,"error-codes":["invalid-input-secret"]}')
        error = urllib.error.HTTPError('https://private.invalid/', 400, 'private', {}, body)
        result = diagnostic.diagnose('private-token', Opener(error))
        self.assertEqual(result['transport'], 'response')
        self.assertEqual(result['status'], '400')
        self.assertEqual(result['errors'], 'invalid-input-secret')
        self.assertNotIn('private', str(result))

    def test_one_token_check_uses_adapter_and_http_error_evidence(self):
        def http_error(code, body):
            return urllib.error.HTTPError('https://private.invalid/', code, 'private', {}, io.BytesIO(body))
        expected = b'{"success":false,"error-codes":["invalid-input-secret"]}'
        self.assertTrue(diagnostic.check_invalid_secret('private-token', Opener(http_error(400, expected))))
        self.assertFalse(diagnostic.check_invalid_secret('private-token', Opener(http_error(500, expected))))
        self.assertFalse(diagnostic.check_invalid_secret('private-token', Opener(OSError('private'))))
        self.assertTrue(diagnostic.check_invalid_secret('private-token', Opener(Response(expected))))

    def test_unexpected_responses_and_exceptions_are_bounded(self):
        for response, expected in ((Response(b'private-invalid-json'), 'not-json'),
                                   (Response(b'x' * 20000), 'too-large'),
                                   (Response(b'[]'), 'not-object')):
            result = diagnostic.diagnose('private-token', Opener(response))
            self.assertEqual(result['body'], expected)
            self.assertNotIn('private', str(result))
        result = diagnostic.diagnose('private-token', Opener(OSError('private')))
        self.assertEqual(result['transport'], 'failed')
        self.assertNotIn('private', str(result))
        with self.assertRaises(ValueError): diagnostic.diagnose('', Opener(None))

    def test_opt_in_tty_and_hidden_input(self):
        out, err = io.StringIO(), Terminal()
        with patch.object(sys, 'stdin', Terminal()), contextlib.redirect_stdout(out), \
             contextlib.redirect_stderr(err), patch.object(diagnostic.getpass, 'getpass', return_value='private-token'), \
             patch.object(diagnostic.urllib.request, 'build_opener', return_value=Opener(Response(b'{"success":false}'))):
            self.assertEqual(diagnostic.main(['--enable-invalid-secret-diagnostic']), 0)
        self.assertNotIn('private-token', out.getvalue() + err.getvalue())
        with patch.object(sys, 'stdin', io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(diagnostic.main(['--enable-invalid-secret-diagnostic']), 2)
            self.assertEqual(diagnostic.main([]), 2)


if __name__ == '__main__': unittest.main(verbosity=2)
