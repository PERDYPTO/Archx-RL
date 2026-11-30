"""Opt-in, redacted Siteverify diagnostic using a deliberately invalid secret.

A fresh token is read interactively; no real secret is requested. Only fixed,
allowlisted diagnostic fields are printed, never response bodies or exceptions.
This tests the provider response, not the application adapter's behavior.
"""
import getpass
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from security import NoRedirect, Turnstile
from turnstile_staging import ObservedOpener

_ERRORS = ('invalid-input-secret', 'missing-input-secret', 'invalid-input-response',
           'missing-input-response', 'timeout-or-duplicate', 'bad-request', 'internal-error')
_STATUSES = (200, 400, 401, 403, 404, 429, 500, 502, 503, 504)


def diagnose(token, opener):
    if type(token) is not str or not 1 <= len(token) <= 2048:
        raise ValueError('invalid input')
    data = urllib.parse.urlencode({'secret': 'archx_synthetic_invalid_secret', 'response': token}).encode()
    request = urllib.request.Request('https://challenges.cloudflare.com/turnstile/v0/siteverify', data=data,
                                     headers={'Content-Type': 'application/x-www-form-urlencoded',
                                              'User-Agent': 'archx-demo'})
    result = {'transport': 'failed', 'status': 'none', 'body': 'unavailable',
              'success': 'unknown', 'errors': 'unknown'}
    try:
        try:
            response = opener.open(request, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            result['transport'] = 'response'
            status = response.status
            result['status'] = str(status) if type(status) is int and status in _STATUSES else 'other'
            raw = response.read(16385)
        if len(raw) > 16384:
            result['body'] = 'too-large'
            return result
        try:
            doc = json.loads(raw)
        except (ValueError, UnicodeError):
            result['body'] = 'not-json'
            return result
        if type(doc) is not dict:
            result['body'] = 'not-object'
            return result
        result['body'] = 'json-object'
        if type(doc.get('success')) is bool:
            result['success'] = 'true' if doc['success'] else 'false'
        codes = doc.get('error-codes')
        if type(codes) is list:
            # Only a fixed list of public provider codes may reach output.
            result['errors'] = ','.join(code for code in _ERRORS if code in codes)
            if any(type(code) is not str or code not in _ERRORS for code in codes):
                result['errors'] += (',' if result['errors'] else '') + 'other'
            if not result['errors']:
                result['errors'] = 'none'
    except Exception:
        pass
    return result


def check_invalid_secret(token, opener):
    if type(token) is not str or not 1 <= len(token) <= 2048:
        raise ValueError('invalid input')
    host, action = 'archx-staging-check.invalid', 'archx_staging'
    observed = ObservedOpener(opener, host, action)
    verifier = Turnstile('synthetic-site', 'archx_synthetic_invalid_secret', host, action, opener=observed)
    return verifier.verify(token) == 'unavailable' and observed.invalid_secret is True


def main(argv=None):
    if argv is None: argv = sys.argv[1:]
    if argv not in (['--enable-invalid-secret-diagnostic'], ['--enable-invalid-secret-check']):
        print('Explicit invalid-secret opt-in is required.', file=sys.stderr)
        return 2
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        print('A trusted interactive terminal is required.', file=sys.stderr)
        return 2
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            token = getpass.getpass('Paste one fresh token (hidden): ')
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        if argv == ['--enable-invalid-secret-check']:
            ok = check_invalid_secret(token, opener)
            print('provider_invalid_secret: ' + ('pass' if ok else 'fail'))
            return 0 if ok else 1
        result = diagnose(token, opener)
    except (Exception, KeyboardInterrupt):
        print('Diagnostic failed; details withheld.', file=sys.stderr)
        return 2
    for key in ('transport', 'status', 'body', 'success', 'errors'):
        print(key + ': ' + result[key])
    return 0 if result['transport'] == 'response' else 1


if __name__ == '__main__':
    raise SystemExit(main())
