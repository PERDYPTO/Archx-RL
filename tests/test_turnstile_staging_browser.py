"""Synthetic tests for the manually approved staging-browser harness."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
import turnstile_staging_browser as browser
from security import Turnstile
from turnstile_network_fault import ControlledFaultOpener

VALUES = {'SITEKEY': 'synthetic-sitekey', 'SECRET': 'private-secret-marker',
          'HOSTNAME': 'staging.example.invalid', 'ACTION': 'staging_action',
          'URL': 'https://staging.example.invalid/archx-stage/index.html'}
TOKENS = ['fresh-one', 'fresh-two', 'fresh-three', 'fresh-four']


class BrowserStagingTests(unittest.TestCase):
    def test_only_matching_https_fixture_url_is_accepted(self):
        self.assertEqual(browser.validate_config(VALUES), VALUES['HOSTNAME'])
        for path in ('/', '/archx-stage/'):
            self.assertEqual(browser.validate_config({**VALUES, 'URL': 'https://staging.example.invalid' + path}),
                             VALUES['HOSTNAME'])
        bad_urls = ('http://staging.example.invalid/a', 'https://other.example.invalid/a',
                    'https://user@staging.example.invalid/a', 'https://staging.example.invalid:444/a',
                    'https://staging.example.invalid/a?token=secret',
                    'https://staging.example.invalid/a#fragment',
                    'https://staging.example.invalid/a\n', 'https://staging.example.invalid')
        for url in bad_urls:
            with self.subTest(url=url), self.assertRaises((ValueError, TypeError)):
                browser.validate_config({**VALUES, 'URL': url})
        with self.assertRaises(ValueError):
            browser.validate_config({**VALUES, 'HOSTNAME': '127.0.0.1', 'URL': 'https://127.0.0.1/a'})

    def test_browser_network_allowlist_is_exact_and_tls_only(self):
        host = VALUES['HOSTNAME']
        for url in (VALUES['URL'], 'https://challenges.cloudflare.com/turnstile/v0/api.js',
                    'https://hagen.challenges.cloudflare.com/', 'https://brunhild.challenges.cloudflare.com:443/'):
            with self.subTest(url=url): self.assertTrue(browser.allowed_browser_request(url, host))
        for url in ('http://challenges.cloudflare.com/', 'https://challenges.cloudflare.com:444/',
                    'https://unlisted.challenges.cloudflare.com/', 'https://hagen.challenges.cloudflare.com.attacker.invalid/',
                    'https://user@challenges.cloudflare.com/', 'https://other.example.invalid/', 'https://[invalid'):
            with self.subTest(url=url): self.assertFalse(browser.allowed_browser_request(url, host))

    def test_network_diagnostics_keep_only_fixed_roles_and_values(self):
        flags = dict.fromkeys(browser._NETWORK_FLAGS, False)
        browser.record_provider_failure('https://hagen.challenges.cloudflare.com/private-secret-marker',
                                        'net::ERR_NAME_NOT_RESOLVED', flags)
        browser.record_provider_failure('https://challenges.cloudflare.com/private-secret-marker',
                                        'private-secret-marker', flags)
        browser.record_provider_response('https://challenges.cloudflare.com/private-secret-marker', 401, flags)
        browser.record_provider_response('https://other.example.invalid/private-secret-marker', 503, flags)
        for key in ('provider-request-failed', 'provider-failed-apex', 'provider-failed-hagen',
                    'provider-error-dns', 'provider-error-other', 'provider-http-401', 'provider-http-4xx'):
            self.assertTrue(flags[key], key)
        self.assertFalse(flags['provider-http-503'])
        self.assertNotIn('private-secret-marker', str(flags))
        self.assertEqual(browser.provider_role('https://challenges.cloudflare.com.attacker.invalid/'), None)

    def test_browser_child_environment_excludes_secrets_and_restores_on_failure(self):
        original = {'PATH': '/synthetic/path', 'HOME': '/synthetic/home',
                    'ARCHX_STAGING_SECRET': 'private-secret-marker', 'DEBUG': 'private-debug-marker'}
        with patch.dict(os.environ, original, clear=True):
            with self.assertRaises(RuntimeError):
                with browser.browser_environment() as clean:
                    self.assertEqual(clean, {'PATH': '/synthetic/path', 'HOME': '/synthetic/home'})
                    self.assertEqual(dict(os.environ), clean)
                    raise RuntimeError('synthetic')
            self.assertEqual(dict(os.environ), original)

    def test_only_fresh_tokens_are_passed_in_memory_to_scenarios(self):
        seen = []
        def run(values, opener_factory, fault_opener_factory):
            seen.append(values.copy())
            self.assertTrue(isinstance(fault_opener_factory('simulated_timeout'), ControlledFaultOpener))
            self.assertTrue(callable(opener_factory))
            return [('synthetic', True)]
        self.assertEqual(browser.execute(VALUES, lambda _: TOKENS, run), [('synthetic', True)])
        self.assertNotIn('URL', seen[0])
        self.assertEqual([seen[0][key] for key in ('TOKEN_SUCCESS', 'TOKEN_HOSTNAME',
                                                   'TOKEN_ACTION', 'TOKEN_SECRET')], TOKENS)
        for tokens in ([*TOKENS[:3], TOKENS[0]], TOKENS[:3], ['', *TOKENS[1:]]):
            with self.subTest(tokens=tokens), self.assertRaises(ValueError):
                browser.execute(VALUES, lambda _: tokens, run)
        self.assertEqual(len(seen), 1)

    def test_main_never_logs_exceptions_or_configuration(self):
        env = {'ARCHX_STAGING_ENABLE': '1', **{'ARCHX_STAGING_' + key: value for key, value in VALUES.items()}}
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(browser, 'execute',
                side_effect=ValueError('private-secret-marker fresh-one staging.example.invalid')), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(browser.main(), 2)
        for secret in (*VALUES.values(), *TOKENS):
            self.assertNotIn(secret, out.getvalue() + err.getvalue())

    def test_fixed_failure_categories_never_emit_untrusted_exception_text(self):
        env = {'ARCHX_STAGING_ENABLE': '1', **{'ARCHX_STAGING_' + key: value for key, value in VALUES.items()}}
        for error, expected in ((browser.ProbeFailure('page-load'), 'page-load'),
                                (browser.ProbeFailure('private-secret-marker'), 'unknown'),
                                (browser.ProbeFailure(['private-secret-marker']), 'unknown')):
            with self.subTest(expected=expected):
                out, err = io.StringIO(), io.StringIO()
                with patch.dict(os.environ, env, clear=True), patch.object(browser, 'execute', side_effect=error), \
                        contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    self.assertEqual(browser.main(), 2)
                self.assertEqual(out.getvalue(), '')
                self.assertEqual(err.getvalue(), 'Staging probe failed at stage: ' + expected + '\n')
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(browser, 'execute',
                return_value=[('private-secret-marker', True)]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(browser.main(), 2)
        self.assertNotIn('private-secret-marker', out.getvalue() + err.getvalue())
        self.assertIn('provider-scenarios', err.getvalue())

    def test_widget_diagnostics_only_print_allowlisted_values(self):
        env = {'ARCHX_STAGING_ENABLE': '1', **{'ARCHX_STAGING_' + key: value for key, value in VALUES.items()}}
        failure = browser.ProbeFailure('widget-token')
        failure.widget_detail = 'challenge-failed'
        failure.widget_code = '600010'
        failure.widget_attempt = 2
        failure.network_flags = tuple(name in ('provider-request', 'provider-http-4xx', 'provider-http-401',
                                               'other-request-blocked') for name in browser._NETWORK_FLAGS)
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(browser, 'execute', side_effect=failure), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(browser.main(), 2)
        self.assertIn('Widget failure category: challenge-failed', err.getvalue())
        self.assertIn('Provider error code or family: 600010', err.getvalue())
        self.assertIn('Widget token attempt: 2 of 4', err.getvalue())
        self.assertIn('provider-http-4xx: yes', err.getvalue())
        self.assertIn('provider-http-401: yes', err.getvalue())
        failure.widget_detail = 'private-secret-marker'
        failure.widget_code = 'private-secret-marker'
        failure.widget_attempt = 'private-secret-marker'
        failure.network_flags = ('private-secret-marker',) * len(browser._NETWORK_FLAGS)
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=True), patch.object(browser, 'execute', side_effect=failure), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(browser.main(), 2)
        self.assertNotIn('private-secret-marker', out.getvalue() + err.getvalue())
        self.assertNotIn('provider-http-4xx', err.getvalue())

    def test_configuration_failures_have_safe_specific_categories(self):
        samples = (({'SITEKEY': ''}, 'configuration-credentials'),
                   ({'HOSTNAME': '127.0.0.1'}, 'configuration-hostname'),
                   ({'URL': 'https://other.example.invalid/'}, 'configuration-url'))
        for change, expected in samples:
            with self.subTest(stage=expected), self.assertRaises(browser.ProbeFailure) as raised:
                browser.validate_config({**VALUES, **change})
            self.assertEqual(raised.exception.args, (expected,))

    def test_nested_failure_stages_preserve_fixed_category(self):
        with self.assertRaises(browser.ProbeFailure) as raised:
            with browser.failure_stage('browser-startup'):
                with browser.failure_stage('widget-token'):
                    raise ValueError('private-secret-marker https://secret.invalid')
        self.assertEqual(raised.exception.args, ('widget-token',))
        self.assertTrue(raised.exception.__suppress_context__)

    def test_real_loopback_transport_timeout_and_close(self):
        for mode in ('close', 'timeout'):
            with self.subTest(mode=mode):
                opener = ControlledFaultOpener(mode)
                verifier = Turnstile('synthetic-sitekey', 'synthetic-unused-secret',
                                     'staging.example.invalid', 'staging_action', opener=opener)
                start = time.monotonic()
                self.assertEqual(verifier.verify('synthetic-token'), 'unavailable')
                self.assertTrue(opener.fault_observed)
                if mode == 'timeout':
                    self.assertGreaterEqual(time.monotonic() - start, 4.5)

    @unittest.skipUnless(importlib.util.find_spec('playwright') and os.environ.get('ARCHX_TEST_CHROME'),
                         'Optional real-browser fixture needs Playwright and a local Chromium')
    def test_real_browser_pipeline_with_intercepted_synthetic_provider(self):
        # No external network: serve the actual fixture and a fake widget by
        # intercepting every browser request, while using the real browser API.
        from playwright.sync_api import sync_playwright as real_playwright
        fixture = Path(__file__).resolve().parents[1] / 'tools/turnstile-stage'
        widget = b"""let counter = 0; window.turnstile = {
          render: (_, opts) => {const id = ++counter; setTimeout(() => opts.callback('synthetic-token-' + id), 0); return id;},
          remove: () => {}};"""
        class Proxy:
            def __init__(self, obj): self.obj = obj
            def __getattr__(self, name): return getattr(self.obj, name)
        current_url = VALUES['URL']
        current_js_url = 'https://staging.example.invalid/archx-stage/stage.js'
        class Page(Proxy):
            def route(self, pattern, handler):
                self.obj.route(pattern, handler)
                def fake(route):
                    url = route.request.url
                    if url == current_url:
                        route.fulfill(status=200, content_type='text/html', body=(fixture / 'index.html').read_bytes())
                    elif url == current_js_url:
                        route.fulfill(status=200, content_type='application/javascript', body=(fixture / 'stage.js').read_bytes())
                    elif url.startswith('https://challenges.cloudflare.com/'):
                        route.fulfill(status=200, content_type='application/javascript', body=widget)
                    else:
                        route.abort()
                self.obj.route(pattern, fake)
        class Context(Proxy):
            def new_page(self): return Page(self.obj.new_page())
        class Browser(Proxy):
            def new_context(self, **kw): return Context(self.obj.new_context(**kw))
        class Chromium(Proxy):
            def launch(self, **kw): return Browser(self.obj.launch(**kw))
        class Playwright(Proxy):
            @property
            def chromium(self): return Chromium(self.obj.chromium)
        @contextlib.contextmanager
        def fake_playwright():
            with real_playwright() as playwright:
                yield Playwright(playwright)
        with patch('playwright.sync_api.sync_playwright', fake_playwright):
            self.assertEqual(browser.acquire_tokens(VALUES), ['synthetic-token-1', 'synthetic-token-2',
                                                               'synthetic-token-3', 'synthetic-token-4'])
            current_url = 'https://staging.example.invalid/'
            current_js_url = 'https://staging.example.invalid/stage.js'
            self.assertEqual(browser.acquire_tokens({**VALUES, 'URL': current_url}),
                             ['synthetic-token-1', 'synthetic-token-2', 'synthetic-token-3', 'synthetic-token-4'])
            for code, expected, expected_code in (('600010', 'challenge-failed', '600010'),
                                                   ('600999', 'challenge-failed', '600xxx'),
                                                   ('110200', 'hostname-not-authorized', '110200'),
                                                   ('private-secret-marker', 'widget-error-other', None)):
                widget = ("window.turnstile = { render: (_, o) => { "
                          "setTimeout(() => o['error-callback'](%s), 0); return 7; }, remove: () => {} };" %
                          json.dumps(code)).encode()
                with self.subTest(expected=expected), self.assertRaises(browser.ProbeFailure) as raised:
                    browser.acquire_tokens({**VALUES, 'URL': current_url})
                self.assertEqual(raised.exception.args, ('widget-token',))
                self.assertEqual(raised.exception.widget_attempt, 1)
                self.assertEqual(raised.exception.widget_detail, expected)
                self.assertEqual(raised.exception.widget_code, expected_code)
                self.assertEqual(len(raised.exception.network_flags), len(browser._NETWORK_FLAGS))
                self.assertTrue(all(type(v) is bool for v in raised.exception.network_flags))

    def test_fixture_widget_callbacks_without_real_provider(self):
        script = r'''
const fs = require('fs'); const vm = require('vm');
const code = fs.readFileSync(process.argv[1], 'utf8');
let removed = 0;
const window = {turnstile: {
  render: (_, options) => { setTimeout(() => options.callback('synthetic-token'), 0); return 7; },
  remove: id => { if (id === 7) removed++; }
}};
vm.runInNewContext(code, {window, setTimeout, clearTimeout});
window.archxStage.issue('synthetic-sitekey', 'synthetic_action').then(value => {
  if (value !== 'synthetic-token' || removed !== 1) process.exitCode = 1;
}).catch(() => { process.exitCode = 1; });
'''
        fixture = Path(__file__).resolve().parents[1] / 'tools/turnstile-stage/stage.js'
        result = subprocess.run(['node', '-e', script, str(fixture)], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertEqual(result.stdout, b'')


if __name__ == '__main__': unittest.main(verbosity=2)
