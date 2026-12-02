"""Manually approved staging run with freshly issued browser tokens.

The page and widget are operator-controlled. Never pass tokens or credentials
on the command line or log provider responses, browser output or exceptions.
The real network cases need a trusted, isolated runner and explicit consent.
"""
import contextlib
import ipaddress
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'demo'))
from security import NoRedirect, Turnstile
from turnstile_staging import run_scenarios
from turnstile_network_fault import ControlledFaultOpener

_CONFIG = ('SITEKEY', 'SECRET', 'HOSTNAME', 'ACTION', 'URL')
_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
_PROVIDER_HOSTS = frozenset(('challenges.cloudflare.com', 'hagen.challenges.cloudflare.com',
                             'brunhild.challenges.cloudflare.com'))
_FAILURE_STAGES = frozenset(('configuration-credentials', 'configuration-hostname',
    'configuration-url', 'browser-startup', 'browser-setup', 'page-load',
    'page-response', 'fixture-ready', 'widget-token', 'token-validation', 'provider-scenarios'))
_SCENARIOS = ('provider_success', 'provider_invalid_token', 'provider_hostname_mismatch',
              'provider_action_mismatch', 'provider_invalid_secret', 'simulated_timeout',
              'simulated_upstream_failure')
_WIDGET_DETAILS = frozenset(('invalid-sitekey', 'hostname-not-authorized', 'challenge-timeout',
    'interaction-timeout', 'clock-or-cache', 'iframe-load', 'region-mismatch', 'widget-disabled',
    'challenge-failed', 'widget-error-other', 'expired', 'interaction-required-timeout',
    'render-exception', 'instrumentation-unavailable', 'unknown'))
# Exact literals only: never echo arbitrary provider/page-controlled strings.
_WIDGET_CODES = frozenset(('110100', '110110', '110200', '110600', '110620', '200100', '200500',
                           '400020', '400021', '400070', '300030', '600010', '300xxx', '600xxx'))
_PROVIDER_ROLES = {'challenges.cloudflare.com': 'apex', 'hagen.challenges.cloudflare.com': 'hagen',
                   'brunhild.challenges.cloudflare.com': 'brunhild'}
_FAILURE_CODES = {'net::ERR_ABORTED': 'aborted', 'net::ERR_NAME_NOT_RESOLVED': 'dns',
                  'net::ERR_BLOCKED_BY_CLIENT': 'blocked', 'net::ERR_CONNECTION_CLOSED': 'connection-closed',
                  'net::ERR_CONNECTION_RESET': 'connection-reset', 'net::ERR_CONNECTION_REFUSED': 'connection-refused',
                  'net::ERR_CONNECTION_TIMED_OUT': 'connection-timeout', 'net::ERR_TIMED_OUT': 'timeout',
                  'net::ERR_CERT_AUTHORITY_INVALID': 'certificate', 'net::ERR_INTERNET_DISCONNECTED': 'offline'}
_HTTP_CODES = (401, 403, 404, 429, 500, 502, 503, 504)
_NETWORK_FLAGS = ('provider-request', 'provider-request-failed', 'provider-http-4xx',
                  'provider-http-5xx', 'other-request-blocked', 'csp-warning',
                  *(f'provider-failed-{role}' for role in ('apex', 'hagen', 'brunhild')),
                  *(f'provider-error-{code}' for code in _FAILURE_CODES.values()),
                  'provider-error-other', *(f'provider-http-{code}' for code in _HTTP_CODES))

# Instrument only the callback passed to the existing public widget API. Never
# return provider error text: map known codes into fixed categories in-browser.
# This is diagnostic observation, not a CAPTCHA bypass or a change to the page.
_ISSUE_SCRIPT = r'''async ([site, action]) => {
  const provider = window.turnstile;
  const original = provider.render;
  let detail = 'unknown';
  let safeCode = null;
  const classify = code => {
    if (typeof code !== 'string' && typeof code !== 'number') return 'widget-error-other';
    const c = String(code);
    if (['110100','110110','110200','110600','110620','200100','200500',
         '400020','400021','400070','300030','600010'].includes(c)) safeCode = c;
    else if (/^300[0-9]{3}$/.test(c)) safeCode = '300xxx';
    else if (/^600[0-9]{3}$/.test(c)) safeCode = '600xxx';
    if (['110100','110110','400020'].includes(c)) return 'invalid-sitekey';
    if (c === '110200') return 'hostname-not-authorized';
    if (c === '110600') return 'challenge-timeout';
    if (c === '110620') return 'interaction-timeout';
    if (c === '200100') return 'clock-or-cache';
    if (c === '200500') return 'iframe-load';
    if (c === '400021') return 'region-mismatch';
    if (c === '400070') return 'widget-disabled';
    if (/^(300|600)[0-9]{3}$/.test(c)) return 'challenge-failed';
    return 'widget-error-other';
  };
  const wrapped = function(container, options) {
    const copy = {...options};
    for (const [name, fixed] of [['expired-callback','expired'],
                                 ['timeout-callback','interaction-required-timeout']]) {
      const callback = options[name];
      copy[name] = function(...args) {
        detail = fixed;
        return typeof callback === 'function' ? callback.apply(this, args) : undefined;
      };
    }
    const callback = options['error-callback'];
    copy['error-callback'] = function(code, ...args) {
      detail = classify(code);
      return typeof callback === 'function' ? callback.call(this, code, ...args) : undefined;
    };
    try { return original.call(this, container, copy); }
    catch (error) { detail = 'render-exception'; throw error; }
  };
  let installed = false;
  try { provider.render = wrapped; installed = provider.render === wrapped; } catch (_) {}
  if (!installed) detail = 'instrumentation-unavailable';
  try {
    const token = await window.archxStage.issue(site, action);
    return {status: 'ok', token};
  } catch (_) {
    return {status: 'failed', detail, code: safeCode};
  } finally {
    if (installed) { try { provider.render = original; } catch (_) {} }
  }
}'''


class ProbeFailure(ValueError):
    """Only a fixed stage may be reported; underlying exceptions are private."""


@contextlib.contextmanager
def failure_stage(stage):
    try:
        yield
    except ProbeFailure:
        raise
    except Exception:
        raise ProbeFailure(stage) from None


def validate_config(values):
    with failure_stage('configuration-credentials'):
        if set(values) != set(_CONFIG):
            raise ValueError('Incomplete configuration')
        site, secret, host, action, url = (values[key] for key in _CONFIG)
        Turnstile(site, secret, host, action, opener=object())
    with failure_stage('configuration-hostname'):
        host = host.lower()
        if len(host) > 253 or len(host.split('.')) < 2 or any(not _LABEL.fullmatch(part) for part in host.split('.')):
            raise ValueError('A staging DNS hostname is required')
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError('IP addresses are not staging hostnames')
    with failure_stage('configuration-url'):
        if type(url) is not str or not url.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in url):
            raise ValueError('Invalid staging URL')
        parts = urlsplit(url)
        if (parts.scheme != 'https' or parts.hostname != host or parts.port not in (None, 443) or
                parts.username is not None or parts.password is not None or parts.query or parts.fragment or
                not parts.path.startswith('/')):
            raise ValueError('HTTPS fixture URL must match the staging hostname')
    return host


def allowed_browser_request(url, host):
    """Permit only the staging origin and documented provider hosts over TLS."""
    try:
        parts = urlsplit(url)
        return (parts.scheme == 'https' and parts.port in (None, 443) and
                parts.username is None and parts.password is None and
                (parts.hostname == host or parts.hostname in _PROVIDER_HOSTS))
    except (TypeError, ValueError):
        return False


def provider_role(url):
    try:
        return _PROVIDER_ROLES.get(urlsplit(url).hostname)
    except (TypeError, ValueError):
        return None


def record_provider_failure(url, failure, flags):
    role = provider_role(url)
    if role is None:
        return
    flags['provider-request-failed'] = True
    flags['provider-failed-' + role] = True
    category = _FAILURE_CODES.get(failure) if type(failure) is str else None
    flags['provider-error-' + (category or 'other')] = True


def record_provider_response(url, status, flags):
    if provider_role(url) is None or type(status) is not int:
        return
    if 400 <= status < 500: flags['provider-http-4xx'] = True
    if 500 <= status < 600: flags['provider-http-5xx'] = True
    if status in _HTTP_CODES: flags['provider-http-' + str(status)] = True


@contextlib.contextmanager
def browser_environment():
    """Do not put staging credentials into the Playwright or browser process.

    The runner executes this single-threaded. The entire original environment
    is restored even if browser startup or shutdown fails.
    """
    allowed = ('PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'SYSTEMROOT',
               'LD_LIBRARY_PATH', 'PLAYWRIGHT_BROWSERS_PATH')
    original = dict(os.environ)
    safe = {key: original[key] for key in allowed if key in original}
    try:
        os.environ.clear()
        os.environ.update(safe)
        yield safe
    finally:
        os.environ.clear()
        os.environ.update(original)


def acquire_tokens(values):
    flags = dict.fromkeys(_NETWORK_FLAGS, False)
    try:
        return _acquire_tokens(values, flags)
    except ProbeFailure as exc:
        # Only fixed booleans are retained; no URLs, response bodies or errors.
        exc.network_flags = tuple(flags[name] for name in _NETWORK_FLAGS)
        raise


def _acquire_tokens(values, flags):
    host = validate_config(values)
    chrome = os.environ.get('ARCHX_TEST_CHROME') or None
    with failure_stage('browser-startup'), browser_environment() as safe_env:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, executable_path=chrome,
                                                  env=safe_env, args=['--no-proxy-server'], timeout=60000)
            try:
                with failure_stage('browser-setup'):
                    context = browser.new_context(service_workers='block')
                try:
                    with failure_stage('browser-setup'):
                        page = context.new_page()
                        def route_only_staging_and_provider(route):
                            url = route.request.url
                            if allowed_browser_request(url, host):
                                if provider_role(url): flags['provider-request'] = True
                                route.continue_()
                            else:
                                flags['other-request-blocked'] = True
                                route.abort()
                        def request_failed(request):
                            record_provider_failure(request.url, request.failure, flags)
                        def response_seen(response):
                            record_provider_response(response.url, response.status, flags)
                        def console_seen(message):
                            # Inspect in memory only; never return console text.
                            if 'Content Security Policy' in message.text:
                                flags['csp-warning'] = True
                        page.route('**/*', route_only_staging_and_provider)
                        page.on('requestfailed', request_failed)
                        page.on('response', response_seen)
                        page.on('console', console_seen)
                    with failure_stage('page-load'):
                        response = page.goto(values['URL'], wait_until='domcontentloaded', timeout=60000)
                    with failure_stage('page-response'):
                        if (response is None or response.status != 200 or response.request.redirected_from is not None or
                                page.url != values['URL']):
                            raise ValueError('Unexpected staging page response')
                    with failure_stage('fixture-ready'):
                        page.wait_for_function("typeof window.archxStage === 'object' && "
                                               "typeof window.archxStage.issue === 'function' && "
                                               "typeof window.turnstile === 'object'", timeout=60000)
                    with failure_stage('widget-token'):
                        result = []
                        for index in range(1, 5):
                            observed = page.evaluate(_ISSUE_SCRIPT, [values['SITEKEY'], values['ACTION']])
                            if type(observed) is not dict or observed.get('status') != 'ok':
                                error = ProbeFailure('widget-token')
                                detail = observed.get('detail') if type(observed) is dict else None
                                code = observed.get('code') if type(observed) is dict else None
                                error.widget_detail = detail if type(detail) is str and detail in _WIDGET_DETAILS else 'unknown'
                                error.widget_code = code if type(code) is str and code in _WIDGET_CODES else None
                                error.widget_attempt = index
                                raise error
                            token = observed.get('token')
                            if type(token) is not str or not 1 <= len(token) <= 2048:
                                error = ProbeFailure('widget-token')
                                error.widget_detail = 'unknown'
                                error.widget_attempt = index
                                raise error
                            result.append(token)
                finally:
                    context.close()
            finally:
                browser.close()
    return result


def execute(values, token_issuer=acquire_tokens, scenario_runner=run_scenarios):
    validate_config(values)
    tokens = token_issuer(values)
    if (type(tokens) not in (tuple, list) or len(tokens) != 4 or
            any(type(value) is not str or not 1 <= len(value) <= 2048 for value in tokens) or
            len(set(tokens)) != 4):
        raise ProbeFailure('token-validation')
    scenario_values = {key: values[key] for key in ('SITEKEY', 'SECRET', 'HOSTNAME', 'ACTION')}
    scenario_values.update(zip(('TOKEN_SUCCESS', 'TOKEN_HOSTNAME', 'TOKEN_ACTION', 'TOKEN_SECRET'), tokens))
    # An explicit direct opener prevents ambient proxy variables from receiving
    # provider requests. The runner and trusted local network remain in scope.
    with failure_stage('provider-scenarios'):
        return scenario_runner(scenario_values, opener_factory=lambda _label: urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()), fault_opener_factory=lambda label:
            ControlledFaultOpener('timeout' if label == 'simulated_timeout' else 'close'))


def main():
    if os.environ.get('ARCHX_STAGING_ENABLE') != '1':
        print('Staging probe is disabled; explicit opt-in is required.', file=sys.stderr)
        return 2
    values = {name: os.environ.get('ARCHX_STAGING_' + name) for name in _CONFIG}
    try:
        results = execute(values)
        # Never echo unrecognized labels or values, even from a faulty adapter.
        if (type(results) is not list or len(results) != len(_SCENARIOS) or
                any(type(row) is not tuple or len(row) != 2 or row[0] != expected or type(row[1]) is not bool
                    for row, expected in zip(results, _SCENARIOS))):
            raise ProbeFailure('provider-scenarios')
    except ProbeFailure as exc:
        stage = exc.args[0] if len(exc.args) == 1 and type(exc.args[0]) is str and exc.args[0] in _FAILURE_STAGES else None
        print('Staging probe failed at stage: ' + (stage or 'unknown'), file=sys.stderr)
        detail = getattr(exc, 'widget_detail', None)
        code = getattr(exc, 'widget_code', None)
        attempt = getattr(exc, 'widget_attempt', None)
        if stage == 'widget-token' and type(detail) is str and detail in _WIDGET_DETAILS:
            print('Widget failure category: ' + detail, file=sys.stderr)
        if stage == 'widget-token' and type(code) is str and code in _WIDGET_CODES:
            print('Provider error code or family: ' + code, file=sys.stderr)
        if stage == 'widget-token' and type(attempt) is int and 1 <= attempt <= 4:
            print('Widget token attempt: ' + str(attempt) + ' of 4', file=sys.stderr)
        flags = getattr(exc, 'network_flags', None)
        if (type(flags) is tuple and len(flags) == len(_NETWORK_FLAGS) and
                all(type(value) is bool for value in flags)):
            for position, (name, value) in enumerate(zip(_NETWORK_FLAGS, flags)):
                if position < 5 or value:
                    print(name + ': ' + ('yes' if value else 'no'), file=sys.stderr)
        return 2
    except Exception:
        # Exceptions from browsers, URLs, HTTP clients and providers may embed
        # sensitive configuration. Never print the exception or a traceback.
        print('Staging browser or provider probe failed; details withheld.', file=sys.stderr)
        return 2
    for label, ok in results:
        print(label + ': ' + ('pass' if ok else 'fail'))
    return 0 if all(ok for _, ok in results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
