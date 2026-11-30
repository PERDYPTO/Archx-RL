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
                            if allowed_browser_request(route.request.url, host): route.continue_()
                            else: route.abort()
                        page.route('**/*', route_only_staging_and_provider)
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
                        result = [page.evaluate('([site, action]) => window.archxStage.issue(site, action)',
                                                [values['SITEKEY'], values['ACTION']]) for _ in range(4)]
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
