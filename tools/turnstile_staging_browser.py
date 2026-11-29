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


def validate_config(values):
    if set(values) != set(_CONFIG):
        raise ValueError('Incomplete configuration')
    site, secret, host, action, url = (values[key] for key in _CONFIG)
    Turnstile(site, secret, host, action, opener=object())
    host = host.lower()
    if len(host) > 253 or len(host.split('.')) < 2 or any(not _LABEL.fullmatch(part) for part in host.split('.')):
        raise ValueError('A staging DNS hostname is required')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('IP addresses are not staging hostnames')
    if type(url) is not str or not url.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError('Invalid staging URL')
    parts = urlsplit(url)
    if (parts.scheme != 'https' or parts.hostname != host or parts.port not in (None, 443) or
            parts.username is not None or parts.password is not None or parts.query or parts.fragment or
            not parts.path.startswith('/') or parts.path.endswith('/')):
        raise ValueError('HTTPS fixture URL must match the staging hostname')
    return host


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
    with browser_environment() as safe_env:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, executable_path=chrome,
                                                  env=safe_env, args=['--no-proxy-server'], timeout=60000)
            try:
                context = browser.new_context(service_workers='block')
                try:
                    page = context.new_page()
                    def route_only_staging_and_provider(route):
                        parts = urlsplit(route.request.url)
                        try:
                            allowed = (parts.scheme == 'https' and parts.port in (None, 443) and
                                       parts.hostname in (host, 'challenges.cloudflare.com'))
                        except ValueError:
                            allowed = False
                        if allowed: route.continue_()
                        else: route.abort()
                    page.route('**/*', route_only_staging_and_provider)
                    response = page.goto(values['URL'], wait_until='domcontentloaded', timeout=60000)
                    if (response is None or response.status != 200 or response.request.redirected_from is not None or
                            page.url != values['URL']):
                        raise ValueError('Unexpected staging page response')
                    page.wait_for_function("typeof window.archxStage === 'object' && "
                                           "typeof window.archxStage.issue === 'function' && "
                                           "typeof window.turnstile === 'object'", timeout=60000)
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
        raise ValueError('Four distinct browser tokens are required')
    scenario_values = {key: values[key] for key in ('SITEKEY', 'SECRET', 'HOSTNAME', 'ACTION')}
    scenario_values.update(zip(('TOKEN_SUCCESS', 'TOKEN_HOSTNAME', 'TOKEN_ACTION', 'TOKEN_SECRET'), tokens))
    # An explicit direct opener prevents ambient proxy variables from receiving
    # provider requests. The runner and trusted local network remain in scope.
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
