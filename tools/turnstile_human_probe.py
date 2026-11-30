"""Opt-in Turnstile verification with tokens issued by a human-operated browser.

The operator enters credentials and fresh tokens through non-echoing terminal
prompts on a trusted machine. Never pass them as arguments or share them in chat.
This does not automate, evade, or weaken Cloudflare's challenge.
"""
import getpass
import sys
import urllib.request
import warnings

from turnstile_network_fault import ControlledFaultOpener
from turnstile_staging import run_scenarios
from turnstile_staging_browser import _SCENARIOS, validate_config
from security import NoRedirect


def _hidden(prompt):
    # getpass falls back to echoed input on some terminals: refuse that case.
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        return getpass.getpass(prompt)


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv != ['--enable-human-staging']:
        print('Explicit --enable-human-staging opt-in is required.', file=sys.stderr)
        return 2
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        print('A trusted interactive terminal is required.', file=sys.stderr)
        return 2
    try:
        site = _hidden('Staging site key (hidden): ')
        secret = _hidden('Staging secret key (hidden): ')
        host = _hidden('Staging hostname (hidden): ')
        action = _hidden('Staging action (hidden): ')
        values = {'SITEKEY': site, 'SECRET': secret, 'HOSTNAME': host, 'ACTION': action}
        # This validates host and credentials locally, before any token input.
        validate_config({**values, 'URL': 'https://' + host + '/'})
        for number, name in enumerate(('TOKEN_SUCCESS', 'TOKEN_HOSTNAME', 'TOKEN_ACTION', 'TOKEN_SECRET'), 1):
            values[name] = _hidden('Paste fresh token ' + str(number) + ' of 4 (hidden): ')
        results = run_scenarios(values, opener_factory=lambda _label: urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect()), fault_opener_factory=lambda label:
            ControlledFaultOpener('timeout' if label == 'simulated_timeout' else 'close'))
        if (type(results) is not list or len(results) != len(_SCENARIOS) or
                any(type(row) is not tuple or len(row) != 2 or row[0] != expected or type(row[1]) is not bool
                    for row, expected in zip(results, _SCENARIOS))):
            raise ValueError('Unexpected scenario result')
    except (Exception, KeyboardInterrupt):
        # Terminal, provider and parsing errors may contain sensitive data.
        print('Human staging probe failed; details withheld.', file=sys.stderr)
        return 2
    for label, ok in results:
        print(label + ': ' + ('pass' if ok else 'fail'))
    return 0 if all(ok for _, ok in results) else 1


if __name__ == '__main__':
    raise SystemExit(main())
