"""Synthetic privacy and opt-in tests for human-operated staging verification."""
import contextlib
import getpass
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import turnstile_human_probe as human

CONFIG = ['synthetic-site', 'synthetic-secret-marker', 'staging.example.invalid', 'staging_action']
TOKENS = ['synthetic-token-one', 'synthetic-token-two', 'synthetic-token-three', 'synthetic-token-four']


class Terminal(io.StringIO):
    def isatty(self): return True


class HumanProbeTests(unittest.TestCase):
    def invoke(self, argv, inputs=CONFIG + TOKENS, *, result=None, error=None, tty=True):
        stdout = io.StringIO()
        stderr = Terminal() if tty else io.StringIO()
        stdin = Terminal() if tty else io.StringIO()
        side_effect = error if error is not None else inputs
        if result is None:
            result = [(label, True) for label in human._SCENARIOS]
        with patch.object(sys, 'stdin', stdin), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr), patch.object(human, '_hidden', side_effect=side_effect), \
                patch.object(human, 'run_scenarios', return_value=result) as run:
            status = human.main(argv)
        return status, stdout.getvalue() + stderr.getvalue(), run

    def test_opt_in_terminal_and_exact_fresh_tokens(self):
        status, output, run = self.invoke(['--enable-human-staging'])
        self.assertEqual(status, 0)
        self.assertEqual([line for line in output.splitlines()], [name + ': pass' for name in human._SCENARIOS])
        values = run.call_args.args[0]
        self.assertEqual([values[name] for name in ('TOKEN_SUCCESS', 'TOKEN_HOSTNAME', 'TOKEN_ACTION', 'TOKEN_SECRET')], TOKENS)
        for sensitive in CONFIG + TOKENS: self.assertNotIn(sensitive, output)
        for argv, tty in (([], True), (['--enable-human-staging'], False)):
            status, output, run = self.invoke(argv, tty=tty)
            self.assertEqual(status, 2)
            run.assert_not_called()

    def test_a_failed_scenario_is_reported_without_secrets(self):
        result = [(label, index != 0) for index, label in enumerate(human._SCENARIOS)]
        status, output, _ = self.invoke(['--enable-human-staging'], result=result)
        self.assertEqual(status, 1)
        self.assertIn('provider_success: fail', output)
        for sensitive in CONFIG + TOKENS: self.assertNotIn(sensitive, output)

    def test_exceptions_and_unrecognized_results_never_print_input(self):
        for kwargs in ({'error': ValueError('synthetic-secret-marker')},
                       {'result': [('synthetic-secret-marker', True)]}):
            status, output, _ = self.invoke(['--enable-human-staging'], **kwargs)
            self.assertEqual(status, 2)
            self.assertNotIn('synthetic-secret-marker', output)
            self.assertIn('details withheld', output)

    def test_wrong_configuration_or_repeated_tokens_fail_closed(self):
        for inputs in ([*CONFIG[:2], 'bad host', CONFIG[3], *TOKENS], [*CONFIG, *([TOKENS[0]] * 4)]):
            # Use the real scenario validator; it rejects before real requests.
            stdout, stderr, stdin = io.StringIO(), Terminal(), Terminal()
            with patch.object(sys, 'stdin', stdin), contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(stderr), patch.object(human, '_hidden', side_effect=inputs):
                self.assertEqual(human.main(['--enable-human-staging']), 2)
            for secret in CONFIG + TOKENS: self.assertNotIn(secret, stdout.getvalue() + stderr.getvalue())

    def test_hidden_prompt_refuses_echo_fallback(self):
        def insecure(_prompt):
            import warnings
            warnings.warn('private diagnostic', getpass.GetPassWarning)
            return 'private-value'
        with patch.object(getpass, 'getpass', side_effect=insecure), self.assertRaises(getpass.GetPassWarning):
            human._hidden('synthetic prompt')


if __name__ == '__main__': unittest.main(verbosity=2)
