"""Synthetic tests for ordinary-user native-host diagnostic orchestration."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import native_manual_check as manual


class ManualCheckTests(unittest.TestCase):
    def make_artifact(self, root, name):
        package = Path(root) / 'build/native-relocated'
        paths = ([package / 'bin/archx-probe.exe', package / 'bin/archx.dll',
                  package / 'fixtures/archx_private_fallback.exe'] if name == 'windows' else
                 [package / 'bin/archx-probe', package / 'lib/libarchx.dylib',
                  package / 'fixtures/archx_private_fallback'])
        paths += [Path(root) / 'bindings/python/archx_native/__init__.py',
                  Path(root) / 'bindings/node/index.js',
                  Path(root) / 'bindings/node/node_modules/koffi/package.json']
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('synthetic')
        return paths

    def test_explicit_target_selection(self):
        win = types.SimpleNamespace(build=22631, product_type=1)
        with patch('platform.system', return_value='Windows'), patch('platform.machine', return_value='AMD64'), \
                patch.object(sys, 'getwindowsversion', create=True, return_value=win):
            self.assertEqual(manual.target_info(), ('windows', 'windows-11-x64', '22631'))
            win.product_type = 3
            with self.assertRaises(ValueError): manual.target_info()
            win.product_type, win.build = 1, 19045
            with self.assertRaises(ValueError): manual.target_info()
        with patch('platform.system', return_value='Darwin'), patch('platform.machine', return_value='arm64'), \
                patch('platform.mac_ver', return_value=('15.7.1', ('', '', ''), 'arm64')), \
                patch('os.geteuid', return_value=501):
            self.assertEqual(manual.target_info(), ('macos', 'macos-15-arm64', '15.7.1'))
        with patch('platform.system', return_value='Darwin'), patch('platform.machine', return_value='x86_64'), \
                patch('platform.mac_ver', return_value=('15.7', ('', '', ''), 'x86_64')), \
                patch('os.geteuid', return_value=0):
            with self.assertRaises(ValueError): manual.target_info()

    def test_orchestration_captures_output_and_never_requests_elevation(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = self.make_artifact(directory, 'windows')
            calls = []
            def run(command, **kwargs):
                calls.append((command, kwargs))
                return types.SimpleNamespace(returncode=0, stdout=b'a' * 64 + b'\n', stderr=b'private-marker')
            with patch('shutil.which', return_value='/synthetic/node'), patch('subprocess.run', side_effect=run), \
                    patch.dict('os.environ', {'ARCHX_TEST_PRIVILEGED_OWNERSHIP': '1'}):
                manual.run(directory, 'windows')
            self.assertEqual(len(calls), 5)
            self.assertEqual(calls[0][0][1], '--require-standard-user')
            for _, kwargs in calls:
                self.assertNotIn('ARCHX_TEST_PRIVILEGED_OWNERSHIP', kwargs['env'])
                self.assertEqual(kwargs['stdout'], manual.subprocess.PIPE)
                self.assertEqual(kwargs['stderr'], manual.subprocess.PIPE)
            paths[-1].unlink()
            with self.assertRaises(ValueError): manual.artifact_paths(directory, 'windows')

    def test_main_requires_consent_and_suppresses_errors(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['native_manual_check.py', '--artifact', '/synthetic/private-marker']), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(manual.main(), 2)
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['native_manual_check.py', '--artifact', '/synthetic/private-marker',
                                       '--acknowledge-device-collection']), \
                patch.object(manual, 'target_info', return_value=('macos', 'macos-15-arm64', '15.7')), \
                patch.object(manual, 'run', side_effect=RuntimeError('private-marker synthetic-device-value')), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(manual.main(), 1)
        self.assertNotIn('private-marker', out.getvalue() + err.getvalue())
        self.assertNotIn('synthetic-device-value', out.getvalue() + err.getvalue())
        out, err = io.StringIO(), io.StringIO()
        with patch.object(sys, 'argv', ['native_manual_check.py', '--artifact', '/synthetic/path',
                                       '--acknowledge-device-collection']), \
                patch.object(manual, 'target_info', return_value=('macos', 'macos-15-arm64', '15.7')), \
                patch.object(manual, 'run', side_effect=manual.CheckFailure('private-marker')), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(manual.main(), 1)
        self.assertIn('stage: unknown', err.getvalue())
        self.assertNotIn('private-marker', err.getvalue())


if __name__ == '__main__': unittest.main(verbosity=2)
