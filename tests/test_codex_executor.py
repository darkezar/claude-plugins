"""Исполнитель Codex: свежая модель семейства, стоп по лимиту, песочница, права ролей."""

import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'plugins/review-kit/scripts'))
import codex_executor


MODELS = ['gpt-6.3-astra', 'gpt-6.2-astra', 'gpt-6.2-sol', 'gpt-6.1-sol', 'gpt-6-sol',
          'gpt-6.1-terra', 'gpt-6-luna']


def limits(used, **extra):
    result = {'rateLimits': {'primary': {'usedPercent': used, 'windowDurationMins': 10080,
                                         'resetsAt': 1798198837}}}
    result['rateLimits'].update(extra)
    return result


class ModelChoiceTest(unittest.TestCase):
    def test_family_resolves_to_its_latest_version(self):
        self.assertEqual('gpt-6.2-sol', codex_executor.resolve_model('sol', MODELS))
        self.assertEqual('gpt-6.3-astra', codex_executor.resolve_model('astra', MODELS))

    def test_minor_version_beats_bare_major(self):
        # gpt-6-sol старше gpt-6.1-sol: сравнение по числам, а не по строке.
        self.assertEqual('gpt-6.1-sol', codex_executor.freshest(['gpt-6-sol', 'gpt-6.1-sol'], 'sol'))

    def test_exact_id_is_kept_and_unknown_family_fails(self):
        self.assertEqual('gpt-6.2-astra', codex_executor.resolve_model('gpt-6.2-astra', MODELS))
        with self.assertRaises(RuntimeError):
            codex_executor.resolve_model('nova', MODELS)

    def test_python_without_tomllib_skips_default_model_check(self):
        # tomllib есть только с Python 3.11: на старом проверка свежести молча пропускается.
        with mock.patch.dict(sys.modules, {'tomllib': None}):
            self.assertEqual('', codex_executor.configured_model())

    def test_stale_default_names_fresh_model_of_same_family(self):
        self.assertEqual('gpt-6.2-sol', codex_executor.stale_default('gpt-6.1-sol', MODELS))
        self.assertIsNone(codex_executor.stale_default('gpt-6.2-sol', MODELS))
        self.assertIsNone(codex_executor.stale_default('o3', MODELS))


class LimitTest(unittest.TestCase):
    def test_threshold_blocks_from_ninety_percent(self):
        self.assertFalse(codex_executor.limit_summary(limits(89))[2])
        self.assertTrue(codex_executor.limit_summary(limits(90))[2])

    def test_reached_limit_or_forbidden_usage_blocks_even_at_zero(self):
        self.assertTrue(codex_executor.limit_summary(limits(0, rateLimitReachedType='codex'))[2])
        self.assertTrue(codex_executor.limit_summary({**limits(0), 'ordinaryUsageAllowed': False})[2])

    def test_no_windows_reads_as_unused(self):
        text, used, blocked = codex_executor.limit_summary({'rateLimits': {}})
        self.assertEqual((0, False), (used, blocked))
        self.assertIn('0 %', text)


class SandboxTest(unittest.TestCase):
    def test_every_command_denied_means_broken_sandbox(self):
        log = 'exec\n/bin/bash -lc pwd\n exited 1 in 29ms:\nCommand denied by sandbox\n'
        self.assertTrue(codex_executor.sandbox_broken(log))

    def test_single_denial_among_successes_is_normal(self):
        log = (' succeeded in 31ms:\n/repo\n exited 1 in 5ms:\nCommand denied by sandbox\n')
        self.assertFalse(codex_executor.sandbox_broken(log))

    def test_quoted_error_in_read_notes_is_not_a_denial(self):
        # Codex читает заметки, где ошибка процитирована внутри фразы.
        log = 'Ревью не состоялось: Command denied by sandbox и bwrap: loopback\n'
        self.assertFalse(codex_executor.sandbox_broken(log))

    def test_review_role_is_read_only_and_fix_role_may_write(self):
        review = codex_executor.build_command('review', 'gpt-6.3-astra', 'high', '/w', '/o/last.md')
        fix = codex_executor.build_command('fix', 'gpt-6.2-sol', 'medium', '/w', '/o/last.md')
        self.assertEqual('read-only', review[review.index('-s') + 1])
        self.assertEqual('workspace-write', fix[fix.index('-s') + 1])
        self.assertEqual(['-m', 'gpt-6.3-astra'], review[2:4])
        self.assertIn('model_reasoning_effort="high"', review)
        self.assertEqual(['-C', '/w', '-o', '/o/last.md', '-'], review[-5:])


class RunTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.prompt = self.root / 'prompt.md'
        self.prompt.write_text('Проверь зону branch.')
        self.out = self.root / 'artifacts' / 'codex'
        # main() ставит umask 077 процессу — вернуть прежний, чтобы не задеть другие тесты.
        previous = os.umask(0o022)
        os.umask(previous)
        self.addCleanup(os.umask, previous)

    def run_main(self, used, log_text):
        def fake_server(method, params=None):
            return {'data': [{'id': m} for m in MODELS]} if method == 'model/list' else limits(used)

        calls = []

        def fake_run(command, cwd, input, stdout, stderr, text):
            calls.append((command, input))
            stdout.write(log_text)
            return subprocess.CompletedProcess(command, 0)

        with mock.patch.object(codex_executor, 'app_server_request', fake_server), \
                mock.patch.object(codex_executor.subprocess, 'run', fake_run), \
                mock.patch('sys.stdout'):
            code = codex_executor.main(['run', '--role', 'review', '--label', 'branch',
                                        '--prompt-file', str(self.prompt), '--cwd', str(self.root),
                                        '--model', 'astra', '--effort', 'high',
                                        '--out-dir', str(self.out)])
        return code, calls

    def test_exhausted_limit_stops_before_codex_runs(self):
        code, calls = self.run_main(95, '')
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertEqual([], calls)

    def test_run_uses_latest_model_and_keeps_prompt_private(self):
        code, calls = self.run_main(10, ' succeeded in 3ms:\n')
        self.assertEqual(0, code)
        command, prompt = calls[0]
        self.assertEqual('gpt-6.3-astra', command[command.index('-m') + 1])
        self.assertTrue(prompt.startswith(codex_executor.PREAMBLE['review']))
        self.assertTrue(prompt.endswith('Проверь зону branch.'))
        run_dir = next(self.out.iterdir())
        self.assertEqual(0o700, stat.S_IMODE(run_dir.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.out.stat().st_mode))

    def test_broken_sandbox_is_reported_with_own_exit_code(self):
        code, _ = self.run_main(10, ' exited 1 in 2ms:\nCommand denied by sandbox\n')
        self.assertEqual(codex_executor.EXIT_SANDBOX, code)

    def test_label_cannot_escape_run_directory(self):
        with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
            codex_executor.main(['run', '--role', 'fix', '--label', '../x', '--prompt-file', 'p',
                                 '--cwd', '.', '--model', 'sol', '--effort', 'high'])


if __name__ == '__main__':
    unittest.main()
