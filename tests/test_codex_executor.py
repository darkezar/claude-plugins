"""Исполнитель Codex: модель, лимит, песочница, протокол app-server и защита дерева от fixer.

Сквозные тесты запускают поддельный `codex` из временного каталога в PATH: настоящий Codex
и его лимит не используются.
"""

import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'plugins/review-kit/scripts/codex_executor.py'
sys.path.insert(0, str(SCRIPT.parent))
import codex_executor


MODELS = ['gpt-6.3-astra', 'gpt-6.2-astra', 'gpt-6.2-sol', 'gpt-6.1-sol', 'gpt-6-sol',
          'gpt-6.1-terra', 'gpt-6-luna']

# Настройки подделки лежат рядом с её каталогом: окружение `codex exec` урезано до списка.
FAKE_CODEX = r'''
import json, os, subprocess, sys, time

config_path = os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), '..', 'config.json')
config = json.load(open(config_path, encoding='utf-8'))


def record(entry):
    with open(config['record'], 'a', encoding='utf-8') as stream:
        stream.write(json.dumps(entry) + '\n')


def exec_recorded():
    if not os.path.exists(config['record']):
        return False
    with open(config['record'], encoding='utf-8') as stream:
        return any(json.loads(line).get('role') == 'exec' for line in stream)


def app_server():
    mode = config.get('server', 'ok')
    if config.get('server_after_exec') and exec_recorded():
        mode = config['server_after_exec']
    record({'role': 'app-server', 'argv': sys.argv[1:], 'cwd': os.getcwd()})
    out = sys.stdout.buffer
    while line := sys.stdin.buffer.readline():
        message = json.loads(line)
        if 'id' not in message:
            continue
        record({'method': message['method'], 'params': message.get('params')})
        if mode == 'silent':
            continue
        if mode == 'garbage':
            out.write(b'not json\n[1, 2]\n\xff\xfe\n')
            out.write(json.dumps({'id': message['id'] + 100, 'result': {}}).encode() + b'\n')
            out.write(json.dumps({'method': 'account/updated', 'params': {}}).encode() + b'\n')
        if mode == 'error' and message['method'] == 'account/rateLimits/read':
            reply = {'id': message['id'], 'error': {'code': -32600, 'message': 'boom'}}
        elif message['method'] == 'account/rateLimits/read':
            reply = {'id': message['id'], 'result': config['limits']}
        elif message['method'] == 'model/list':
            index = int((message.get('params') or {}).get('cursor') or 0)
            page = dict(config['pages'][index])
            if index + 1 < len(config['pages']):
                page['nextCursor'] = str(index + 1)
            reply = {'id': message['id'], 'result': page}
        else:
            reply = {'id': message['id'], 'result': {}}
        data = json.dumps(reply).encode() + b'\n'
        out.write(data[:7])
        out.flush()
        out.write(data[7:])
        out.flush()


def exec_():
    args = sys.argv[2:]
    umask = os.umask(0)
    os.umask(umask)
    record({'role': 'exec', 'argv0': sys.argv[0], 'argv': args, 'cwd': os.getcwd(),
            'umask': umask, 'env': dict(os.environ), 'prompt': sys.stdin.read()})
    behaviour = config.get('exec', {})
    print(behaviour.get('log', 'exec\n/bin/bash -lc pwd\n succeeded in 3ms:'), flush=True)
    for name in behaviour.get('write', []):
        path = os.path.join(os.getcwd(), name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write('правка\n')
    for name in behaviour.get('write_hex', []):
        path = os.path.join(os.getcwd().encode(), bytes.fromhex(name))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'ab') as stream:
            stream.write(b'x')
    for name, target in behaviour.get('symlinks', {}).items():
        os.symlink(target, name)
    for argv in behaviour.get('git', []):
        subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', *argv],
                       check=True, capture_output=True)
    if behaviour.get('commit'):
        subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
                        'commit', '-q', '--allow-empty', '-m', 'x'], check=True)
    if spawn := behaviour.get('spawn'):
        subprocess.Popen([sys.executable, '-c', 'import sys, time; time.sleep(float(sys.argv[2])); '
                          'open(sys.argv[1], "w").write("поздно")', spawn['path'],
                          str(spawn['delay'])])
        record({'role': 'spawned'})
    time.sleep(behaviour.get('sleep', 0))
    if behaviour.get('last', 'Итог.') is not None:
        with open(args[args.index('-o') + 1], 'w', encoding='utf-8') as stream:
            stream.write(behaviour.get('last', 'Итог.'))
    sys.exit(behaviour.get('code', 0))


{'app-server': app_server, 'exec': exec_}[sys.argv[1]]()
'''


def limits(used, **extra):
    result = {'rateLimits': {'primary': {'usedPercent': used, 'windowDurationMins': 10080,
                                         'resetsAt': 1798198837}}}
    result['rateLimits'].update(extra)
    return result


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), '-c', 'user.name=t',
                           '-c', 'user.email=t@example.invalid', *args],
                          check=True, capture_output=True).stdout.decode().strip()


class ModelChoiceTest(unittest.TestCase):
    def test_family_resolves_to_its_latest_version(self):
        self.assertEqual('gpt-6.2-sol', codex_executor.resolve_model('sol', MODELS))
        self.assertEqual('gpt-6.3-astra', codex_executor.resolve_model('astra', MODELS))

    def test_minor_version_beats_bare_major(self):
        # gpt-6-sol старше gpt-6.1-sol: сравнение по числам, а не по строке.
        self.assertEqual('gpt-6.1-sol', codex_executor.freshest(['gpt-6-sol', 'gpt-6.1-sol'], 'sol'))

    def test_malformed_version_is_skipped(self):
        self.assertEqual('gpt-6.1-sol',
                         codex_executor.freshest(['gpt-6..2-sol', 'gpt-6.1-sol'], 'sol'))

    def test_exact_id_is_kept_and_missing_family_is_unavailable(self):
        self.assertEqual('gpt-6.2-astra', codex_executor.resolve_model('gpt-6.2-astra', MODELS))
        with self.assertRaises(codex_executor.Unavailable):
            codex_executor.resolve_model('astra', ['gpt-6.2-sol'])

    def test_python_without_tomllib_skips_default_model_check(self):
        # tomllib есть только с Python 3.11: на старом проверка свежести молча пропускается.
        with mock.patch.object(codex_executor, 'tomllib', None):
            self.assertEqual('', codex_executor.configured_model())

    def test_stale_default_names_fresh_model_of_same_family(self):
        self.assertEqual('gpt-6.2-sol', codex_executor.stale_default('gpt-6.1-sol', MODELS))
        self.assertIsNone(codex_executor.stale_default('gpt-6.2-sol', MODELS))
        self.assertIsNone(codex_executor.stale_default('o3', MODELS))

    def test_model_argument_accepts_only_sol_and_astra(self):
        for value in ('sol', 'astra', 'gpt-6.2-sol', 'gpt-7-astra'):
            self.assertEqual(value, codex_executor.model_argument(value))
        for value in ('nova', 'gpt-6.1-terra', 'o3', 'gpt-6.2-sol --x', 'gpt--sol'):
            with self.subTest(value=value), self.assertRaises(Exception):
                codex_executor.model_argument(value)


class LimitTest(unittest.TestCase):
    def test_threshold_blocks_from_ninety_percent(self):
        self.assertEqual([], codex_executor.limit_state(limits(89)).reasons)
        self.assertEqual(['за неделю 90 %'], codex_executor.limit_state(limits(90)).reasons)

    def test_any_window_blocks_and_is_named(self):
        state = codex_executor.limit_state(limits(10, secondary={
            'usedPercent': 93, 'windowDurationMins': 300}))
        self.assertEqual(93, state.used)
        self.assertEqual(['за 5 ч 93 %'], state.reasons)

    def test_reached_limit_or_forbidden_usage_blocks_even_at_zero(self):
        self.assertEqual(['rateLimitReachedType=rate_limit_reached'], codex_executor.limit_state(
            limits(0, rateLimitReachedType='rate_limit_reached')).reasons)
        self.assertEqual(['spendControlReached'], codex_executor.limit_state(
            limits(0, spendControlReached=True)).reasons)
        self.assertEqual(['ordinaryUsageAllowed=false'], codex_executor.limit_state(
            {**limits(0), 'ordinaryUsageAllowed': False}).reasons)

    def test_unknown_ordinary_usage_blocks_and_absent_field_does_not(self):
        # Схема app-server: null — «нет данных», восстановление по процентам не выводить.
        state = codex_executor.limit_state({**limits(0), 'ordinaryUsageAllowed': None})
        self.assertEqual(['ordinaryUsageAllowed=null'], state.reasons)
        self.assertEqual([], codex_executor.limit_state(limits(0)).reasons)

    def test_no_windows_reads_as_unused(self):
        state = codex_executor.limit_state({'rateLimits': {}})
        self.assertEqual((0, []), (state.used, state.reasons))
        self.assertIn('0 %', codex_executor.format_limits(state))

    def test_null_used_percent_reads_as_zero(self):
        state = codex_executor.limit_state({'rateLimits': {'primary': {'usedPercent': None}}})
        self.assertEqual((0, []), (state.used, state.reasons))
        self.assertIn('0 % за окно', codex_executor.format_limits(state))

    def test_reply_without_rate_limits_is_unread_limit(self):
        for result in ({}, {'rateLimits': None}, {'rateLimits': [90]}):
            with self.subTest(result=result), \
                    self.assertRaises(codex_executor.Unavailable) as raised:
                codex_executor.limit_state(result)
            self.assertIn('лимит не прочитан', str(raised.exception))

    def test_failed_reading_after_run_is_reported_as_unread(self):
        with mock.patch.object(codex_executor, 'AppServer',
                               side_effect=codex_executor.Unavailable('нет ответа')):
            self.assertEqual('не прочитан', codex_executor.read_used_percent('/bin/codex'))


class SandboxTest(unittest.TestCase):
    def test_every_command_denied_means_broken_sandbox(self):
        log = 'exec\n/bin/bash -lc pwd\n exited 1 in 29ms:\nCommand denied by sandbox\n'
        self.assertTrue(codex_executor.sandbox_broken(log))

    def test_single_denial_among_successes_is_normal(self):
        log = (' succeeded in 31ms:\n/repo\n exited 1 in 5ms:\nCommand denied by sandbox\n')
        self.assertFalse(codex_executor.sandbox_broken(log))
        self.assertEqual(1, codex_executor.sandbox_denials(log))

    def test_quoted_error_in_read_notes_is_not_a_denial(self):
        # Codex читает заметки, где ошибка процитирована внутри фразы.
        log = 'Ревью не состоялось: Command denied by sandbox и bwrap: loopback\n'
        self.assertFalse(codex_executor.sandbox_broken(log))
        self.assertEqual(0, codex_executor.sandbox_denials(log))

    def test_review_role_is_read_only_and_fix_role_may_write(self):
        review = codex_executor.build_command('/b/codex', 'review', 'gpt-6.3-astra', 'high', '/w',
                                              '/o/last.md')
        fix = codex_executor.build_command('/b/codex', 'fix', 'gpt-6.2-sol', 'medium', '/w',
                                           '/o/last.md')
        self.assertEqual('read-only', review[review.index('-s') + 1])
        self.assertEqual('workspace-write', fix[fix.index('-s') + 1])
        self.assertEqual('gpt-6.3-astra', review[review.index('-m') + 1])
        self.assertIn('model_reasoning_effort="high"', review)
        self.assertEqual(['-C', '/w', '-o', '/o/last.md', '-'], review[-5:])

    def test_fixer_is_told_not_to_run_interpreters_tests_or_builds(self):
        # Кэши интерпретаторов в дереве дали бы ложный код 7; проверки — у координатора.
        self.assertIn('Не запускай интерпретаторы, тесты и сборку', codex_executor.PREAMBLE['fix'])


class FakeCodexTestCase(unittest.TestCase):
    """Поддельный codex в PATH и рабочее дерево git во временном каталоге."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.fake = self.bin / 'codex'
        self.fake.write_text(f'#!{sys.executable}\n{FAKE_CODEX}', encoding='utf-8')
        self.fake.chmod(0o755)
        self.record = self.root / 'record.jsonl'
        self.config = {'record': str(self.record), 'limits': limits(10),
                       'pages': [{'data': [{'id': m} for m in MODELS]}]}
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        git(self.repo, 'init', '-q')
        (self.repo / '.gitignore').write_text('ignored.txt\n', encoding='utf-8')
        (self.repo / 'tracked.txt').write_text('было\n', encoding='utf-8')
        git(self.repo, 'add', '.')
        git(self.repo, 'commit', '-q', '-m', 'init')
        self.base = git(self.repo, 'rev-parse', 'HEAD')
        self.prompt = self.root / 'prompt.md'
        self.prompt.write_text('Проверь зону branch.', encoding='utf-8')
        self.out = self.root / 'artifacts' / 'codex'
        self.path = f'{self.bin}{os.pathsep}{os.environ.get("PATH", "")}'
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)

    def write_config(self):
        (self.root / 'config.json').write_text(json.dumps(self.config), encoding='utf-8')

    def main(self, *argv, env=None):
        self.write_config()
        environment = {'PATH': self.path, **(env or {})}
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            code = codex_executor.main(list(argv))
        return code, stdout.getvalue() + stderr.getvalue()

    def run_arguments(self, *extra, role='review', label='branch', cwd=None, base=None):
        return ['run', '--role', role, '--label', label, '--prompt-file', str(self.prompt),
                '--cwd', str(cwd or self.repo), '--base', base or self.base, '--model', 'astra',
                '--effort', 'high', '--out-dir', str(self.out), *extra]

    def run_codex(self, *extra, role='review', label='branch', cwd=None, base=None, env=None):
        return self.main(*self.run_arguments(*extra, role=role, label=label, cwd=cwd, base=base),
                         env=env)

    def records(self, role=None):
        if not self.record.exists():
            return []
        lines = self.record.read_text(encoding='utf-8').splitlines()
        entries = [json.loads(line) for line in lines]
        return [e for e in entries if role is None or e.get('role') == role]

    def run_dirs(self):
        return sorted(self.out.iterdir()) if self.out.exists() else []


class AppServerProtocolTest(FakeCodexTestCase):
    def test_limits_and_every_visible_model_page_in_one_session_from_neutral_cwd(self):
        self.config['pages'] = [
            {'data': [{'id': 'gpt-6.9-astra', 'hidden': True}, {'id': 'gpt-6.1-astra'}]},
            {'data': [{'id': 'gpt-6.2-astra'}, {'id': 'gpt-6.2-sol'}]},
        ]
        code, output = self.run_codex()
        self.assertEqual(0, code, output)
        exec_call = self.records('exec')[0]
        self.assertEqual('gpt-6.2-astra', exec_call['argv'][exec_call['argv'].index('-m') + 1])
        servers = self.records('app-server')
        self.assertEqual(2, len(servers), 'до прогона — один сеанс, после — чтение лимита')
        self.assertEqual({'/'}, {server['cwd'] for server in servers})
        methods = [e['method'] for e in self.records() if 'method' in e]
        self.assertEqual(['initialize', 'account/rateLimits/read', 'model/list', 'model/list',
                          'initialize', 'account/rateLimits/read'], methods)
        cursors = [e['params'] for e in self.records() if e.get('method') == 'model/list']
        self.assertEqual([{}, {'cursor': '1'}], cursors)

    def test_garbage_lines_notifications_and_split_replies_are_tolerated(self):
        self.config['server'] = 'garbage'
        code, output = self.run_codex()
        self.assertEqual(0, code, output)

    def test_error_reply_is_unavailable_and_codex_does_not_run(self):
        self.config['server'] = 'error'
        code, output = self.run_codex()
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('boom', output)
        self.assertEqual([], self.records('exec'))

    def test_silent_app_server_is_unavailable(self):
        self.config['server'] = 'silent'
        with mock.patch.object(codex_executor, 'APP_SERVER_TIMEOUT', 0.5):
            code, output = self.run_codex()
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('не ответил', output)
        self.assertEqual([], self.records('exec'))

    def test_reply_without_rate_limits_is_unavailable(self):
        self.config['limits'] = {}
        for argv in (['limits'], self.run_arguments()):
            with self.subTest(command=argv[0]):
                code, output = self.main(*argv)
                self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
                self.assertIn('лимит не прочитан', output)
        self.assertEqual([], self.records('exec'))

    def test_limit_after_run_that_cannot_be_read_is_named(self):
        self.config['server_after_exec'] = 'error'
        code, output = self.run_codex()
        self.assertEqual(0, code, output)
        self.assertIn('было 10 %, стало не прочитан', output)


class LimitsCommandTest(FakeCodexTestCase):
    def test_prints_usage_and_allows_work(self):
        with mock.patch.object(codex_executor, 'CODEX_CONFIG', self.root / 'absent.toml'):
            code, output = self.main('limits')
        self.assertEqual(0, code)
        self.assertIn('Codex: использовано 10 % за неделю', output)
        self.assertNotIn('устарела', output)

    def test_exhausted_limit_names_the_reason(self):
        self.config['limits'] = limits(95)
        code, output = self.main('limits')
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('работу не отдавать (за неделю 95 %)', output)

    @unittest.skipIf(codex_executor.tomllib is None, 'нет tomllib')
    def test_stale_default_model_is_reported(self):
        config = self.root / 'config.toml'
        config.write_text('model = "gpt-6.1-sol"\n', encoding='utf-8')
        with mock.patch.object(codex_executor, 'CODEX_CONFIG', config):
            code, output = self.main('limits')
        self.assertEqual(0, code)
        self.assertIn('модель по умолчанию устарела', output)
        self.assertIn('свежая — gpt-6.2-sol', output)

    def test_missing_codex_is_unavailable_and_relative_path_is_not_searched(self):
        # Подставной codex в относительном каталоге PATH (cwd проверяемого PR) не находится.
        only_git = self.root / 'only-git'
        only_git.mkdir()
        (only_git / 'git').symlink_to(shutil.which('git'))
        previous = os.getcwd()
        os.chdir(self.root)
        self.addCleanup(os.chdir, previous)
        self.path = f'bin{os.pathsep}{only_git}'
        code, output = self.main('limits')
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('codex не найден', output)
        code, _ = self.run_codex()
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertEqual([], self.records())


class RunTest(FakeCodexTestCase):
    def test_exhausted_limit_stops_before_codex_runs(self):
        self.config['limits'] = limits(95)
        code, output = self.run_codex()
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('за неделю 95 %', output)
        self.assertEqual([], self.records('exec'))
        self.assertEqual([], self.run_dirs())

    def test_command_isolates_codex_from_user_config_rules_network_and_tmp(self):
        for role in ('review', 'fix'):
            with self.subTest(role=role):
                self.record.unlink(missing_ok=True)
                code, output = self.run_codex(role=role)
                self.assertEqual(0, code, output)
                call = self.records('exec')[0]
                self.assertEqual(str(self.fake), call['argv0'])
                for flag in ('--ignore-user-config', '--ignore-rules'):
                    self.assertIn(flag, call['argv'])
                argv = call['argv']
                overrides = {argv[i + 1] for i, arg in enumerate(argv) if arg == '-c'}
                self.assertLessEqual({
                    'approval_policy="never"',
                    'sandbox_workspace_write.network_access=false',
                    'sandbox_workspace_write.exclude_slash_tmp=true',
                    'sandbox_workspace_write.exclude_tmpdir_env_var=true',
                }, overrides)
                self.assertEqual(str(self.repo), call['cwd'])

    def test_codex_environment_is_an_allow_list_without_bytecode(self):
        code, output = self.run_codex(role='fix', env={
            'AWS_SECRET_ACCESS_KEY': 'секрет', 'GH_TOKEN': 'секрет', 'LC_ALL': 'C.UTF-8',
            'https_proxy': 'http://proxy.invalid:3128', 'PYTHONDONTWRITEBYTECODE': ''})
        self.assertEqual(0, code, output)
        environment = self.records('exec')[0]['env']
        # Сравниваются только имена: сообщение о сбое не печатает значения окружения.
        self.assertEqual(set(), {'AWS_SECRET_ACCESS_KEY', 'GH_TOKEN'} & set(environment))
        self.assertEqual('C.UTF-8', environment['LC_ALL'])
        self.assertEqual('http://proxy.invalid:3128', environment['https_proxy'])
        self.assertEqual('1', environment['PYTHONDONTWRITEBYTECODE'])
        self.assertLessEqual({k for k in environment if not k.startswith('LC_')}
                             - {'PYTHONDONTWRITEBYTECODE'}, codex_executor.EXEC_ENVIRONMENT)

    def test_codex_gets_previous_umask_and_run_files_stay_private(self):
        code, output = self.run_codex()
        self.assertEqual(0, code, output)
        call = self.records('exec')[0]
        self.assertEqual(0o022, call['umask'])
        self.assertTrue(call['prompt'].startswith(codex_executor.PREAMBLE['review']))
        self.assertTrue(call['prompt'].endswith('Проверь зону branch.'))
        [run_dir] = self.run_dirs()
        self.assertEqual(0o700, stat.S_IMODE(self.out.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(run_dir.stat().st_mode))
        for name in ('prompt.md', 'log.txt', 'last.md'):
            with self.subTest(name=name):
                self.assertEqual(0o600, stat.S_IMODE((run_dir / name).stat().st_mode))
        self.assertEqual(0o022, os.umask(0o022), 'umask процесса не меняется')

    def test_exec_code_is_passed_through_except_reserved_codes(self):
        self.config['exec'] = {'code': 9}
        self.assertEqual(9, self.run_codex()[0])
        self.config['exec'] = {'code': 3}
        code, output = self.run_codex()
        self.assertEqual(codex_executor.EXIT_FAILED, code)
        self.assertIn('код выхода 3', output)

    def test_exec_that_cannot_start_is_unavailable(self):
        missing = str(self.root / 'absent' / 'codex')
        with mock.patch.object(codex_executor, 'build_command', return_value=[missing, 'exec']):
            code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('codex exec не запустился', output)
        self.assertNotIn('Traceback', output)

    def test_broken_sandbox_is_reported_with_own_exit_code(self):
        self.config['exec'] = {'log': ' exited 1 in 2ms:\nCommand denied by sandbox'}
        self.assertEqual(codex_executor.EXIT_SANDBOX, self.run_codex()[0])

    def test_denials_in_successful_run_are_a_warning(self):
        self.config['exec'] = {'log': ' succeeded in 3ms:\n exited 1 in 2ms:\nCommand denied by '
                                      'sandbox\n exited 1 in 2ms:\nCommand denied by sandbox'}
        code, output = self.run_codex()
        self.assertEqual(0, code, output)
        self.assertIn('песочница отказала в командах: 2', output)

    def test_empty_or_missing_final_message_is_not_success(self):
        for last in (None, '  \n'):
            with self.subTest(last=last):
                self.config['exec'] = {'last': last}
                code, output = self.run_codex()
                self.assertEqual(codex_executor.EXIT_EMPTY, code)
                self.assertIn('итог пуст', output)

    def test_timeout_kills_codex(self):
        self.config['exec'] = {'sleep': 60}
        started = time.monotonic()
        code, output = self.run_codex('--timeout', '1')
        self.assertEqual(codex_executor.EXIT_TIMEOUT, code)
        self.assertLess(time.monotonic() - started, 20)
        self.assertIn('не уложился в 1 с', output)

    def test_codex_children_are_killed_after_normal_exit(self):
        # Фоновый потомок Codex не должен писать в дерево после сверки и проверок координатора.
        late = self.root / 'late.txt'
        self.config['exec'] = {'spawn': {'path': str(late), 'delay': 1.5}}
        code, output = self.run_codex(role='fix')
        self.assertEqual(0, code, output)
        time.sleep(2.5)
        self.assertFalse(late.exists())

    def test_runs_in_the_same_second_get_separate_directories(self):
        self.assertEqual(0, self.run_codex()[0])
        self.assertEqual(0, self.run_codex()[0])
        self.assertEqual(2, len(self.run_dirs()))

    def test_stale_runs_are_removed_only_from_default_directory(self):
        old_run = '20261201-101010-fix-fix-1-abcd1234'
        kept = {'notes', '20261218-101010-review-x', '20261201-101011-review-link'}
        self.out.mkdir(parents=True, mode=0o700)
        old = time.time() - 8 * 24 * 3600
        for name in (old_run, 'notes'):
            (self.out / name).mkdir()
            os.utime(self.out / name, (old, old))
        (self.out / '20261218-101010-review-x').mkdir()
        (self.out / '20261201-101011-review-link').symlink_to(self.out / 'notes')

        self.assertEqual(0, self.run_codex()[0])
        self.assertTrue((self.out / old_run).exists(), 'каталог артефактов ревью не чистится')
        # Каталог по умолчанию задан через симлинк: сравнение по resolve().
        link = self.root / 'cache-link'
        link.symlink_to(self.out)
        with mock.patch.object(codex_executor, 'DEFAULT_OUT_DIR', link):
            self.assertEqual(0, self.run_codex()[0])
        names = {p.name for p in self.out.iterdir()}
        self.assertNotIn(old_run, names)
        self.assertLessEqual(kept, names)

    def test_label_cannot_escape_run_directory(self):
        with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
            codex_executor.main(self.run_arguments(role='fix', label='../x'))

    def test_unknown_model_family_is_a_usage_error(self):
        argv = self.run_arguments()
        argv[argv.index('--model') + 1] = 'nova'
        with self.assertRaises(SystemExit) as raised, mock.patch('sys.stderr'):
            codex_executor.main(argv)
        self.assertEqual(codex_executor.EXIT_USAGE, raised.exception.code)


class StopSignalTest(FakeCodexTestCase):
    def test_stopped_script_kills_codex_group(self):
        late = self.root / 'late.txt'
        self.config['exec'] = {'spawn': {'path': str(late), 'delay': 3}, 'sleep': 60}
        self.write_config()
        proc = subprocess.Popen(
            [sys.executable, '-E', '-s', str(SCRIPT), *self.run_arguments(role='fix')],
            env={**os.environ, 'PATH': self.path}, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        deadline = time.monotonic() + 20
        while not self.records('spawned') and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(self.records('spawned'), 'Codex не запустился')
        started = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        output, _ = proc.communicate(timeout=20)
        self.assertEqual(128 + signal.SIGTERM, proc.returncode, output)
        self.assertIn('остановлен сигналом SIGTERM', output)
        time.sleep(max(0.0, 4 - (time.monotonic() - started)))
        self.assertFalse(late.exists(), 'потомок Codex пережил скрипт')


class CallValidationTest(FakeCodexTestCase):
    def assert_usage_error(self, code, output, text):
        self.assertEqual(codex_executor.EXIT_USAGE, code, output)
        self.assertIn(text, output)
        self.assertNotIn('Traceback', output)
        self.assertEqual([], self.records(), 'Codex не запускается')

    def test_cwd_must_be_the_work_tree_root(self):
        (self.repo / 'sub').mkdir()
        self.assert_usage_error(*self.run_codex(cwd=self.repo / 'sub'), 'корнем рабочего дерева')

    def test_cwd_outside_git_or_missing_is_rejected(self):
        plain = self.root / 'plain'
        plain.mkdir()
        self.assert_usage_error(*self.run_codex(cwd=plain), 'не рабочее дерево git')
        self.assert_usage_error(*self.run_codex(cwd=self.root / 'absent'), 'не каталог')

    def test_home_or_its_ancestor_is_rejected(self):
        self.assert_usage_error(*self.run_codex(env={'HOME': str(self.repo)}), 'домашним')
        self.assert_usage_error(*self.run_codex(env={'HOME': str(self.repo / 'a' / 'b')}),
                                'домашним')

    def test_missing_prompt_file_is_rejected(self):
        self.prompt.unlink()
        self.assert_usage_error(*self.run_codex(), 'файл промпта не читается')

    def test_base_must_be_a_commit_of_the_repository(self):
        self.assert_usage_error(*self.run_codex(base='0123456789abcdef'), '--base не коммит')
        with self.assertRaises(SystemExit), mock.patch('sys.stderr'):
            codex_executor.main(self.run_arguments(base='HEAD'))

    def test_unusable_out_dir_is_unavailable_without_traceback(self):
        self.out.parent.mkdir()
        self.out.write_text('не каталог', encoding='utf-8')
        code, output = self.run_codex()
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code)
        self.assertIn('каталог прогонов не готов', output)
        self.assertEqual([], self.records('exec'))


class CodexInstructionsTest(FakeCodexTestCase):
    def assert_refused(self, *paths):
        for role in ('review', 'fix'):
            with self.subTest(role=role):
                code, output = self.run_codex(role=role)
                self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code, output)
                self.assertIn('ветка меняет инструкции Codex — выполни агентом Claude', output)
                for path in paths:
                    self.assertIn(path, output)
                self.assertEqual([], self.records(), 'Codex не запускается')

    def test_committed_agents_file_at_any_depth_is_refused(self):
        (self.repo / 'docs').mkdir()
        (self.repo / 'docs/AGENTS.override.md').write_text('правило\n', encoding='utf-8')
        git(self.repo, 'add', '.')
        git(self.repo, 'commit', '-q', '-m', 'agents')
        self.assert_refused('docs/AGENTS.override.md')

    def test_uncommitted_codex_and_agents_directories_are_refused(self):
        for name in ('sub/.codex/config.toml', '.agents/skills/x/SKILL.md'):
            (self.repo / name).parent.mkdir(parents=True)
            (self.repo / name).write_text('x\n', encoding='utf-8')
        self.assert_refused('sub/.codex/config.toml', '.agents/skills/x/SKILL.md')

    def test_similar_names_are_not_instructions(self):
        for name in ('agents.md', 'docs/AGENTS-notes.txt', 'codex/notes.md'):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_text('x\n', encoding='utf-8')
        code, output = self.run_codex()
        self.assertEqual(0, code, output)


class FixGuardTest(FakeCodexTestCase):
    def test_tracked_edits_and_new_visible_files_are_accepted(self):
        self.config['exec'] = {'write': ['tracked.txt', 'src/new.py']}
        code, output = self.run_codex(role='fix')
        self.assertEqual(0, code, output)

    def test_ignored_file_is_reported(self):
        self.config['exec'] = {'write': ['tracked.txt', 'ignored.txt']}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code)
        self.assertIn('  ignored.txt', output)
        self.assertNotIn('  tracked.txt', output)

    def test_agent_configuration_paths_are_reported(self):
        self.config['exec'] = {'write': ['.claude/settings.local.json', 'sub/.codex/config.toml']}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code)
        self.assertIn('.claude/settings.local.json', output)
        self.assertIn('sub/.codex/config.toml', output)

    def test_undecodable_path_is_printed_escaped(self):
        self.config['exec'] = {'write_hex': ['.claude/\xff.json'.encode('latin-1').hex()]}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code, output)
        self.assertIn('.claude/\\xff.json', output)

    def test_git_hook_is_reported(self):
        self.config['exec'] = {'write': ['.git/hooks/pre-commit']}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code)
        self.assertIn('pre-commit', output)

    def test_changed_git_config_stops_further_git_calls(self):
        self.config['exec'] = {'git': [['config', 'review.kit', 'x']]}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code, output)
        self.assertIn(str(self.repo / '.git' / 'config'), output)
        self.assertIn('git после прогона не запускался', output)

    def test_fsmonitor_from_changed_config_is_never_executed(self):
        # Регрессия W1: сверка запускала git с конфигом, который записал Codex.
        marker = self.root / 'fsmonitor-ran'
        hook = self.root / 'fsmonitor-hook'
        hook.write_text(f'#!/bin/sh\ntouch "{marker}"\n', encoding='utf-8')
        hook.chmod(0o755)
        self.config['exec'] = {'git': [['config', 'core.fsmonitor', str(hook)]],
                               'write': ['src/new.py']}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code, output)
        self.assertFalse(marker.exists(), 'git исполнил fsmonitor из конфига ветки')

    def test_submodule_git_directory_is_reported(self):
        self.config['exec'] = {'write': ['.git/modules/sub/hooks/post-checkout']}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code, output)
        self.assertIn('post-checkout', output)

    def test_new_ref_is_reported(self):
        self.config['exec'] = {'git': [['branch', 'side'], ['tag', 'v-side']]}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code, output)
        self.assertIn('ref изменён: refs/heads/side', output)
        self.assertIn('ref изменён: refs/tags/v-side', output)
        self.assertNotIn('HEAD изменился', output)

    def test_moved_head_is_reported(self):
        self.config['exec'] = {'commit': True}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code)
        self.assertIn('HEAD изменился', output)

    def test_symlink_to_skipped_directory_is_checked(self):
        # Ссылка на .git попадала под отсев каталогов раньше, чем в список симлинков.
        self.config['exec'] = {'symlinks': {'ignored.txt': '.git'}}
        code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code, output)
        self.assertIn('  ignored.txt', output)

    def test_failed_guard_is_unsafe_write(self):
        with mock.patch.object(codex_executor, 'unsafe_writes', side_effect=OSError('нет диска')):
            code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code)
        self.assertIn('сверка записи не удалась: нет диска', output)

    def test_guard_runs_even_after_timeout(self):
        self.config['exec'] = {'write': ['ignored.txt'], 'sleep': 60}
        code, _ = self.run_codex('--timeout', '1', role='fix')
        self.assertEqual(codex_executor.EXIT_UNSAFE_WRITE, code)


if __name__ == '__main__':
    unittest.main()
