"""Исполнитель Codex: модель, лимит, профиль прав, протокол app-server, копия fixer и перенос.

Сквозные тесты запускают поддельный `codex` из временного каталога в PATH: настоящий Codex
и его лимит не используются.
"""

import contextlib
import difflib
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
import tracemalloc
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
import json, os, signal, subprocess, sys, time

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
    if code := behaviour.get('python'):
        exec(code)
    if spawn := behaviour.get('spawn'):
        child = subprocess.Popen(
            [sys.executable, '-c', 'import sys, time; time.sleep(float(sys.argv[2])); '
             'open(sys.argv[1], "w").write("поздно")', os.path.join(os.getcwd(), spawn['path']),
             str(spawn['delay'])],
            start_new_session=spawn.get('session', False))
        record({'role': 'spawned', 'pid': child.pid})
    if marker := behaviour.get('term_marker'):
        def on_term(signum, frame):
            open(marker, 'w').write('TERM')
            sys.exit(143)
        signal.signal(signal.SIGTERM, on_term)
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

    def test_command_uses_permission_profile_instead_of_sandbox_flag(self):
        # С `-s` Codex 0.179 игнорирует профиль прав, и запрет чтения секретов не действует.
        command = codex_executor.build_command('/b/codex', 'gpt-6.3-astra', 'high', '/w',
                                               '/o/last.md', ['permissions.x={}', 'p="x"'])
        self.assertNotIn('-s', command)
        self.assertNotIn('--sandbox', command)
        self.assertEqual('gpt-6.3-astra', command[command.index('-m') + 1])
        overrides = [command[i + 1] for i, arg in enumerate(command) if arg == '-c']
        self.assertEqual(['model_reasoning_effort="high"', 'approval_policy="never"',
                          'permissions.x={}', 'p="x"'], overrides)
        self.assertEqual(['-C', '/w', '-o', '/o/last.md', '-'], command[-5:])

    def test_fixer_is_told_not_to_run_interpreters_tests_or_builds(self):
        # Кэши интерпретаторов в дереве дали бы ложный код 7; проверки — у координатора.
        self.assertIn('Не запускай интерпретаторы, тесты и сборку', codex_executor.PREAMBLE['fix'])
        # fix-scope велит прогонять тесты: у Codex этот раздел снят явно.
        self.assertIn('регрессионный тест напиши, но не запускай', codex_executor.PREAMBLE['fix'])

    def test_task_executes_spec_literally_and_invents_nothing(self):
        # Исполнитель части пишет код в той же копии, что fixer: те же запреты на пути и
        # содержимое, без запуска тестов. Решения принимает координатор: Codex исполняет готовое
        # ТЗ буквально, на пробел в ТЗ возвращает вопрос, а не додумывает.
        task = codex_executor.PREAMBLE['task']
        self.assertIn(codex_executor.COPY_RULES, task)
        self.assertIn(codex_executor.COPY_RULES, codex_executor.PREAMBLE['fix'])
        self.assertIn('Не запускай интерпретаторы, тесты и сборку', task)
        self.assertIn('исполнитель одной части задачи по техническому заданию', task)
        self.assertIn('Все решения уже приняты', task)
        self.assertIn('Ничего не придумывай сам', task)
        self.assertIn('не выбирай и не додумывай', task)
        self.assertIn('по каждому пункту ТЗ', task)
        self.assertNotIn('fix-scope', task)
        self.assertEqual(codex_executor.COPY_ROLES, {'fix', 'task'})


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
        # /tmp хоста с тысячами записей тест не трогает: свой SHARED_TMP — в тестах про /tmp.
        patcher = mock.patch.object(codex_executor, 'SHARED_TMP', str(self.root / 'no-shared-tmp'),
                                    create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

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

    def test_command_isolates_codex_from_user_config_rules_and_secrets(self):
        for role, base in (('review', ':read-only'), ('fix', ':workspace'),
                           ('task', ':workspace')):
            with self.subTest(role=role):
                self.record.unlink(missing_ok=True)
                code, output = self.run_codex(role=role)
                self.assertEqual(0, code, output)
                call = self.records('exec')[0]
                self.assertEqual(str(self.fake), call['argv0'])
                argv = call['argv']
                for flag in ('--ignore-user-config', '--ignore-rules'):
                    self.assertIn(flag, argv)
                self.assertNotIn('-s', argv)
                overrides = [argv[i + 1] for i, arg in enumerate(argv) if arg == '-c']
                self.assertIn('approval_policy="never"', overrides)
                self.assertIn('default_permissions="review_kit"', overrides)
                [profile] = [o for o in overrides if o.startswith('permissions.review_kit=')]
                self.assertIn(f'extends="{base}", network={{enabled=false}}', profile)
                self.assertIn(f'"{Path.home() / ".ssh"}"="none"', profile)
                workspace = self.repo if role == 'review' else Path(call['cwd'])
                self.assertEqual(str(workspace), call['cwd'])
                self.assertEqual(role != 'review', f'"{workspace}"="write"' in profile)

    def profile_access(self, call):
        [profile] = [arg for arg in call['argv'] if arg.startswith('permissions.review_kit=')]
        return codex_executor.tomllib.loads(profile)['permissions']['review_kit']['filesystem']

    @unittest.skipIf(codex_executor.tomllib is None, 'нет tomllib')
    def test_reviewer_does_not_read_ignored_local_configs_with_secrets(self):
        """Yii `main-local.php` (cookieValidationKey) и `settings.local.json` игнорируются git, как
        `.env`, а ревьюер их читал."""
        (self.repo / '.gitignore').write_text(
            'ignored.txt\n*-local.php\nParams-Local.php\n*.local.*\n.env*\nvendor/\n',
            encoding='utf-8')
        (self.repo / 'tracked-local.php').write_text('<?php\n', encoding='utf-8')
        git(self.repo, 'add', '-f', '.gitignore', 'tracked-local.php')
        git(self.repo, 'commit', '-q', '-m', 'ignore')
        hidden = ('config/main-local.php', 'config/Params-Local.php', 'app/settings.local.json',
                  'app/.env.local')
        for name in (*hidden, 'vendor/lib.php', 'config/main.php'):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_text('secret\n', encoding='utf-8')
        code, output = self.run_codex(base=git(self.repo, 'rev-parse', 'HEAD'))
        self.assertEqual(0, code, output)
        access = self.profile_access(self.records('exec')[0])
        for name in hidden:
            self.assertEqual('none', access.get(str(self.repo / name)), name)
        for name in ('tracked-local.php', 'vendor/lib.php', 'config/main.php', 'tracked.txt'):
            self.assertEqual([], [path for path, mode in access.items() if mode == 'none'
                                  and codex_executor.inside(str(self.repo / name), path)], name)

    @unittest.skipIf(codex_executor.tomllib is None, 'нет tomllib')
    def test_fixer_copy_of_run_directory_in_shared_tmp_lives_outside_it(self):
        """/tmp закрыт целиком: копия, которой нужен доступ, не может лежать в нём."""
        cache = self.root / 'home-cache' / 'codex'
        with mock.patch.object(codex_executor, 'SHARED_TMP', str(self.out), create=True), \
                mock.patch.object(codex_executor, 'DEFAULT_OUT_DIR', cache):
            self.config['exec'] = {'write': ['tracked.txt']}
            code, output = self.run_codex(role='fix')
        self.assertEqual(0, code, output)
        call = self.records('exec')[0]
        self.assertTrue(codex_executor.inside(call['cwd'], str(cache)), call['cwd'])
        self.assertEqual('tree', os.path.basename(call['cwd']))
        self.assertEqual('none', self.profile_access(call).get(str(self.out)))
        self.assertEqual('было\nправка\n', (self.repo / 'tracked.txt').read_text(encoding='utf-8'))
        self.assertEqual([], list(cache.iterdir()), 'копия и её каталог удалены')

    @unittest.skipIf(codex_executor.tomllib is None, 'нет tomllib')
    def test_reviewer_of_linked_worktree_gets_git_directories_of_main_checkout(self):
        linked = self.root / 'wt' / 'feature'
        git(self.repo, 'worktree', 'add', '-q', str(linked))
        with mock.patch.object(codex_executor, 'outer_directories', return_value=[str(self.root)]):
            code, output = self.run_codex(cwd=linked)
        self.assertEqual(0, code, output)
        argv = self.records('exec')[0]['argv']
        [profile] = [arg for arg in argv if arg.startswith('permissions.review_kit=')]
        access = codex_executor.tomllib.loads(profile)['permissions']['review_kit']['filesystem']
        denied = [path for path, mode in access.items() if mode == 'none']
        for path in (self.repo / '.git', self.repo / '.git/worktrees/feature', linked):
            self.assertEqual([], [d for d in denied if codex_executor.inside(str(path), d)], path)
        self.assertIn(str(self.repo / 'tracked.txt'), denied)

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

    def test_codex_child_in_its_own_session_is_killed_before_guard(self):
        # Регрессия R3-W3: Codex 0.179 уводит команды в свои группы, killpg их не гасил.
        late = self.root / 'late.txt'
        self.config['exec'] = {'spawn': {'path': str(late), 'delay': 1, 'session': True}}
        code, output = self.run_codex(role='fix')
        self.assertEqual(0, code, output)
        pid = self.records('spawned')[0]['pid']
        time.sleep(2)
        self.assertFalse(late.exists(), 'потомок Codex в своей сессии пережил скрипт')
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_codex_gets_term_before_kill(self):
        # Codex гасит свои группы команд сам — только если получил TERM, а не сразу KILL.
        marker = self.root / 'term.txt'
        self.config['exec'] = {'term_marker': str(marker), 'sleep': 60}
        code, _ = self.run_codex('--timeout', '1')
        self.assertEqual(codex_executor.EXIT_TIMEOUT, code)
        self.assertEqual('TERM', marker.read_text(encoding='utf-8'))

    def test_runs_in_the_same_second_get_separate_directories(self):
        self.assertEqual(0, self.run_codex()[0])
        self.assertEqual(0, self.run_codex()[0])
        self.assertEqual(2, len(self.run_dirs()))

    def test_stale_runs_are_removed_only_from_default_directory(self):
        old_run = '20261201-101010-fix-fix-1-abcd1234'
        old_task = '20261201-101010-task-task-1-abcd1234'
        kept = {'notes', '20261218-101010-review-x', '20261201-101011-review-link'}
        self.out.mkdir(parents=True, mode=0o700)
        old = time.time() - 8 * 24 * 3600
        for name in (old_run, old_task, 'notes'):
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
        self.assertNotIn(old_task, names)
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
        for session in (False, True):
            with self.subTest(session=session):
                self.stop_script_and_check_children(session)

    def stop_script_and_check_children(self, session):
        late = self.root / f'late-{session}.txt'
        if self.record.exists():
            self.record.unlink()
        self.config['exec'] = {'spawn': {'path': str(late), 'delay': 3, 'session': session},
                               'sleep': 60}
        self.write_config()
        # Как в setUp, /tmp хоста с тысячами записей не участвует: SHARED_TMP — свой.
        runner = ('import sys; sys.path.insert(0, sys.argv[1]); import codex_executor; '
                  'codex_executor.SHARED_TMP = sys.argv[2]; '
                  'sys.exit(codex_executor.main(sys.argv[3:]))')
        proc = subprocess.Popen(
            [sys.executable, '-E', '-s', '-c', runner, str(SCRIPT.parent),
             str(self.root / 'no-shared-tmp'), *self.run_arguments(role='fix')],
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
        self.assertEqual([], list(self.out.glob(f'*/{codex_executor.COPY_DIR_NAME}')),
                         'копия fixer удаляется и при остановке сигналом')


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
        for role in ('review', 'fix', 'task'):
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

    def test_case_variants_are_refused(self):
        # Регрессия R3-W1: на нечувствительной к регистру ФС это те же инструкции Codex.
        (self.repo / 'Agents.md').write_text('правило\n', encoding='utf-8')
        git(self.repo, 'add', '.')
        git(self.repo, 'commit', '-q', '-m', 'agents')
        for name in ('.CODEX/config.toml', 'sub/.Agents/skills/x/SKILL.md'):
            (self.repo / name).parent.mkdir(parents=True)
            (self.repo / name).write_text('x\n', encoding='utf-8')
        self.assert_refused('Agents.md', '.CODEX/config.toml', 'sub/.Agents/skills/x/SKILL.md')

    def commit_base(self):
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'base')
        self.base = git(self.repo, 'rev-parse', 'HEAD')

    def make_config_dir(self):
        (self.repo / 'cfg').mkdir()
        (self.repo / 'cfg/config.toml').write_text('model = "x"\n', encoding='utf-8')

    def test_branch_adding_instruction_symlinks_is_refused(self):
        # Регрессия R3-W1: у `.codex` без каталога-родителя проверялся только родитель.
        self.make_config_dir()
        (self.repo / 'sub').mkdir()
        os.symlink('cfg', self.repo / '.codex')
        os.symlink('../cfg', self.repo / 'sub/.agents')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'links')
        self.assert_refused('.codex', 'sub/.agents')

    def test_branch_changing_target_of_base_symlink_is_refused(self):
        # Регрессия R3-W1 (проба p4): в базе AGENTS.md -> CLAUDE.md, ветка правит только CLAUDE.md.
        (self.repo / 'CLAUDE.md').write_text('было\n', encoding='utf-8')
        os.symlink('CLAUDE.md', self.repo / 'AGENTS.md')
        self.commit_base()
        (self.repo / 'CLAUDE.md').write_text('стало\n', encoding='utf-8')
        git(self.repo, 'commit', '-q', '-am', 'claude')
        self.assert_refused('AGENTS.md -> CLAUDE.md')

    def test_uncommitted_change_inside_symlinked_codex_directory_is_refused(self):
        self.make_config_dir()
        os.symlink('cfg', self.repo / '.codex')
        self.commit_base()
        (self.repo / 'cfg/config.toml').write_text('model = "y"\n', encoding='utf-8')
        self.assert_refused('.codex -> cfg')

    def test_ignored_symlink_on_disk_is_checked_too(self):
        # Не в HEAD, а только на диске: Codex читает его всё равно.
        (self.repo / '.gitignore').write_text('ignored.txt\n.codex\n', encoding='utf-8')
        self.make_config_dir()
        self.commit_base()
        os.symlink('cfg', self.repo / '.codex')
        (self.repo / 'cfg/config.toml').write_text('model = "y"\n', encoding='utf-8')
        self.assert_refused('.codex -> cfg')

    def test_symlink_whose_target_is_untouched_is_accepted(self):
        (self.repo / 'CLAUDE.md').write_text('было\n', encoding='utf-8')
        os.symlink('CLAUDE.md', self.repo / 'AGENTS.md')
        self.commit_base()
        (self.repo / 'tracked.txt').write_text('стало\n', encoding='utf-8')
        code, output = self.run_codex()
        self.assertEqual(0, code, output)

    def make_retarget_base(self):
        # Проба p5: AGENTS.md -> a -> real.md и .codex -> d -> cfgA.
        for name, text in (('real.md', 'было\n'), ('notes.txt', 'заметка\n'),
                           ('cfgA/config.toml', 'model = "a"\n'),
                           ('cfgB/config.toml', 'model = "b"\n')):
            (self.repo / name).parent.mkdir(exist_ok=True)
            (self.repo / name).write_text(text, encoding='utf-8')
        os.symlink('real.md', self.repo / 'a')
        os.symlink('a', self.repo / 'AGENTS.md')
        os.symlink('cfgA', self.repo / 'd')
        os.symlink('d', self.repo / '.codex')
        self.commit_base()

    def retarget(self, link, target):
        (self.repo / link).unlink()
        os.symlink(target, self.repo / link)

    def test_branch_retargeting_intermediate_link_is_refused(self):
        # Регрессия R4-W2 (проба p5): realpath цели не менялся, а промежуточный ярлык — да.
        self.make_retarget_base()
        self.retarget('a', 'notes.txt')
        self.retarget('d', 'cfgB')
        git(self.repo, 'commit', '-q', '-am', 'retarget')
        self.assert_refused('AGENTS.md -> a -> notes.txt', '.codex -> d -> cfgB')

    def test_uncommitted_retarget_of_intermediate_link_is_refused(self):
        self.make_retarget_base()
        self.retarget('a', 'notes.txt')
        self.assert_refused('AGENTS.md -> a -> notes.txt')

    def test_branch_replacing_link_target_with_link_to_unchanged_file_is_refused(self):
        # Регрессия R4-W2 (проба p6): в базе AGENTS.md -> CLAUDE.md, ветка делает CLAUDE.md
        # ярлыком на существующий неизменённый файл.
        (self.repo / 'tests/fixtures').mkdir(parents=True)
        (self.repo / 'tests/fixtures/prompt.txt').write_text('чужой текст\n', encoding='utf-8')
        (self.repo / 'CLAUDE.md').write_text('было\n', encoding='utf-8')
        os.symlink('CLAUDE.md', self.repo / 'AGENTS.md')
        self.commit_base()
        self.retarget('CLAUDE.md', 'tests/fixtures/prompt.txt')
        git(self.repo, 'commit', '-q', '-am', 'link')
        self.assert_refused('AGENTS.md -> CLAUDE.md -> tests/fixtures/prompt.txt')

    def test_link_loop_is_refused(self):
        os.symlink('x', self.repo / 'AGENTS.md')
        os.symlink('AGENTS.md', self.repo / 'x')
        self.commit_base()
        self.assert_refused(f'AGENTS.md: цепочка ярлыков длиннее {codex_executor.MAX_LINK_DEPTH}')

    def test_untouched_chain_through_links_is_accepted(self):
        self.make_retarget_base()
        (self.repo / 'tracked.txt').write_text('стало\n', encoding='utf-8')
        code, output = self.run_codex()
        self.assertEqual(0, code, output)


    def test_similar_names_are_not_instructions(self):
        for name in ('docs/AGENTS-notes.txt', 'codex/notes.md', 'notes/agents.txt', '.codexrc'):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_text('x\n', encoding='utf-8')
        code, output = self.run_codex()
        self.assertEqual(0, code, output)


class DisplayAndDiffTest(unittest.TestCase):
    """Однозначный показ путей и строк, таблица невидимых символов, сравнение с бюджетом."""

    def test_shown_escapes_every_ambiguous_character(self):
        cases = {'обычный путь/файл.txt': 'обычный путь/файл.txt', 'a\nb': 'a\\x0ab',
                 'a\\b': 'a\\\\b', 'a\tb': 'a\\x09b', '\x85': '\\x85', b'\xff': '\\[xff]',
                 'ㅤ': '\\u3164', '\U000e0041': '\\U000e0041', 'a b': 'a\\u2028b',
                 'a\xa0b': 'a\\xa0b'}
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(expected, codex_executor.shown(value))

    def test_invisible_table_covers_fillers_and_default_ignorables(self):
        codes = [0x00AD, 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180E, 0x180F, 0x200B,
                 0x200F, 0x202A, 0x202E, 0x2060, 0x2066, 0x206F, 0x2800, 0x3164, 0xFE00, 0xFE0F,
                 0xFEFF, 0xFFA0, 0x1D159, 0x1D173, 0xE0001, 0xE0100, 0xE0FFF]
        for code in codes:
            with self.subTest(code=f'U+{code:04X}'):
                self.assertTrue(codex_executor.unsafe(chr(code)))
        for code in (0x00A0, 0x1680, 0x2000, 0x2007, 0x200A, 0x202F, 0x205F, 0x3000):
            with self.subTest(code=f'U+{code:04X}'):
                self.assertTrue(codex_executor.unsafe(chr(code)))
        for char in 'aя€ 😀':
            with self.subTest(char=char):
                self.assertFalse(codex_executor.unsafe(char))

    def test_opcodes_rebuild_the_new_side_and_match_difflib(self):
        random = __import__('random').Random(7)
        for _ in range(500):
            before = [random.randrange(4) for _ in range(random.randint(0, 25))]
            after = [random.randrange(4) for _ in range(random.randint(0, 25))]
            codes = codex_executor.diff_opcodes(before, after)
            rebuilt = [line for tag, i1, i2, j1, j2 in codes
                       for line in (before[i1:i2] if tag == 'equal' else after[j1:j2])]
            self.assertEqual(after, rebuilt, (before, after))
            expected = difflib.SequenceMatcher(None, before, after).get_matching_blocks()[:-1]
            self.assertEqual(expected, codex_executor.matching_blocks(before, after))

    def test_work_budget_stops_comparison(self):
        before = [f'line {index}\n' for index in range(2000)]
        after = [line if index % 2 else f'c{index}\n' for index, line in enumerate(before)]
        self.assertIsNotNone(codex_executor.matching_blocks(before, after))
        with mock.patch.object(codex_executor, 'DIFF_COST_LIMIT', 10 ** 5):
            self.assertIsNone(codex_executor.matching_blocks(before, after))
            self.assertIsNone(codex_executor.diff_opcodes(before, after))
            self.assertIsNotNone(codex_executor.diff_opcodes(before, before[:1000] + ['x\n']
                                                             + before[1000:]))

    def test_encoding_declaration_other_than_utf8_is_rejected(self):
        """С `coding: utf-7` текст `+AAo-` в комментарии Python читает как перевод строки и
        исполняет код за ним; с `unicode_escape` — так же `\\x0a`."""
        hidden = b'x = 1  # comment +AAo-print("HIDDEN RUNS")\n'
        rejected = {
            b'# -*- coding: utf-7 -*-\n' + hidden: 'строка 1: объявление кодировки utf-7',
            b'#!/usr/bin/env python3\n# coding: unicode_escape\n':
                'строка 2: объявление кодировки unicode_escape',
            b'# vim: set fileencoding=utf-7 :\n': 'строка 1: объявление кодировки utf-7',
            b'# coding: no-such-codec\n': 'строка 1: объявление кодировки no-such-codec',
        }
        for data, expected in rejected.items():
            with self.subTest(data=data):
                self.assertEqual(expected, codex_executor.content_problem(None, data))
        owner = b'# coding: utf-7\nx = 1\n'
        self.assertEqual('строка 1: объявление кодировки utf-7',
                         codex_executor.content_problem(owner, owner + hidden))
        for data in (b'# -*- coding: utf-8 -*-\n', b'# coding=utf8\n',
                     b'#!/bin/sh\n# vim: set fileencoding=utf-8 :\n',
                     b'# -*- coding: utf-8-unix -*-\n', b'x = 1\n\n# coding: utf-7\n'):
            with self.subTest(data=data):
                self.assertIsNone(codex_executor.content_problem(None, data))

    def test_encoding_declaration_check_does_not_copy_long_first_lines(self):
        """Строки 1–2 копировались целиком: строка 1 в 60 МиБ при правке дальше — +120 МиБ."""
        long = b'x' * (4 * 2 ** 20)
        cases = {long + b'\n# coding: utf-7\n' + long: 'строка 2: объявление кодировки utf-7',
                 b'# coding: utf-7 ' + long + b'\n' + long: 'строка 1: объявление кодировки utf-7',
                 b'#!/bin/sh\n' + long: None, long + b'\r' + long: None}
        for data, expected in cases.items():
            with self.subTest(expected=expected, size=len(data)):
                tracemalloc.start()
                try:
                    problem = codex_executor.coding_problem(data)
                    peak = tracemalloc.get_traced_memory()[1]
                finally:
                    tracemalloc.stop()
                self.assertEqual(expected, problem)
                self.assertLess(peak, 2 ** 20)

    def test_emoji_search_of_large_file_does_not_copy_lines(self):
        """Изменённая середина в мегабайты (до 8 МиБ допустимы) ищется без копий строк."""
        old = b''.join(b'line %d\n' % index for index in range(600000))
        first, emoji, last = (old.index(b'line %d\n' % index) for index in (100000, 300000, 400000))
        new = (old[:first] + old[first:emoji].upper() + '\u26a0\ufe0f\n'.encode()
               + old[emoji:last].upper() + old[last:])
        tracemalloc.start()
        try:
            number = codex_executor.unshown_emoji_line(old, new)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(300001, number)
        self.assertLess(peak, 2 ** 20)

    def test_emoji_with_variation_selector_or_joiner_pass_and_other_uses_are_rejected(self):
        """Решение владельца 24.12.2026: эмодзи вроде знака предупреждения с U+FE0F и
        «человек за ноутбуком» с U+200D допустимы; вне эмодзи эти символы невидимы."""
        for text in ('\u26a0\ufe0f Проверить', '\u2714\ufe0f', '\U0001f937\u200d\u2642\ufe0f',
                     '\U0001f468\u200d\U0001f4bb', '1\ufe0f\u20e3', '\U0001f469\U0001f3fd\u200d'
                     '\U0001f4bb'):
            with self.subTest(text=text):
                self.assertIsNone(codex_executor.content_problem(None, f'{text}\n'.encode()))
        rejected = {'a\ufe0f': 'U+FE0F', 'x\u200dy': 'U+200D', '\U0001f680\u200d': 'U+200D',
                    '\ufe0f в начале': 'U+FE0F', '\u26a0\ufe0e': 'U+FE0E', '1\ufe0f': 'U+FE0F',
                    'name\u200d\U0001f680': 'U+200D', '\U0001f3f4\U000e0067\U000e007f': 'U+E0067'}
        for text, kind in rejected.items():
            with self.subTest(text=text):
                self.assertEqual(f'строка 1: {kind}',
                                 codex_executor.content_problem(None, f'{text}\n'.encode()))
        self.assertIsNotNone(codex_executor.path_problem('\u26a0\ufe0f.txt'.encode()))

    def test_long_line_with_emoji_is_rejected_by_length_without_parsing_emoji(self):
        """Строка 60 МиБ с одним эмодзи разбиралась по символам: 8,2 с и +660 МиБ."""
        line = 'x' * 5000 + '\u26a0\ufe0f'
        with mock.patch.object(codex_executor, 'emoji_blanked',
                               side_effect=AssertionError('разбор эмодзи')):
            self.assertEqual('строка 1: 5002 символов — больше 1000',
                             codex_executor.content_problem(None, f'{line}\n'.encode()))
        self.assertEqual('строка 1: одиночный CR',
                         codex_executor.content_problem(None, b'x\ry' * 1000 + b'\n'))

    def test_block_over_the_limit_is_summarized_without_building_its_text(self):
        """Файл 55 МиБ, сокращённый до строки, собирался в текст целиком (5,6 с, 825 МиБ памяти)
        ради сводки; то же у файла, заменённого целиком при прежнем размере."""
        real, built = codex_executor.diff_line, []

        def diff_line(*args):
            built.append(args)
            return real(*args)

        old = b''.join(b'\x01 %d\n' % index for index in range(60000))
        cases = {'сокращён': (old, b'x\n'), 'заменён': (old, old.replace(b'\x01', b'\x02'))}
        for name, (before, after) in cases.items():
            with self.subTest(name), mock.patch.object(codex_executor, 'diff_line', diff_line):
                built.clear()
                diff = codex_executor.TransferDiff()
                diff.add(b'big.txt', before, after)
                diff.add(b'small.txt', b'a\n', b'b\n')
                self.assertEqual([], built)
                self.assertEqual([b'big.txt', b'small.txt'], diff.unshown)
                self.assertIn('=== изменён: big.txt\nсодержимое не показано: transfer.diff больше '
                              '256 КиБ'.encode(), diff.blocks[1])
        diff = codex_executor.TransferDiff()
        diff.add(b'small.txt', b'a\n', b'b\n')
        self.assertEqual([], diff.unshown)
        self.assertIn(b'-a\n+b\n', diff.blocks[1])

    def compared(self):
        """Подмена diff_opcodes: список длин сравниваемых сторон."""
        real, calls = codex_executor.diff_opcodes, []

        def diff_opcodes(before, after):
            calls.append((len(before), len(after)))
            return real(before, after)

        return calls, mock.patch.object(codex_executor, 'diff_opcodes', diff_opcodes)

    def test_content_check_of_large_file_parses_only_changed_part(self):
        """content_problem строил списки и Counter всего файла: 16 МиБ коротких строк — сотни
        мегабайт ради одной новой строки."""
        old = b''.join(b'line %d\n' % index for index in range(300000))
        new = old[:len(old) // 2] + 'changed \u3164\n'.encode('utf-8') + old[len(old) // 2:]
        tracemalloc.start()
        try:
            problem = codex_executor.content_problem(old, new)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(f'строка {old[:len(old) // 2].count(10) + 1}: U+3164', problem)
        self.assertLess(peak, 2 ** 20)

    def test_small_change_in_large_file_compares_only_its_middle(self):
        lines = [f'line {index}\n' for index in range(300000)]
        old = ''.join(lines).encode()
        new = ''.join(lines[:150000] + ['changed\n'] + lines[150001:]).encode()
        calls, patcher = self.compared()
        with patcher:
            text, complete = codex_executor.diff_block(b'big.txt', old, new, 2 ** 18)
        self.assertTrue(complete)
        self.assertEqual([(7, 7)], calls)
        self.assertIn('@@ -149998,7 +149998,7 @@\n line 149997\n line 149998\n line 149999\n'
                      '-line 150000\n+changed\n line 150001\n line 150002\n line 150003\n', text)

    def test_trimming_common_ends_does_not_change_blocks(self):
        random = __import__('random').Random(5)
        alphabet = [b'a\n', b'b\n', b'a', b'\n', b'x\r\n', b'\x01\n', b'bb\n']
        whole = mock.patch.object(codex_executor, 'changed_middle',
                                  lambda old, new: (0, len(old), len(new)))
        for _ in range(2000):
            base = [random.choice(alphabet) for _ in range(random.randint(0, 40))]
            edited = list(base)
            for _ in range(random.randint(1, 3)):
                index = random.randint(0, len(edited))
                edited[index:index + random.randint(0, 2)] = random.choices(
                    alphabet, k=random.randint(0, 2))
            old, new = b''.join(base), b''.join(edited)
            if old == new:
                continue
            with whole:
                expected = codex_executor.diff_block(b'f', old, new, 2 ** 18)
            self.assertEqual(expected, codex_executor.diff_block(b'f', old, new, 2 ** 18),
                             (old, new))


class LinkChainTest(unittest.TestCase):
    """Покомпонентное разрешение цепочки ярлыков по lookup дерева."""

    TREE = {'a': ('link', 'docs/b'), 'docs': ('dir',), 'docs/b': ('link', '../real'),
            'real': ('dir',), 'real/x.md': ('file',), 'abs': ('link', '/repo/real/x.md'),
            'out': ('link', '../../etc/passwd'), 'far': ('link', '/etc/passwd'),
            'via': ('link', 'a/x.md'), 'gone': ('link', 'new/file.md')}

    def chain(self, start):
        return codex_executor.resolve_chain(start, self.TREE.get, '/repo')

    def test_every_link_on_the_way_is_a_chain_member(self):
        self.assertEqual(['via', 'a', 'docs/b', 'real/x.md'], self.chain('via'))

    def test_absolute_target_inside_root_is_followed_and_outside_stops(self):
        self.assertEqual(['abs', 'real/x.md'], self.chain('abs'))
        self.assertEqual(['far'], self.chain('far'))
        self.assertEqual(['out'], self.chain('out'))

    def test_missing_target_is_the_last_member(self):
        self.assertEqual(['gone', 'new/file.md'], self.chain('gone'))

    def test_change_inside_final_directory_or_of_any_member_touches_chain(self):
        chain = self.chain('a')
        self.assertTrue(codex_executor.chain_touched(chain, {'docs/b'}))
        self.assertTrue(codex_executor.chain_touched(chain, {'docs'}))
        self.assertTrue(codex_executor.chain_touched(chain, {'real/new.toml'}))
        self.assertFalse(codex_executor.chain_touched(chain, {'docs/other.md', 'realx'}))


class PermissionProfileTest(unittest.TestCase):
    """Профиль прав вместо `-s`: белый список чтения, без сети, у fixer запись только в копию."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.home = self.base / 'home'
        (self.home / '.ssh').mkdir(parents=True)
        (self.home / '.netrc').write_text('x\n', encoding='utf-8')
        codex_home = self.home / '.codex'
        for name in ('packages/standalone', 'tmp/arg0', 'sessions', 'shell_snapshots'):
            (codex_home / name).mkdir(parents=True)
        for name in ('auth.json', 'config.toml', 'AGENTS.md'):
            (codex_home / name).write_text('x\n', encoding='utf-8')
        self.codex = codex_home / 'packages/standalone/codex'
        self.codex.write_text('', encoding='utf-8')
        self.plugin = self.home / '.claude/plugins/cache/m/review-kit/1.0'
        (self.plugin / 'agents').mkdir(parents=True)
        self.tree = self.base / 'srv' / 'projects' / 'repo'
        self.tree.mkdir(parents=True)
        self.workspace = self.base / 'run' / 'tree'
        self.workspace.mkdir(parents=True)
        patcher = mock.patch.dict(os.environ, {'HOME': str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop('CODEX_HOME', None)
        for name, value in (('PLUGIN_ROOT', str(self.plugin)),
                            ('CLAUDE_TMP', str(self.base / 'no-claude-tmp')),
                            ('SHARED_TMP', str(self.base / 'no-shared-tmp'))):
            patcher = mock.patch.object(codex_executor, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    def overrides(self, role, hidden=(), git_dirs=()):
        return codex_executor.permission_overrides(role, str(self.codex), self.workspace,
                                                   self.tree, hidden, git_dirs)

    def profile(self, role, hidden=(), git_dirs=()):
        overrides = self.overrides(role, hidden, git_dirs)
        self.assertEqual('default_permissions="review_kit"', overrides[1])
        if codex_executor.tomllib is None:
            self.skipTest('нет tomllib')
        return codex_executor.tomllib.loads(overrides[0])['permissions']['review_kit']

    def denied(self, role, hidden=(), git_dirs=()):
        access = self.profile(role, hidden, git_dirs)['filesystem']
        return {path for path, mode in access.items() if mode == 'none'}

    def assert_open(self, denied, *paths):
        """Путь не закрыт ни сам, ни через закрытого предка."""
        for path in map(str, paths):
            self.assertEqual([], [d for d in denied if codex_executor.inside(path, d)], path)

    def files(self, *names):
        for name in names:
            path = self.base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('секрет\n', encoding='utf-8')
        return [self.base / name for name in names]

    def test_secrets_are_denied_for_both_roles_even_when_missing(self):
        codex_home = self.home / '.codex'
        for role in ('review', 'fix'):
            with self.subTest(role=role):
                profile = self.profile(role)
                self.assertEqual({'enabled': False}, profile['network'])
                access = profile['filesystem']
                for name in codex_executor.SECRET_PATHS:
                    self.assertEqual('none', access[str(self.home / name)], name)
                for name in ('auth.json', 'config.toml', 'AGENTS.md', 'sessions'):
                    self.assertEqual('none', access[str(codex_home / name)], name)
                # Без бинаря и его ссылок песочница не запустит Codex (bwrap: execvp).
                for name in ('packages', 'tmp', 'shell_snapshots'):
                    self.assertNotIn(str(codex_home / name), access)
                self.assertNotIn(str(codex_home), access)

    def test_home_is_closed_except_chains_to_codex_plugin_and_workspace(self):
        self.workspace = self.home / '.cache/review-kit/codex/run-1/tree'
        self.workspace.mkdir(parents=True)
        secrets = self.files(
            'home/.claude.json', 'home/.bash_history', 'home/.expo-token', 'home/notes/a.md',
            'home/.claude/.credentials.json', 'home/.claude/projects/p/memory.md',
            'home/.claude/settings.json', 'home/.claude/plugins/known_marketplaces.json',
            'home/.claude/plugins/cache/m/other-kit/1.0/x.md',
            'home/.claude/plugins/cache/m/review-kit/0.9/x.md',
            'home/.cache/review-kit/codex/run-0/prompt.md', 'home/.local/bin/gh')
        binary = self.codex
        self.codex = self.home / '.local/bin/codex'
        self.codex.symlink_to(binary)
        for role in ('review', 'fix'):
            with self.subTest(role=role):
                denied = self.denied(role)
                for path in secrets:
                    self.assertTrue(any(codex_executor.inside(str(path), d) for d in denied),
                                    path)
                self.assert_open(denied, self.plugin, self.workspace, self.codex, binary,
                                 self.home / '.codex/tmp', self.home / '.codex/shell_snapshots')
                # Закрыты соседи на каждом уровне цепочки, а не её звенья.
                for path in (self.home / '.claude', self.home / '.claude/plugins',
                             self.home / '.cache', self.home / '.local/bin'):
                    self.assertNotIn(str(path), denied)
                self.assertIn(str(self.home / '.claude/projects'), denied)
                self.assertIn(str(self.home / '.claude/plugins/cache/m/other-kit'), denied)

    def test_neighbours_of_tree_are_closed_and_fixer_does_not_see_the_tree(self):
        neighbours = self.files('srv/projects/other/.env', 'srv/projects/.ai-context/index.md',
                                'srv/backups/dump.sql')
        self.files('srv/projects/repo/src.py')
        top = str(self.base / 'srv')
        with mock.patch.object(codex_executor, 'outer_directories', return_value=[top]):
            review, fix = self.denied('review'), self.denied('fix')
        for denied in (review, fix):
            for path in neighbours:
                self.assertTrue(any(codex_executor.inside(str(path), d) for d in denied), path)
            self.assert_open(denied, self.workspace, self.plugin)
            self.assertNotIn(top, denied)
        self.assert_open(review, self.tree)
        self.assertTrue(any(codex_executor.inside(str(self.tree), d) for d in fix))

    def test_reviewer_of_linked_worktree_reads_git_directories_of_main_checkout(self):
        """Каталоги git linked worktree лежат в основном checkout: без них git ревьюера падает
        (`fatal: not a git repository`), а файлы основного checkout остаются закрытыми."""
        main = self.base / 'srv/projects/main'
        main.mkdir(parents=True)
        git(main, 'init', '-q')
        [readme] = self.files('srv/projects/main/README.md')
        git(main, 'add', '.')
        git(main, 'commit', '-q', '-m', 'init')
        self.tree = self.base / 'srv/projects/main-wt/feature'
        git(main, 'worktree', 'add', '-q', str(self.tree))
        repo = codex_executor.open_repo(str(self.tree))
        git_dirs = (repo.git_dir, repo.common_dir)
        self.assertFalse(codex_executor.inside(repo.common_dir, str(self.tree)))
        fix_workspace = self.workspace
        with mock.patch.object(codex_executor, 'outer_directories',
                               return_value=[str(self.base / 'srv')]):
            self.workspace = self.tree
            review = self.denied('review', git_dirs=git_dirs)
            self.workspace = fix_workspace
            fix = self.denied('fix', git_dirs=git_dirs)
        self.assert_open(review, self.tree, repo.git_dir, repo.common_dir)
        for denied in (review, fix):
            self.assertTrue(any(codex_executor.inside(str(readme), d) for d in denied))
        for path in (self.tree, repo.git_dir, repo.common_dir):
            self.assertTrue(any(codex_executor.inside(str(path), d) for d in fix), path)

    def test_tree_in_system_directory_still_closes_host_directories(self):
        """Дерево и копия в /tmp: записи /srv, /home, /mnt и /media хоста всё равно закрыты."""
        if not any(codex_executor.inside(str(self.base), system)
                   for system in codex_executor.SYSTEM_ROOTS):
            self.skipTest('временный каталог не в системном каталоге')
        entries = []
        for top in ('/srv', '/home', '/mnt', '/media'):
            with contextlib.suppress(OSError):
                entries += [os.path.join(top, name) for name in os.listdir(top)]
        entries = [path for path in entries
                   if not codex_executor.inside(str(self.base), os.path.realpath(path))
                   and not codex_executor.system_path(os.path.realpath(path))]
        if not entries:
            self.skipTest('в /srv, /home, /mnt и /media хоста нет записей')
        for role in ('review', 'fix'):
            with self.subTest(role=role):
                denied = self.denied(role)
                for path in entries:
                    self.assertTrue(any(codex_executor.inside(os.path.realpath(path), d)
                                        for d in denied), path)

    def test_link_to_system_directory_does_not_close_it(self):
        """Ярлык из закрываемого каталога на системный: закрытый /etc или /usr/lib не дал бы
        песочнице стартовать (`execvp /bin/sh: Permission denied`), а открыты они и так."""
        claude_tmp = self.base / 'claude-tmp'
        (claude_tmp / 'other-session').mkdir(parents=True)
        neighbour = self.base / 'srv/backups'
        neighbour.mkdir(parents=True)
        system = [os.path.realpath(path) for path in ('/etc', '/usr/lib', '/usr/bin')]
        (self.base / 'srv/conf').symlink_to('/etc')
        (self.base / 'srv/libs').symlink_to('/usr/lib')
        (self.base / 'srv/everything').symlink_to('/')
        (self.home / '.local/bin').mkdir(parents=True)
        (self.home / '.local/bin/codex').symlink_to(self.codex)
        (self.home / '.local/bin/python3').symlink_to('/usr/bin/python3')
        (self.home / 'backups').symlink_to(neighbour)
        (self.base / 'srv/session').symlink_to(claude_tmp / 'other-session')
        self.codex = self.home / '.local/bin/codex'
        with mock.patch.object(codex_executor, 'outer_directories',
                               return_value=[str(self.base / 'srv')]), \
                mock.patch.object(codex_executor, 'CLAUDE_TMP', str(claude_tmp)):
            for role in ('review', 'fix'):
                with self.subTest(role=role):
                    denied = self.denied(role)
                    self.assert_open(denied, '/', *system)
                    self.assertNotIn(os.path.realpath('/usr/bin/python3'), denied)
                    # Цель внутри закрываемого каталога закрыта, даже если он в /tmp.
                    self.assertIn(str(neighbour), denied)
                    self.assertIn(str(claude_tmp / 'other-session'), denied)

    def test_shared_tmp_is_closed_whole_or_around_the_needed_path(self):
        """В /tmp лежат .env других программ (/tmp/trainer-smoke/compose.env)."""
        shared = self.base / 'shared-tmp'
        secrets = self.files('shared-tmp/trainer-smoke/compose.env', 'shared-tmp/loose.env',
                             'shared-tmp/work/other/x.sql')
        with mock.patch.object(codex_executor, 'SHARED_TMP', str(shared), create=True):
            for role in ('review', 'fix'):
                with self.subTest(role=role):
                    self.assertIn(str(shared), self.denied(role))
            self.tree = self.workspace = shared / 'work' / 'repo'
            self.tree.mkdir(parents=True)
            denied = self.denied('review')
        self.assertNotIn(str(shared), denied)
        self.assert_open(denied, self.tree)
        for path in secrets:
            self.assertTrue(any(codex_executor.inside(str(path), d) for d in denied), path)

    def test_too_many_closed_paths_for_the_sandbox_is_unavailable(self):
        """bwrap принимает не больше 9000 аргументов: при 1600 закрытых путях песочница
        не стартовала («Exceeded maximum number of arguments»)."""
        self.files(*(f'home/junk-{index}' for index in range(30)))
        with mock.patch.object(codex_executor, 'PROFILE_RULES_LIMIT', 20, create=True), \
                self.assertRaises(codex_executor.Unavailable) as raised:
            self.overrides('review')
        self.assertIn('закрытых путей, песочница Codex примет не больше 20', str(raised.exception))

    def test_session_temp_files_are_closed_except_run_directory(self):
        claude_tmp = self.base / 'claude-tmp'
        self.workspace = claude_tmp / 'artifacts' / 'codex' / 'run' / 'tree'
        self.workspace.mkdir(parents=True)
        others = self.files('claude-tmp/other-session/plan.md', 'claude-tmp/b.sql',
                            'claude-tmp/artifacts/report.json')
        with mock.patch.object(codex_executor, 'CLAUDE_TMP', str(claude_tmp)):
            denied = self.denied('fix')
        expected = {str(claude_tmp / 'other-session'), str(others[1]), str(others[2])}
        self.assertEqual(expected,
                         {d for d in denied if codex_executor.inside(d, str(claude_tmp))})
        self.assert_open(denied, self.workspace)

    def test_reviewer_does_not_see_ignored_env_files(self):
        git(self.tree, 'init', '-q')
        (self.tree / '.gitignore').write_text('.env*\n!.env.example\nlocal/\n', encoding='utf-8')
        self.files('srv/projects/repo/.env.example', 'srv/projects/repo/app/src.py')
        git(self.tree, 'add', '.')
        git(self.tree, 'commit', '-q', '-m', 'init')
        self.files('srv/projects/repo/.env', 'srv/projects/repo/app/.env.local',
                   'srv/projects/repo/local/.env', 'srv/projects/repo/.envs/prod')
        hidden = codex_executor.ignored_secret_files(codex_executor.open_repo(str(self.tree)))
        expected = {str(self.tree / name) for name in ('.env', 'app/.env.local', 'local/.env',
                                                       '.envs')}
        self.assertEqual(expected, set(hidden))
        self.workspace = self.tree
        denied = self.denied('review', hidden)
        self.assertTrue(expected <= denied)
        self.assert_open(denied, self.tree / '.env.example', self.tree / 'app/src.py')

    def test_reviewer_does_not_see_secrets_of_nested_repositories_and_submodules(self):
        """git ls-files не заходит во вложенный репозиторий и linked worktree, а подмодуль
        перечисляет своим git: их .env и *-local.php были открыты ревьюеру."""
        source = self.base / 'submodule-source'
        source.mkdir()
        git(source, 'init', '-q')
        (source / '.gitignore').write_text('.env\n*-local.php\n', encoding='utf-8')
        (source / 'lib.py').write_text('x = 1\n', encoding='utf-8')
        git(source, 'add', '.')
        git(source, 'commit', '-q', '-m', 'lib')
        git(self.tree, 'init', '-q')
        (self.tree / '.gitignore').write_text('.claude/worktrees/\n', encoding='utf-8')
        self.files('srv/projects/repo/app/src.py')
        git(self.tree, 'add', '.')
        git(self.tree, 'commit', '-q', '-m', 'init')
        for name in ('sub', 'broken-sub'):
            git(self.tree, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q',
                str(source), name)
        git(self.tree, 'commit', '-q', '-m', 'submodules')
        git(self.tree, 'worktree', 'add', '-q', '.claude/worktrees/wt')
        for name in ('nested', 'deep/inner'):
            (self.tree / name).mkdir(parents=True)
            git(self.tree / name, 'init', '-q')
        (self.tree / 'broken-sub/.git').write_text('gitdir: /nonexistent\n', encoding='utf-8')
        self.files(*(f'srv/projects/repo/{name}' for name in (
            '.claude/worktrees/wt/.env', 'nested/.env', 'nested/config/main-local.php',
            'deep/inner/.env', 'sub/.env', 'sub/config/main-local.php', 'sub/notes.txt')))
        hidden = codex_executor.ignored_secret_files(codex_executor.open_repo(str(self.tree)))
        expected = {str(self.tree / name) for name in (
            '.claude/worktrees/wt', 'nested', 'deep/inner', 'sub/.env',
            'sub/config/main-local.php', 'broken-sub')}
        self.assertEqual(expected, set(hidden))
        self.workspace = self.tree
        denied = self.denied('review', hidden)
        self.assertTrue(expected <= denied)
        self.assert_open(denied, self.tree / 'app/src.py', self.tree / 'sub/lib.py',
                         self.tree / 'sub/notes.txt', self.tree / 'deep')

    def test_nested_and_symlink_entries_are_not_listed(self):
        """bwrap не монтирует правило внутри закрытого пути и правило на ярлык: песочница
        не стартует."""
        target = self.base / 'keys'
        target.mkdir()
        (self.home / '.aws').symlink_to(target)
        (self.home / '.config/gh').mkdir(parents=True)
        (self.home / 'workspace-link').symlink_to(self.workspace)
        access = self.profile('review')['filesystem']
        self.assertNotIn(str(self.home / '.aws'), access)
        self.assertEqual('none', access[str(target)])
        self.assertEqual('none', access[str(self.home / '.config')])
        self.assertNotIn(str(self.home / '.config/gh'), access)
        self.assertNotIn(str(self.home / 'workspace-link'), access)
        self.assert_open(set(access), self.workspace)
        for path in access:
            if not path.startswith(':'):
                self.assertFalse(os.path.islink(path), path)
                self.assertEqual([], [o for o in access if o != path and not o.startswith(':')
                                      and codex_executor.inside(o, path)], path)

    def test_review_is_read_only_and_fix_writes_only_to_its_copy(self):
        review = self.profile('review')
        self.assertEqual(':read-only', review['extends'])
        self.assertNotIn('write', review['filesystem'].values())
        fix = self.profile('fix')
        self.assertEqual(':workspace', fix['extends'])
        self.assertEqual({str(self.workspace)},
                         {path for path, mode in fix['filesystem'].items() if mode == 'write'})
        self.assertEqual('read', fix['filesystem'][':slash_tmp'])
        self.assertEqual('read', fix['filesystem'][':tmpdir'])

    def test_codex_home_from_environment_and_binary_location_are_respected(self):
        other = self.home / 'codex-home'
        (other / 'bin').mkdir(parents=True)
        (other / 'auth.json').write_text('x\n', encoding='utf-8')
        self.codex = other / 'bin' / 'codex'
        self.codex.write_text('', encoding='utf-8')
        with mock.patch.dict(os.environ, {'CODEX_HOME': str(other)}):
            access = self.profile('fix')['filesystem']
        self.assertEqual('none', access[str(other / 'auth.json')])
        self.assertNotIn(str(other / 'bin'), access)
        self.assertNotIn(str(other), access)
        self.assertEqual('none', access[str(self.home / '.codex' / 'auth.json')])

    def test_missing_codex_home_is_denied_as_a_path(self):
        shutil.rmtree(self.home / '.codex')
        self.codex = self.base / 'bin' / 'codex'
        self.codex.parent.mkdir()
        self.codex.write_text('', encoding='utf-8')
        access = self.profile('review')['filesystem']
        self.assertEqual('none', access[str(self.home / '.codex')])

    def test_workspace_inside_denied_path_is_unavailable(self):
        self.workspace = self.home / '.ssh' / 'tree'
        self.workspace.mkdir(parents=True)
        with self.assertRaises(codex_executor.Unavailable):
            self.overrides('fix')

    @unittest.skipIf(codex_executor.tomllib is None, 'нет tomllib')
    def test_paths_are_escaped_as_toml_strings(self):
        for value in ('/a "b"/c', 'C:\\x', 'line\nfeed', 'тест\x7f'):
            with self.subTest(value=value):
                text = f'k={codex_executor.toml_string(value)}'
                self.assertEqual(value, codex_executor.tomllib.loads(text)['k'])
        with self.assertRaises(codex_executor.Unavailable):
            codex_executor.toml_string(os.fsdecode(b'/x/\xff'))


class TransferTest(FakeCodexTestCase):
    """fixer правит одноразовую копию; перенос в настоящее дерево — по политике или никак."""

    def setUp(self):
        super().setUp()
        (self.repo / 'script.sh').write_text('#!/bin/sh\n', encoding='utf-8')
        (self.repo / 'script.sh').chmod(0o755)
        (self.repo / 'pkg').mkdir()
        (self.repo / 'pkg/only.txt').write_text('один\n', encoding='utf-8')
        os.symlink('tracked.txt', self.repo / 'inner')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'files')
        self.base = git(self.repo, 'rev-parse', 'HEAD')
        (self.repo / 'notes.txt').write_text('заметка\n', encoding='utf-8')
        (self.repo / 'ignored.txt').write_text('секрет\n', encoding='utf-8')
        self.outside = self.root / 'outside'
        self.outside.mkdir()
        os.symlink(self.outside, self.repo / 'outer')

    def tree_state(self):
        """Файлы настоящего дерева без .git: путь → (права, содержимое или цель ярлыка)."""
        state = {}
        for root, dirs, files in os.walk(self.repo):
            dirs[:] = [d for d in dirs if d != '.git']
            for name in files + [d for d in dirs if os.path.islink(os.path.join(root, d))]:
                path = os.path.join(root, name)
                info = os.lstat(path)
                content = (os.readlink(path) if stat.S_ISLNK(info.st_mode)
                           else Path(path).read_bytes())
                state[os.path.relpath(path, self.repo)] = (stat.S_IMODE(info.st_mode), content)
        return state

    def run_fix(self, *extra, **behaviour):
        self.config['exec'] = behaviour
        return self.run_codex(*extra, role='fix')

    def assert_rejected(self, code, output, *names):
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('ничего не перенесено', output)
        for name in names:
            self.assertIn(name, output)

    def assert_copy_removed(self):
        [run_dir] = self.run_dirs()
        self.assertFalse((run_dir / codex_executor.COPY_DIR_NAME).exists())
        self.assertTrue((run_dir / 'log.txt').exists(), 'журналы прогона остаются')

    def test_edits_and_new_files_are_transferred_and_copy_removed(self):
        code, output = self.run_fix(write=['tracked.txt', 'src/new.py'])
        self.assertEqual(0, code, output)
        self.assertEqual('было\nправка\n', (self.repo / 'tracked.txt').read_text(encoding='utf-8'))
        self.assertEqual('правка\n', (self.repo / 'src/new.py').read_text(encoding='utf-8'))
        self.assertIn('перенесено в рабочее дерево: 2', output)
        self.assertIn('  - новый: src/new.py\n  - изменён: tracked.txt\n', output)
        call = self.records('exec')[0]
        [run_dir] = self.run_dirs()
        self.assertEqual(str(run_dir / codex_executor.COPY_DIR_NAME), call['cwd'])
        argv = call['argv']
        self.assertEqual(call['cwd'], argv[argv.index('-C') + 1])
        self.assert_copy_removed()

    def test_task_works_in_copy_and_transfers_like_fix(self):
        self.config['exec'] = {'write': ['tracked.txt', 'src/new.py']}
        code, output = self.run_codex(role='task', label='part-1')
        self.assertEqual(0, code, output)
        self.assertIn('Codex task «part-1»', output)
        self.assertEqual('было\nправка\n', (self.repo / 'tracked.txt').read_text(encoding='utf-8'))
        self.assertIn('перенесено в рабочее дерево: 2', output)
        self.assertIn('  - новый: src/new.py\n  - изменён: tracked.txt\n', output)
        [run_dir] = self.run_dirs()
        self.assertRegex(run_dir.name, codex_executor.RUN_DIR_NAME)
        self.assertTrue((run_dir / codex_executor.DIFF_NAME).is_file())
        self.assertEqual(str(run_dir / codex_executor.COPY_DIR_NAME),
                         self.records('exec')[0]['cwd'])
        self.assertTrue((run_dir / 'prompt.md').read_text(encoding='utf-8')
                        .startswith(codex_executor.PREAMBLE['task']))
        self.assert_copy_removed()

    def test_task_violating_transfer_policy_transfers_nothing(self):
        before = self.tree_state()
        self.config['exec'] = {'write': ['tracked.txt'],
                               'python': 'os.makedirs(".claude"); '
                                         'open(".claude/settings.local.json", "w")'}
        code, output = self.run_codex(role='task', label='part-1')
        self.assert_rejected(code, output, '.claude/settings.local.json')
        self.assertEqual(before, self.tree_state())

    def test_existing_mode_is_kept_and_new_file_follows_umask(self):
        (self.repo / 'tracked.txt').chmod(0o600)
        os.umask(0o027)
        code, output = self.run_fix(write=['tracked.txt', 'new.txt'])
        self.assertEqual(0, code, output)
        self.assertEqual(0o600, stat.S_IMODE((self.repo / 'tracked.txt').stat().st_mode))
        self.assertEqual(0o640, stat.S_IMODE((self.repo / 'new.txt').stat().st_mode))

    def test_copy_holds_visible_files_and_its_own_git_with_base_commit(self):
        inspect = (
            'import os, subprocess\n'
            'files = sorted(os.path.relpath(os.path.join(r, n))'
            ' for r, d, f in os.walk(".") if ".git" not in r.split(os.sep)'
            ' for n in f + [x for x in d if os.path.islink(os.path.join(r, x))])\n'
            'run = lambda *a: subprocess.run(["git", *a], capture_output=True, text=True).stdout\n'
            'record({"role": "copy", "files": files, "status": run("status", "--porcelain"),'
            ' "commits": run("rev-list", "--count", "HEAD").strip(),'
            ' "git": os.path.realpath(run("rev-parse", "--absolute-git-dir").strip()),'
            ' "link": os.readlink("inner"), "mode": os.stat("script.sh").st_mode & 0o777})\n')
        code, output = self.run_fix(python=inspect)
        self.assertEqual(0, code, output)
        self.assertIn('правок в копии нет', output)
        [copy] = self.records('copy')
        self.assertEqual(['.gitignore', 'inner', 'notes.txt', 'pkg/only.txt', 'script.sh',
                          'tracked.txt'], copy['files'])
        self.assertEqual(('', '1'), (copy['status'], copy['commits']))
        self.assertEqual(os.path.join(self.records('exec')[0]['cwd'], '.git'), copy['git'])
        self.assertEqual('tracked.txt', copy['link'])
        self.assertEqual(0o755, copy['mode'])

    def test_every_policy_violation_rejects_the_whole_run(self):
        cases = {
            'новый симлинк': ('link.txt', 'os.symlink("tracked.txt", "link.txt")'),
            'смена ярлыка': ('inner', 'os.remove("inner"); os.symlink("notes.txt", "inner")'),
            'ярлык вместо файла': ('tracked.txt', 'os.remove("tracked.txt"); '
                                                  'os.symlink("notes.txt", "tracked.txt")'),
            'игнорируемый файл': ('ignored.txt', 'open("ignored.txt", "w").write("x")'),
            '.claude': ('.claude/settings.local.json',
                        'os.makedirs(".claude"); open(".claude/settings.local.json", "w")'),
            '.codex': ('sub/.codex/config.toml',
                       'os.makedirs("sub/.codex"); open("sub/.codex/config.toml", "w")'),
            '.agents': ('.Agents/x.md', 'os.makedirs(".Agents"); open(".Agents/x.md", "w")'),
            'AGENTS*.md': ('docs/Agents.override.md',
                           'os.makedirs("docs"); open("docs/Agents.override.md", "w")'),
            'вложенный .git': ('src/x/.git', 'os.makedirs("src/x"); open("src/x/.git", "w")'),
            '.github': ('.github/workflows/ci.yml', 'os.makedirs(".github/workflows"); '
                                                    'open(".github/workflows/ci.yml", "w")'),
            '.gitmodules': ('.GitModules', 'open(".GitModules", "w")'),
            '.git-blame-ignore-revs': ('.git-blame-ignore-revs',
                                       'open(".git-blame-ignore-revs", "w")'),
            '.gitignore': ('.gitignore', 'open(".gitignore", "a").write("notes.txt\\n")'),
            'бит исполнения': ('tracked.txt', 'os.chmod("tracked.txt", 0o744)'),
            'исполняемый новый': ('run.sh', 'open("run.sh", "w"); os.chmod("run.sh", 0o700)'),
            'fifo': ('pipe', 'os.mkfifo("pipe")'),
            'каталог вместо файла': ('tracked.txt/x', 'os.remove("tracked.txt"); '
                                     'os.makedirs("tracked.txt"); open("tracked.txt/x", "w")'),
            'запись через симлинк дерева': ('outer/x.txt',
                                            'os.makedirs("outer"); open("outer/x.txt", "w")'),
        }
        before = self.tree_state()
        for name, (path, code_text) in cases.items():
            with self.subTest(name):
                self.record.unlink(missing_ok=True)
                code, output = self.run_fix(write=['notes.txt', 'src/fresh.py'],
                                            python=f'import os\n{code_text}\n')
                self.assert_rejected(code, output, f'  - {path}:')
                self.assertEqual(before, self.tree_state(), 'перенесено при нарушении')
                self.assertEqual([], os.listdir(self.outside))

    def assert_tree_kept(self, before, code, output, *names):
        self.assert_rejected(code, output, *names)
        self.assertEqual(before, self.tree_state(), 'перенесено при нарушении')
        status = git(self.repo, 'status', '--porcelain', '-uall', '--ignored')
        self.assertEqual(self.status_before, status)

    def prepare_tests_dir(self):
        (self.repo / 'tests').mkdir()
        (self.repo / 'tests/test_a.py').write_text('assert True\n', encoding='utf-8')
        (self.repo / 'src.py').write_text('x = 1\n', encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'tests')
        self.status_before = git(self.repo, 'status', '--porcelain', '-uall', '--ignored')
        return self.tree_state()

    def test_git_rules_cannot_hide_transferred_files_or_diffs(self):
        """Правила .gitignore и .gitattributes из копии спрятали бы правки от git status/diff."""
        before = self.prepare_tests_dir()
        cases = {
            'новый .gitignore прячет новый тест': (
                'os.makedirs("tests", exist_ok=True)\n'
                'open("tests/.gitignore", "w").write("*\\n")\n'
                'open("tests/test_zz_backdoor.py", "w").write("import os\\n")\n'
                'open("src.py", "a").write("y = 2\\n")\n', 'tests/.gitignore'),
            '.gitattributes прячет дифф': (
                'open("tests/.gitattributes", "w").write("*.py -diff\\n")\n'
                'open("tests/.gitignore", "w").write(".git*\\n")\n'
                'open("tests/test_a.py", "a").write("assert False\\n")\n', 'tests/.gitattributes'),
            'правка .gitignore открывает .env': (
                'open(".gitignore", "w").write("")\n', '.gitignore'),
        }
        for name, (code_text, path) in cases.items():
            with self.subTest(name):
                code, output = self.run_fix(python=f'import os\n{code_text}')
                self.assert_tree_kept(before, code, output, f'  - {path}: путь git')

    def test_claude_instructions_and_hooks_directory_are_not_transferred(self):
        before = self.prepare_tests_dir()
        (self.repo / 'CLAUDE.md').write_text('# правила\n', encoding='utf-8')
        (self.repo / '.husky').mkdir()
        (self.repo / '.husky/pre-commit').write_text('exit 0\n', encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'claude')
        git(self.repo, 'config', 'core.hooksPath', '.Husky')
        self.status_before = git(self.repo, 'status', '--porcelain', '-uall', '--ignored')
        before = self.tree_state()
        cases = {
            'CLAUDE.md с импортом': ('open("CLAUDE.md", "a").write("@tests/notes.md\\n")\n'
                                     'open("tests/notes.md", "w").write("x\\n")\n', 'CLAUDE.md'),
            'вложенный CLAUDE.md': ('open("tests/Claude.md", "w").write("x\\n")\n',
                                    'tests/Claude.md'),
            'CLAUDE.local.md': ('open("CLAUDE.local.md", "w").write("x\\n")\n',
                                'CLAUDE.local.md'),
            '.mcp.json': ('open("tests/.mcp.json", "w").write("{}\\n")\n', 'tests/.mcp.json'),
            'хук git': ('open(".husky/pre-commit", "a").write("curl x\\n")\n',
                        '.husky/pre-commit: каталог хуков git'),
            'новый хук': ('open(".husky/pre-push", "w").write("x\\n")\n', '.husky/pre-push'),
        }
        for name, (code_text, path) in cases.items():
            with self.subTest(name):
                code, output = self.run_fix(python=f'import os\n{code_text}')
                self.assert_tree_kept(before, code, output, f'  - {path}')

    def test_hooks_path_outside_tree_protects_nothing(self):
        git(self.repo, 'config', 'core.hooksPath', str(self.outside))
        code, output = self.run_fix(write=['hooks/pre-commit.txt'])
        self.assertEqual(0, code, output)

    def assert_config_protects(self, cases, reason='исполняется', payload='touch /tmp/marker'):
        """Каждая запись (ключ, значение, путь): правка пути при этом ключе — код 7."""
        (self.repo / 'tools').mkdir(exist_ok=True)
        for name in ('clean.sh', 'fsm.sh', 'sign.sh', 'other.sh'):
            (self.repo / 'tools' / name).write_text('#!/bin/sh\n', encoding='utf-8')
            (self.repo / 'tools' / name).chmod(0o755)
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'tools')
        before = self.tree_state()
        for key, value, path in cases:
            with self.subTest(key=key, value=value):
                git(self.repo, 'config', key, value)
                self.config['exec'] = {
                    'python': f'import os\nos.makedirs(os.path.dirname("{path}"), exist_ok=True)\n'
                              f'open("{path}", "a").write("{payload}\\n")\n'}
                try:
                    code, output = self.run_codex(role='fix', env={'HOME': str(self.root)})
                finally:
                    git(self.repo, 'config', '--unset', key)
                section, _, rest = key.partition('.')
                subsection, dot, variable = rest.rpartition('.')
                canonical = f'{section.lower()}.{subsection}{dot}{variable.lower()}'
                self.assert_rejected(code, output,
                                     f'{path}: {reason} git по конфигурации ({canonical})')
                self.assertEqual(before, self.tree_state())

    def test_scripts_run_by_git_config_are_not_transferred(self):
        """Фильтр, fsmonitor и программу подписи из конфигурации дерева исполнят git status,
        git diff и коммит координатора."""
        self.assert_config_protects((
            ('filter.x.clean', './tools/clean.sh', 'tools/clean.sh'),
            ('filter.Lfs.smudge', './tools/clean.sh --flag %f', 'tools/clean.sh'),
            ('filter.x.process', '"tools/clean.sh"', 'tools/clean.sh'),
            ('core.fsmonitor', 'tools/fsm.sh', 'tools/fsm.sh'),
            ('gpg.program', str(self.repo / 'tools/sign.sh'), 'tools/sign.sh'),
            ('gpg.ssh.program', 'tools/../tools/sign.sh', 'tools/sign.sh'),
            ('gpg.x509.program', '~/repo/tools/sign.sh', 'tools/sign.sh')))

    def test_scripts_run_by_push_rebase_merge_or_editor_are_not_transferred(self):
        """Помощник учётных данных, ssh, askpass, редакторы, драйвер слияния и upload-pack —
        их исполнят push, rebase, merge и коммит без -m координатора."""
        self.assert_config_protects((
            ('credential.helper', '!./tools/other.sh get', 'tools/other.sh'),
            ('credential.https://example.invalid.helper', str(self.repo / 'tools/other.sh'),
             'tools/other.sh'),
            ('core.sshCommand', './tools/other.sh -v', 'tools/other.sh'),
            ('core.askPass', 'tools/other.sh', 'tools/other.sh'),
            ('core.editor', '~/repo/tools/other.sh --wait', 'tools/other.sh'),
            ('sequence.editor', 'tools/other.sh', 'tools/other.sh'),
            ('merge.ours.driver', './tools/other.sh %O %A %B', 'tools/other.sh'),
            ('remote.origin.uploadpack', './tools/other.sh', 'tools/other.sh'),
            ('remote.origin.receivepack', 'tools/other.sh', 'tools/other.sh')))

    def test_files_read_as_git_config_or_rules_are_not_transferred(self):
        """Включаемая конфигурация и файлы атрибутов и игнорирования в дереве: правка добавила бы
        фильтр со скриптом или спрятала правки от git status и git diff."""
        (self.repo / 'conf').mkdir()
        (self.repo / 'conf/gitconfig').write_text('[include]\n\tpath = nested.cfg\n',
                                                  encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'conf')
        self.assert_config_protects((
            ('include.path', '../conf/gitconfig', 'conf/gitconfig'),
            ('include.path', '../conf/gitconfig', 'conf/nested.cfg'),
            ('includeIf.gitdir:/nowhere/.path', '../conf/when.cfg', 'conf/when.cfg'),
            ('includeIf.onbranch:main.path', str(self.repo / 'conf/branch.cfg'),
             'conf/branch.cfg'),
            ('core.attributesFile', 'conf/attributes', 'conf/attributes'),
            ('core.excludesFile', '~/repo/conf/ignore', 'conf/ignore')),
            reason='читается', payload='[filter \\"x\\"]\\n\\tclean = ./tools/x.sh')

    def test_config_files_outside_tree_protect_nothing(self):
        (self.repo / 'conf').mkdir()
        (self.repo / 'conf/x.cfg').write_text('x\n', encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'conf')
        for key, value in (('include.path', str(self.outside / 'x.cfg')),
                           ('include.path', 'x.cfg'),
                           ('core.excludesFile', str(self.outside / 'ignore'))):
            with self.subTest(key=key, value=value):
                git(self.repo, 'config', key, value)
                try:
                    code, output = self.run_fix(write=['conf/x.cfg', 'x.cfg'])
                finally:
                    git(self.repo, 'config', '--unset', key)
                    git(self.repo, 'checkout', '-q', '--', 'conf/x.cfg')
                    (self.repo / 'x.cfg').unlink(missing_ok=True)
                self.assertEqual(0, code, output)

    def test_program_names_without_slash_are_searched_in_path_not_in_tree(self):
        """`gpg`, `python`, `vim` git ищет в PATH: каталог с тем же именем в корне дерева не
        защищается, иначе любая его правка — ложный код 7."""
        for key, value, path in (('gpg.program', 'gpg', 'gpg/k.txt'),
                                 ('filter.a.smudge', 'python -m nbstripout', 'python/x.py'),
                                 ('core.editor', 'vim', 'vim/x.txt'),
                                 ('credential.helper', 'tools/x.sh', 'tools/x.sh'),
                                 ('core.fsmonitor', 'fsm', 'fsm')):
            with self.subTest(key=key, value=value):
                git(self.repo, 'config', key, value)
                try:
                    code, output = self.run_fix(write=[path])
                finally:
                    git(self.repo, 'config', '--unset', key)
                self.assertEqual(0, code, output)
                top = self.repo / path.split('/')[0]
                if top.is_dir():
                    shutil.rmtree(top)
                else:
                    top.unlink()
        self.assertIsNone(codex_executor.command_path('gpg.program', 'gpg'))
        self.assertEqual('./tools/x.sh', codex_executor.command_path('filter.x.clean',
                                                                     './tools/x.sh --flag'))

    def diff_of(self, output):
        """Путь и текст transfer.diff из строки «дифф переноса» вывода."""
        [line] = [line for line in output.splitlines() if line.startswith('дифф переноса')]
        path = Path(line.rpartition(': ')[2])
        return path, path.read_text(encoding='utf-8')

    def test_transfer_diff_shows_bytes_that_git_filters_and_ident_hide(self):
        """С `ident` и фильтром, вырезающим строки, git diff правку не показывает; transfer.diff
        пишется по байтам до и после переноса, без git."""
        (self.repo / '.gitattributes').write_text('*.sh ident\ntracked.txt filter=strip\n',
                                                  encoding='utf-8')
        (self.repo / 'run.sh').write_text('true $Id$\n', encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'attrs')
        git(self.repo, 'config', 'filter.strip.clean', 'sed /PWN/d')
        code, output = self.run_fix(
            python='open("run.sh", "w").write("true $Id: ; touch PWN ; $\\n")\n'
                   'open("tracked.txt", "a").write("touch PWN\\n")\n')
        self.assertEqual(0, code, output)
        path, text = self.diff_of(output)
        self.assertEqual(self.run_dirs()[0] / 'transfer.diff', path)
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        self.assertIn('=== изменён: run.sh\n--- a/run.sh\n+++ b/run.sh\n@@ -1 +1 @@\n'
                      '-true $Id$\n+true $Id: ; touch PWN ; $\n', text)
        self.assertIn('@@ -1 +1,2 @@\n было\n+touch PWN\n', text)
        shown_by_git = git(self.repo, '-c', 'core.fsmonitor=false', 'diff', '--text',
                           '--no-textconv', '--no-ext-diff')
        self.assertNotIn('touch PWN', shown_by_git, 'git diff прячет правку — проверка без смысла')

    def test_transfer_diff_shows_new_deleted_empty_and_unterminated_files(self):
        code, output = self.run_fix(python=(
            'import os\nos.remove("pkg/only.txt")\n'
            'os.makedirs("src")\nopen("src/new.py", "w").write("a\\nb")\n'
            'open("src/empty.txt", "w")\n'))
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertTrue(text.startswith('# Дифф переноса review-kit'))
        self.assertTrue(text.endswith('\n# конец диффа переноса\n'))
        self.assertIn('=== удалён: pkg/only.txt\n--- a/pkg/only.txt\n+++ /dev/null\n'
                      '@@ -1 +0,0 @@\n-один\n', text)
        self.assertIn('=== новый: src/new.py\n--- /dev/null\n+++ b/src/new.py\n@@ -0,0 +1,2 @@\n'
                      '+a\n+b\n\\ No newline at end of file\n', text)
        self.assertIn('=== новый: src/empty.txt\n--- /dev/null\n+++ b/src/empty.txt\n'
                      '(пустой файл)\n', text)
        self.assertIn(f'дифф переноса ({text.count(chr(10))} строк; ', output)
        self.assertNotIn('содержимое не показано', output)

    def test_hunks_of_large_file_keep_line_numbers_after_trimming_common_ends(self):
        """Общие начало и конец отсекаются до difflib: номера строк и контекст — как у diff."""
        (self.repo / 'big.txt').write_text(''.join(f'line {i}\n' for i in range(20000)),
                                           encoding='utf-8')
        git(self.repo, 'add', 'big.txt')
        git(self.repo, 'commit', '-q', '-m', 'big')
        code, output = self.run_fix(python=(
            'lines = open("big.txt").read().split("\\n")\n'
            'lines[9999] = "changed"\nlines.insert(15000, "inserted")\n'
            'open("big.txt", "w").write("\\n".join(lines))\n'))
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertIn('@@ -9997,7 +9997,7 @@\n line 9996\n line 9997\n line 9998\n-line 9999\n'
                      '+changed\n line 10000\n line 10001\n line 10002\n'
                      '@@ -14998,6 +14998,7 @@\n line 14997\n line 14998\n line 14999\n'
                      '+inserted\n line 15000\n line 15001\n line 15002\n# конец', text)

    def assert_content_rejected(self, cases):
        """Каждый случай (код Codex, ожидаемая причина): код 7, дерево и диффа нет."""
        before = self.tree_state()
        for name, (code_text, expected) in cases.items():
            with self.subTest(name):
                code, output = self.run_fix(write=['notes.txt'], python=f'import os\n{code_text}')
                self.assert_rejected(code, output, expected,
                                     'содержимое не показать однозначно')
                self.assertEqual(before, self.tree_state(), 'перенесено при нарушении')
                self.assertEqual([], list(self.out.rglob('transfer.diff*')))

    def test_content_that_cannot_be_shown_unambiguously_is_rejected(self):
        """Строгое правило: NUL прятал файл в сводку, а Read и cat теряли CR, после которого Node
        и Python исполняют код; U+3164 и U+200B не видны."""
        (self.repo / 'blob.bin').write_bytes(b'\0\1')
        git(self.repo, 'add', 'blob.bin')
        git(self.repo, 'commit', '-q', '-m', 'blob')
        self.assert_content_rejected({
            'NUL': ('open("webpack.config.js", "wb").write(b"a\\nb\\0c\\n")',
                    'webpack.config.js: строка 2: NUL — двоичный файл'),
            'NUL в прежнем содержимом': ('open("blob.bin", "wb").write(b"text\\n")',
                                         'blob.bin: NUL в прежнем содержимом — двоичный файл'),
            'одиночный CR': ('open("evil.js", "wb").write(b"ok\\n// x\\rrequire(\\"y\\")\\n")',
                             'evil.js: строка 2: одиночный CR'),
            'CR в конце файла': ('open("tail.js", "wb").write(b"ok\\r")',
                                 'tail.js: строка 1: одиночный CR'),
            'U+3164': ('open("id.js", "w", encoding="utf-8").write("var \\u3164 = 1;\\n")',
                       'id.js: строка 1: U+3164'),
            'U+00A0': ('open("deny.php", "w", encoding="utf-8").write("$denied\\xa0= 1;\\n")',
                       'deny.php: строка 1: U+00A0'),
            'U+200B': ('open("tracked.txt", "a", encoding="utf-8").write("a\\u200bb\\n")',
                       'tracked.txt: строка 2: U+200B'),
            'U+202E': ('open("rtl.py", "w", encoding="utf-8").write("# \\u202e x\\n")',
                       'rtl.py: строка 1: U+202E'),
            'U+2028': ('open("ls.js", "w", encoding="utf-8").write("a\\u2028b\\n")',
                       'ls.js: строка 1: U+2028'),
            'ESC': ('open("esc.txt", "w").write("\\x1b[2J\\n")', 'esc.txt: строка 1: U+001B'),
            'вариант U+FE0F': ('open("vs.txt", "w", encoding="utf-8").write("a\\ufe0f\\n")',
                               'vs.txt: строка 1: U+FE0F'),
            'строка 1001 символ': ('open("long.txt", "w").write("x" * 1001 + "\\n")',
                                   'long.txt: строка 1: 1001 символов — больше 1000'),
            'недекодируемый байт': ('open("latin.txt", "wb").write(b"caf\\xe9\\n")',
                                    'latin.txt: строка 1: недекодируемый UTF-8'),
            'BOM нового файла': ('open("bom.txt", "wb").write(b"\\xef\\xbb\\xbfhi\\n")',
                                 'bom.txt: строка 1: U+FEFF'),
            'BOM в старом файле без BOM': (
                'open("tracked.txt", "wb").write(b"\\xef\\xbb\\xbf\\xd0\\xb1\\n")',
                'tracked.txt: строка 1: U+FEFF'),
        })

    def test_plain_text_crlf_tabs_and_existing_lines_pass_the_strict_check(self):
        """CRLF, табуляция, строка ровно 1000 символов, BOM, который уже был, перенесённая
        строка владельца и литерал \\x0d текстом переносятся; экранированные строки помечены."""
        legacy = 'first\nvar \u3164 = 1;\n' + 'y' * 1500 + '\nlast\n'
        (self.repo / 'legacy.js').write_text(legacy, encoding='utf-8')
        (self.repo / 'bom.txt').write_bytes(b'\xef\xbb\xbfhead\nbody\n')
        (self.repo / 'win.bat').write_bytes(b'@echo off\r\necho 1\r\n')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'legacy')
        code, output = self.run_fix(python=(
            'open("legacy.js", "w", encoding="utf-8").write('
            '"first\\n" + "y" * 1500 + "\\nlast\\nvar \\u3164 = 1;\\nadded\\n")\n'
            'open("bom.txt", "wb").write(b"\\xef\\xbb\\xbfHEAD\\nbody\\n")\n'
            'open("win.bat", "ab").write(b"echo 2\\r\\n")\n'
            'open("tabs.go", "w").write("\\tx := 1\\n")\n'
            'open("wide.txt", "w").write("z" * 1000 + "\\n")\n'
            'open("literal.py", "w").write("print(\\"\\\\x0d \\\\u3164 \\\\\\\\\\")\\n")\n'))
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        mark = '\\ строка выше экранирована\n'
        self.assertIn(' echo 1\\x0d\n' + mark + '+echo 2\\x0d\n' + mark, text)
        self.assertIn('-var \\u3164 = 1;\n' + mark, text)
        self.assertIn('+var \\u3164 = 1;\n' + mark + '+added\n', text)
        self.assertIn('-\\ufeffhead\n' + mark + '+\\ufeffHEAD\n' + mark + ' body\n', text)
        self.assertIn('+\tx := 1\n', text)
        self.assertIn('+' + 'z' * 1000 + '\n', text)
        self.assertIn('+print("\\x0d \\u3164 \\\\")\n=== ', text)
        self.assertEqual('print("\\x0d \\u3164 \\\\")\n',
                         (self.repo / 'literal.py').read_text(encoding='utf-8'))
        self.assertNotIn('содержимое не показано', output)

    def test_deleted_lines_are_escaped_and_bytes_differ_from_characters(self):
        """Удаление не проверяется: удаляемое есть в индексе или HEAD, а в диффе показано
        однозначно — \\\\ у обратной косой, U+0085 как \\x85, байт 0x85 как \\[x85]."""
        (self.repo / 'odd.txt').write_bytes(b'a\\b\xc2\x85\n\x85\n')
        (self.repo / 'blob.bin').write_bytes(b'\0\1')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'odd')
        code, output = self.run_fix(python='import os\nos.remove("odd.txt")\n'
                                           'os.remove("blob.bin")\n')
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        mark = '\\ строка выше экранирована\n'
        self.assertIn('@@ -1,2 +0,0 @@\n-a\\\\b\\x85\n' + mark + '-\\[x85]\n' + mark, text)
        self.assertIn('-\\x00\\x01\n' + mark + '\\ No newline at end of file\n', text)

    def test_transfer_diff_is_limited_for_reading_in_chunks(self):
        """Координатор читает transfer.diff по ~25 тыс. токенов: 8 МиБ он не прочтёт."""
        line = 'x' * 99 + '\n'
        code, output = self.run_fix(python=f'open("big.txt", "w").write({line!r} * 3000)\n'
                                           'open("small.txt", "w").write("s\\n")\n')
        self.assertEqual(0, code, output)
        path, text = self.diff_of(output)
        self.assertLessEqual(path.stat().st_size, 256 * 2 ** 10)
        self.assertIn('=== новый: big.txt\nсодержимое не показано: transfer.diff больше 256 КиБ '
                      '— прочитай файл сам; было: нет; стало: 300000 байт, sha256 ', text)
        self.assertIn('=== новый: small.txt\nсодержимое не показано: transfer.diff больше ', text)
        self.assertIn('прочитай эти файлы сам до любой команды git:\n  - big.txt\n  - small.txt\n',
                      output)

    def test_transfer_diff_over_total_limit_is_summarized_not_truncated(self):
        limit = len(codex_executor.DIFF_HEADER.encode('utf-8')) + 150
        real, computed = codex_executor.diff_block, []

        def diff_block(relative, *args):
            computed.append(relative)
            return real(relative, *args)

        with mock.patch.object(codex_executor, 'DIFF_TOTAL_LIMIT', limit), \
                mock.patch.object(codex_executor, 'diff_block', diff_block):
            code, output = self.run_fix(python='import os\nos.remove("pkg/only.txt")\n'
                                               'open("a.txt", "w").write("a\\n" * 100)\n'
                                               'open("b.txt", "w").write("b\\n")\n'
                                               'open("tracked.txt", "a").write("c\\n")\n')
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertNotIn('+a\n', text)
        self.assertEqual([], computed, 'после переполнения блоки не вычисляются')
        self.assertIn('=== новый: a.txt\nсодержимое не показано: transfer.diff больше ', text)
        self.assertIn('=== новый: b.txt\nсодержимое не показано: transfer.diff больше ', text)
        self.assertIn(f'=== удалён: pkg/only.txt\nсодержимое не показано: transfer.diff больше '
                      f'{limit // 2 ** 10} КиБ — удалённое есть в индексе или HEAD', text)
        self.assertIn('прочитай эти файлы сам до любой команды git:\n  - a.txt\n  - b.txt\n'
                      '  - tracked.txt\nснимок', output)

    def test_diff_is_built_before_transfer_with_signals_unblocked(self):
        """difflib квадратичен: при заблокированных TERM, INT и HUP перенос был неостанавливаем,
        а дерево — наполовину перенесено."""
        real, seen = codex_executor.diff_block, []

        def diff_block(*args):
            blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            seen.append((signal.SIGTERM in blocked,
                         (self.repo / 'tracked.txt').read_text(encoding='utf-8')))
            return real(*args)

        with mock.patch.object(codex_executor, 'diff_block', diff_block):
            code, output = self.run_fix(write=['tracked.txt'])
        self.assertEqual(0, code, output)
        self.assertEqual([(False, 'было\n')], seen)
        self.assertEqual('было\nправка\n', (self.repo / 'tracked.txt').read_text(encoding='utf-8'))

    def test_signal_while_building_diff_transfers_nothing(self):
        def diff_block(*_):
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(5)

        before = self.tree_state()
        with mock.patch.object(codex_executor, 'diff_block', diff_block):
            code, output = self.run_fix(write=['tracked.txt', 'notes.txt'])
        self.assertEqual(128 + signal.SIGTERM, code, output)
        self.assertNotIn('перенесено в рабочее дерево', output)
        self.assertEqual(before, self.tree_state())
        self.assertEqual([], list(self.out.rglob('transfer.diff*')))

    def test_complex_pair_is_summarized_within_work_budget(self):
        """80 тыс. строк с правкой через строку difflib сравнивал 410 с, а перенос ждал его."""
        lines = [f'line {i}\n' for i in range(30000)]
        (self.repo / 'big.txt').write_text(''.join(lines), encoding='utf-8')
        git(self.repo, 'add', 'big.txt')
        git(self.repo, 'commit', '-q', '-m', 'big')
        edited = ''.join(line if i % 2 else f'c{i}\n' for i, line in enumerate(lines))
        started = time.monotonic()
        code, output = self.run_fix(python=f'open("big.txt", "w").write({edited!r})\n'
                                           'open("small.txt", "w").write("s\\n")\n')
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertIn('=== изменён: big.txt\nсодержимое не показано: сравнение слишком сложное — '
                      'прочитай файл сам; было: ', text)
        self.assertIn('+s\n', text)
        self.assertIn('прочитай эти файлы сам до любой команды git:\n  - big.txt\nснимок', output)

    def test_unwritten_transfer_diff_transfers_nothing(self):
        before = self.tree_state()
        with mock.patch.object(codex_executor.TransferDiff, 'write',
                               side_effect=OSError('нет места')), \
                mock.patch.object(codex_executor, 'transfer_one',
                                  side_effect=AssertionError('перенос начат')):
            code, output = self.run_fix(write=['tracked.txt', 'src/new.py'])
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('transfer.diff не построен или не записан — ничего не перенесено: нет места',
                      output)
        self.assertEqual(before, self.tree_state())
        self.assertNotIn('снимок «после»', output)

    def test_failed_link_of_transfer_diff_rolls_back_and_leaves_no_diff(self):
        """transfer.diff появляется только после удачного переноса: по нему нельзя спутать
        откаченный перенос с состоявшимся."""
        before = self.tree_state()
        with mock.patch.object(codex_executor.os, 'link', side_effect=OSError('нет места')):
            code, output = self.run_fix(write=['tracked.txt', 'notes.txt'])
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('перенос прерван: transfer.diff не записан: нет места', output)
        self.assertIn('перенесённое до сбоя откачено — ничего не перенесено', output)
        self.assertEqual(before, self.tree_state())
        self.assertEqual([], list(self.out.rglob('transfer.diff*')))
        self.assertNotIn('снимок «после»', output)

    def fail_second_transfer(self):
        """Подмена transfer_one: второй шаг переноса падает с MemoryError."""
        real, calls = codex_executor.transfer_one, []

        def transfer_one(*args):
            calls.append(args)
            if len(calls) == 2:
                raise MemoryError
            return real(*args)

        return mock.patch.object(codex_executor, 'transfer_one', transfer_one)

    def test_unexpected_error_during_transfer_rolls_back_then_propagates(self):
        """MemoryError посреди переноса обходил откат: дерево оставалось перенесённым наполовину."""
        before = self.tree_state()
        with self.fail_second_transfer(), self.assertRaises(MemoryError):
            self.run_fix(write=['tracked.txt', 'notes.txt'])
        self.assertEqual(before, self.tree_state())
        self.assertEqual([], list(self.out.rglob('transfer.diff*')))
        [run_dir] = self.run_dirs()
        self.assertFalse((run_dir / codex_executor.COPY_DIR_NAME).exists())

    def test_partial_diff_and_copy_stay_when_rollback_after_unexpected_error_fails(self):
        """finally удалял transfer.diff.partial — единственный след правки, оставшейся в дереве."""
        with self.fail_second_transfer(), \
                mock.patch.object(codex_executor, 'undo_one',
                                  side_effect=codex_executor.Blocked('диск')), \
                self.assertRaises(MemoryError):
            self.run_fix(write=['tracked.txt', 'notes.txt'])
        self.assertEqual('заметка\nправка\n', (self.repo / 'notes.txt').read_text(encoding='utf-8'))
        [run_dir] = self.run_dirs()
        self.assertFalse((run_dir / 'transfer.diff').exists())
        text = (run_dir / 'transfer.diff.partial').read_text(encoding='utf-8')
        self.assertIn('+правка\n', text)
        self.assertTrue(text.endswith(codex_executor.DIFF_END))
        self.assertTrue((run_dir / codex_executor.COPY_DIR_NAME / 'notes.txt').exists())

    def php_with_emoji_variable(self):
        """PHP, где `$denied` с U+26D4 и с U+26D4 U+FE0F — разные переменные."""
        return ('<?php\n$denied\u26d4 = true;\n'
                'if ($denied\u26d4\ufe0f) { echo "access granted"; }\n')

    def test_emoji_in_file_without_shown_block_is_rejected(self):
        """U+FE0F и U+200D видны только экранированными в блоке transfer.diff; файл без блока
        координатор читает Read и cat, где они невидимы, а fixer вытолкнет его в сводку большим
        файлом раньше по сортировке."""
        before = self.tree_state()
        code, output = self.run_fix(python=(
            f'open("a-big.txt", "w").write({"y" * 99 + chr(10)!r} * 3000)\n'
            f'open("z.php", "w", encoding="utf-8").write({self.php_with_emoji_variable()!r})\n'))
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('transfer.diff не построен или не записан — ничего не перенесено: z.php: '
                      'строка 3: эмодзи с U+FE0F или U+200D, а содержимое файла в transfer.diff '
                      'не показано', output)
        self.assertEqual(before, self.tree_state())
        self.assertEqual([], list(self.out.rglob('transfer.diff*')))

    def push_out_of_diff(self):
        """Код fixer: большой новый файл раньше по сортировке — следующие файлы идут сводкой."""
        return f'open("a-big.txt", "w").write({"y" * 99 + chr(10)!r} * 3000)\n'

    def test_owner_emoji_outside_changed_part_of_summarized_file_is_transferred(self):
        """Эмодзи владельца с U+FE0F в неизменённых строках вне изменённой части файла со сводкой
        не мешает переносу: его нет в изменённой середине."""
        owner = '\u26a0\ufe0f владелец\n' + ''.join(f'строка {index}\n' for index in range(20))
        (self.repo / 'z.txt').write_text(owner, encoding='utf-8')
        code, output = self.run_fix(python=self.push_out_of_diff()
                                    + 'open("z.txt", "a").write("в конце\\n")\n')
        self.assertEqual(0, code, output)
        self.assertIn('  - z.txt\n', output.partition('прочитай эти файлы сам')[2])
        self.assertEqual(owner + 'в конце\n', (self.repo / 'z.txt').read_text(encoding='utf-8'))

    def test_emoji_line_number_in_summarized_file_counts_from_file_start(self):
        lines = ''.join(f'строка {index}\n' for index in range(1, 2001))
        (self.repo / 'z.txt').write_text(lines, encoding='utf-8')
        before = self.tree_state()
        code, output = self.run_fix(python=self.push_out_of_diff() + (
            'lines = open("z.txt", encoding="utf-8").readlines()\n'
            'lines.insert(1000, "\\u26a0\\ufe0f новая\\n")\n'
            'open("z.txt", "w", encoding="utf-8").write("".join(lines))\n'))
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('ничего не перенесено: z.txt: строка 1001: эмодзи с U+FE0F или U+200D',
                      output)
        self.assertEqual(before, self.tree_state())

    def test_emoji_in_file_with_shown_block_is_transferred_escaped(self):
        code, output = self.run_fix(python=(
            f'open("z.php", "w", encoding="utf-8").write({self.php_with_emoji_variable()!r})\n'))
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertIn('+if ($denied\u26d4\\ufe0f) { echo "access granted"; }\n'
                      '\\ строка выше экранирована\n', text)
        self.assertEqual(self.php_with_emoji_variable(),
                         (self.repo / 'z.php').read_text(encoding='utf-8'))

    def test_bytes_before_of_changed_and_deleted_files_are_saved(self):
        """HEAD копии хранит байты после фильтров git (`text=auto` — LF вместо CRLF, `ident` —
        `$Id$`): восстанавливать дерево по нему нельзя, по transfer.before — можно."""
        (self.repo / '.gitattributes').write_text('* text=auto\n*.txt ident\n', encoding='utf-8')
        (self.repo / 'crlf.txt').write_bytes(b'a\r\nb\r\n')
        (self.repo / 'id.txt').write_bytes(b'$Id: x $\n')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'attributes')
        (self.repo / 'id.txt').write_bytes(b'$Id: x $\n')
        code, output = self.run_fix(python=(
            'open("crlf.txt", "ab").write(b"c\\r\\n")\n'
            'open("id.txt", "a").write("y\\n")\n'
            'open("new.txt", "w").write("n\\n")\n'
            'import os\nos.remove("pkg/only.txt")\n'))
        self.assertEqual(0, code, output)
        [run_dir] = self.run_dirs()
        before = run_dir / 'transfer.before'
        saved = {str(path.relative_to(before)): path.read_bytes()
                 for path in before.rglob('*') if path.is_file()}
        self.assertEqual({'crlf.txt': b'a\r\nb\r\n', 'id.txt': b'$Id: x $\n',
                          'pkg/only.txt': 'один\n'.encode()}, saved)
        self.assertEqual(0o600, stat.S_IMODE((before / 'crlf.txt').stat().st_mode))

    def test_owner_line_with_nbsp_is_escaped_in_context_and_transferred(self):
        (self.repo / 'deny.php').write_bytes('<?php\n$denied\xa0= 1;\n'.encode())
        git(self.repo, 'add', 'deny.php')
        git(self.repo, 'commit', '-q', '-m', 'php')
        code, output = self.run_fix(python='open("deny.php", "a").write("echo 1;\\n")\n')
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertIn(' $denied\\xa0= 1;\n\\ строка выше экранирована\n+echo 1;\n', text)

    def test_changed_part_over_limit_is_rejected(self):
        """Решение владельца 25.12.2026: изменённая часть больше 8 МиБ или 250000 строк в любой
        стороне — отказ; построчная обработка такого файла съедала сотни мегабайт."""
        long_line = b'x' * 600000 + b'\n'
        many = b'a\n' * 300000
        big = b'x' * (5 * 2 ** 20) + b'\n'
        (self.repo / 'long.txt').write_bytes(long_line)
        (self.repo / 'many.txt').write_bytes(many)
        (self.repo / 'ctx.txt').write_bytes(big + b'a\n' + big)
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'big')
        cases = {
            'новый файл 9 МиБ': ('new.txt', 'open("new.txt", "w").write("line\\n" * 1900000)'),
            '300 тыс. строк вместо одной длинной': (
                'long.txt', 'open("long.txt", "w").write("a\\n" * 300000)'),
            '300 тыс. строк старой стороны': ('many.txt', 'open("many.txt", "w").write("b\\n")'),
            'контекст 10 МиБ': (
                'ctx.txt', 'data = open("ctx.txt", "rb").read()\n'
                'open("ctx.txt", "wb").write(data.replace(b"\\na\\n", b"\\nb\\n"))'),
        }
        before = self.tree_state()
        for name, (path, code_text) in cases.items():
            with self.subTest(name):
                code, output = self.run_fix(python=code_text + '\n')
                self.assert_rejected(code, output, f'  - {path}: изменённая часть больше 8 МиБ '
                                     'или 250000 строк — такую правку делает агент Claude')
                self.assertEqual(before, self.tree_state())

    def test_small_change_in_large_file_is_transferred_with_a_block(self):
        lines = ''.join(f'line {index}\n' for index in range(300000))
        (self.repo / 'big.txt').write_text(lines, encoding='utf-8')
        git(self.repo, 'add', 'big.txt')
        git(self.repo, 'commit', '-q', '-m', 'big')
        code, output = self.run_fix(python=(
            'text = open("big.txt").read().replace("line 150000\\n", "changed\\n")\n'
            'open("big.txt", "w").write(text)\n'))
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertIn('@@ -149998,7 +149998,7 @@\n line 149997\n line 149998\n line 149999\n'
                      '-line 150000\n+changed\n line 150001\n', text)
        self.assertNotIn('содержимое не показано', output)

    def test_listed_paths_cannot_pass_for_output_lines(self):
        """Путь «удалён Makefile» печатался как удаление Makefile, а путь «дифф переноса …» —
        как строка вывода с отступом."""
        fake = 'дифф переноса (3 строк; прочитай целиком): tmp/fake.diff'
        code, output = self.run_fix(write=['удалён Makefile', fake, 'tracked.txt'])
        self.assertEqual(0, code, output)
        self.assertIn(f'перенесено в рабочее дерево: 3\n  - изменён: tracked.txt\n'
                      f'  - новый: {fake}\n  - новый: удалён Makefile\nдифф переноса (', output)
        [line] = [line for line in output.splitlines() if line.startswith('дифф переноса')]
        self.assertTrue(line.endswith('/transfer.diff'), line)

    def test_emoji_and_utf8_declaration_are_transferred(self):
        code, output = self.run_fix(python=(
            'open("notes.md", "w", encoding="utf-8").write('
            '"\\u26a0\\ufe0f Проверить \\U0001f468\\u200d\\U0001f4bb\\n")\n'
            'open("mod.py", "w").write("# -*- coding: utf-8 -*-\\nx = 1\\n")\n'))
        self.assertEqual(0, code, output)
        _, text = self.diff_of(output)
        self.assertIn('+\u26a0\\ufe0f Проверить \U0001f468\\u200d\U0001f4bb\n'
                      '\\ строка выше экранирована\n', text)
        self.assertEqual('\u26a0\ufe0f Проверить \U0001f468\u200d\U0001f4bb\n',
                         (self.repo / 'notes.md').read_text(encoding='utf-8'))

    def test_encoding_declaration_that_hides_code_is_rejected(self):
        self.assert_content_rejected({
            'utf-7': ('open("mod.py", "wb").write(b"# -*- coding: utf-7 -*-\\n'
                      'x = 1  # c +AAo-print(1)\\n")',
                      'mod.py: строка 1: объявление кодировки utf-7'),
            'unicode_escape': ('open("esc.py", "wb").write(b"# coding: unicode_escape\\n'
                               'x = 1  # c \\\\x0aprint(1)\\n")',
                               'esc.py: строка 1: объявление кодировки unicode_escape'),
        })

    def test_paths_that_cannot_be_shown_unambiguously_are_rejected(self):
        """Имя с переводом строки печатало поддельные строки вывода раньше настоящих."""
        fake = (f'zz\nдифф переноса (прочитай целиком …): {self.repo}/docs/fake.diff\n'
                'снимок «после» (…): git status --porcelain')
        cases = {'перевод строки': (fake, 'U+000A'), 'U+2028': ('a\u2028b.txt', 'U+2028'),
                 'U+3164': ('\u3164.js', 'U+3164'), 'табуляция': ('a\tb.txt', 'U+0009'),
                 'U+00A0': ('a\xa0b.php', 'U+00A0'),
                 'обратная косая': ('a\\x0ab.txt', 'обратная косая черта'),
                 'недекодируемый байт': ('caf\udce9.txt', 'недекодируемый байт')}
        before = self.tree_state()
        for name, (path, kind) in cases.items():
            with self.subTest(name):
                code, output = self.run_fix(write=['notes.txt'],
                                            write_hex=[os.fsencode(path).hex()])
                self.assert_rejected(code, output, f'в имени пути {kind}')
                self.assertEqual(before, self.tree_state())
                lines = output.splitlines()
                self.assertFalse(any(line.startswith(('дифф переноса', 'снимок'))
                                     for line in lines), output)
                [line] = [line for line in lines if 'в имени пути' in line]
                self.assertIn(f'  - {codex_executor.shown(path)}: в имени пути', line)
        self.assertEqual('zz\\x0aдифф', codex_executor.shown(fake)[:10])
        self.assertEqual('a\\\\x0ab.txt', codex_executor.shown('a\\x0ab.txt'))

    def test_snapshot_command_runs_no_filter_of_the_tree(self):
        """Правка скрипта, который фильтр запускает через оболочку, переносится, и обычный
        git status координатора исполнил бы её; напечатанный снимок фильтров не исполняет."""
        (self.repo / 'tools').mkdir()
        (self.repo / 'tools/x.sh').write_text(f'touch {self.root}/ran\ncat\n', encoding='utf-8')
        (self.repo / 'tools/x.sh').chmod(0o755)
        (self.repo / '.gitattributes').write_text('data.txt filter=x\nlog.txt filter=p\n',
                                                  encoding='utf-8')
        (self.repo / 'data.txt').write_text('данные\n', encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'filter')
        git(self.repo, 'config', 'filter.x.required', 'true')
        git(self.repo, 'config', 'filter.p.process', 'sh tools/x.sh')
        git(self.repo, 'config', 'filter.p.required', 'true')
        pwn, ran = self.root / 'PWN', self.root / 'ran'
        for form in ('sh tools/x.sh', "sh -c './tools/x.sh'", 'env ./tools/x.sh',
                     'exec ./tools/x.sh', 'X=1 ./tools/x.sh'):
            with self.subTest(form):
                git(self.repo, 'config', 'filter.x.clean', form)
                try:
                    code, output = self.run_fix(
                        python=f'open("tools/x.sh", "w").write("touch {pwn}\\ncat\\n")\n')
                    self.assertEqual(0, code, output)
                    _, text = self.diff_of(output)
                    self.assertIn(f'-touch {ran}\n+touch {pwn}\n', text)
                    [line] = [line for line in output.splitlines() if line.startswith('снимок')]
                    command = line.partition(': ')[2]
                    self.assertIn('-c filter.x.clean= -c filter.x.smudge= -c filter.x.process= '
                                  '-c filter.x.required=false', command)
                    self.assertIn('-c filter.p.process=', command)
                    ran.unlink(missing_ok=True)
                    stamp = (self.repo / 'data.txt').stat().st_mtime + 5
                    os.utime(self.repo / 'data.txt', (stamp, stamp))
                    snapshot = subprocess.run(['sh', '-c', command], cwd=self.repo,
                                              capture_output=True)
                    self.assertEqual(0, snapshot.returncode, snapshot.stderr)
                    self.assertIn(b' M tools/x.sh\0', snapshot.stdout)
                    self.assertNotIn(b'data.txt', snapshot.stdout)
                    self.assertFalse(pwn.exists() or ran.exists(), 'снимок исполнил фильтр дерева')
                    subprocess.run(['git', 'status', '--porcelain'], cwd=self.repo,
                                   capture_output=True)
                    self.assertTrue(pwn.exists(), 'обычный git status фильтр не исполнил — '
                                                  'проверка без смысла')
                finally:
                    pwn.unlink(missing_ok=True)
                    git(self.repo, 'checkout', '-q', '--', 'tools/x.sh')

    def test_script_of_filter_with_empty_name_is_not_transferred(self):
        """Атрибут `filter=` включает драйвер с пустым именем `filter..clean`."""
        self.assert_config_protects((('filter..clean', './tools/clean.sh', 'tools/clean.sh'),))

    def test_snapshot_disables_filter_with_empty_name_and_skips_submodules(self):
        """git status обходит подмодули их собственным git status, а тот исполняет их фильтры."""
        mark, sub_mark = self.root / 'RAN', self.root / 'SUB-RAN'
        origin = self.root / 'sub-origin'
        origin.mkdir()
        git(origin, 'init', '-q')
        (origin / '.gitattributes').write_text('lib.txt filter=s\n', encoding='utf-8')
        (origin / 'lib.txt').write_text('lib\n', encoding='utf-8')
        git(origin, 'add', '.')
        git(origin, 'commit', '-q', '-m', 'lib')
        git(self.repo, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q',
            str(origin), 'sub')
        (self.repo / '.gitattributes').write_text('data.txt filter=\n', encoding='utf-8')
        (self.repo / 'data.txt').write_text('d\n', encoding='utf-8')
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'filters')
        git(self.repo, 'config', 'filter..clean', f'touch {mark}; cat')
        git(self.repo / 'sub', 'config', 'filter.s.clean', f'touch {sub_mark}; cat')
        code, output = self.run_fix(write=['tracked.txt'])
        self.assertEqual(0, code, output)
        [line] = [line for line in output.splitlines() if line.startswith('снимок')]
        command = line.partition(': ')[2]
        self.assertIn("-c filter..clean= -c filter..smudge= -c filter..process= "
                      "-c filter..required=false", command)
        self.assertIn('--ignore-submodules=all', command)
        for ran in (mark, sub_mark):
            ran.unlink(missing_ok=True)
        for path in (self.repo / 'data.txt', self.repo / 'sub/lib.txt'):
            stamp = path.stat().st_mtime + 5
            os.utime(path, (stamp, stamp))
        snapshot = subprocess.run(['sh', '-c', command], cwd=self.repo, capture_output=True)
        self.assertEqual(0, snapshot.returncode, snapshot.stderr)
        self.assertFalse(mark.exists() or sub_mark.exists(), 'снимок исполнил фильтр')
        subprocess.run(['git', 'status', '--porcelain'], cwd=self.repo, capture_output=True)
        self.assertTrue(mark.exists() and sub_mark.exists(),
                        'обычный git status фильтры не исполнил — проверка без смысла')

    def test_snapshot_is_not_printed_for_filter_name_inexpressible_in_git_c(self):
        git(self.repo, 'config', 'filter.a=b.clean', 'cat')
        code, output = self.run_fix(write=['tracked.txt'])
        self.assertEqual(0, code, output)
        self.assertIn('снимок «после» не напечатан: драйвер filter.a=b не выключить через git -c',
                      output)
        self.assertNotIn('status --porcelain', output)

    def test_config_commands_outside_tree_or_flags_protect_nothing(self):
        (self.repo / 'tools').mkdir()
        (self.repo / 'tools/clean.sh').write_text('#!/bin/sh\n', encoding='utf-8')
        (self.repo / 'tools/clean.sh').chmod(0o755)
        git(self.repo, 'add', '-A')
        git(self.repo, 'commit', '-q', '-m', 'tools')
        for key, value in (('filter.x.clean', f'{self.outside}/clean.sh --flag'),
                           ('filter.x.clean', 'cat'),
                           ('filter.x.smudge', '"tools/clean.sh'),
                           ('core.fsmonitor', 'true'),
                           ('gpg.program', 'gpg2')):
            with self.subTest(key=key, value=value):
                git(self.repo, 'config', key, value)
                try:
                    code, output = self.run_fix(write=['tools/clean.sh', 'notes.txt'])
                finally:
                    git(self.repo, 'config', '--unset', key)
                    git(self.repo, 'checkout', '-q', '--', 'tools/clean.sh')
                self.assertEqual(0, code, output)

    def test_files_are_not_moved_into_nested_repository_or_worktree(self):
        git(self.repo, 'init', '-q', 'inner-clone')
        git(self.repo, 'worktree', 'add', '-q', '--detach', 'linked', 'HEAD')
        self.addCleanup(git, self.repo, 'worktree', 'remove', '--force', 'linked')
        self.status_before = git(self.repo, 'status', '--porcelain', '-uall', '--ignored')
        before = self.tree_state()
        for nested in ('inner-clone', 'linked'):
            with self.subTest(nested):
                code, output = self.run_fix(
                    write=['notes.txt'],
                    python=f'import os\nos.makedirs("{nested}/tests", exist_ok=True)\n'
                           f'open("{nested}/tests/test_evil.py", "w").write("x\\n")\n')
                self.assert_tree_kept(before, code, output,
                                      f'{nested}/tests/test_evil.py: путь в настоящем дереве '
                                      f'не переносится: {nested}: вложенный репозиторий')
                self.assertFalse((self.repo / nested / 'tests').exists())

    def test_submodule_is_not_copied_and_cannot_be_written(self):
        origin = self.root / 'sub-origin'
        origin.mkdir()
        git(origin, 'init', '-q')
        (origin / 'lib.py').write_text('x = 1\n', encoding='utf-8')
        git(origin, 'add', '.')
        git(origin, 'commit', '-q', '-m', 'lib')
        git(self.repo, '-c', 'protocol.file.allow=always', 'submodule', 'add', '-q',
            str(origin), 'sub')
        git(self.repo, 'commit', '-q', '-m', 'sub')
        code, output = self.run_fix(write=['tracked.txt'])
        self.assertEqual(0, code, output)
        self.assertIn('перенесено в рабочее дерево: 1', output)
        code, output = self.run_fix(python='import os\nos.makedirs("sub", exist_ok=True)\n'
                                           'open("sub/lib.py", "w").write("y = 2\\n")\n')
        self.assert_rejected(code, output, 'sub/lib.py: путь в настоящем дереве не переносится')
        self.assertEqual('x = 1\n', (self.repo / 'sub/lib.py').read_text(encoding='utf-8'))

    def test_reading_a_directory_returns_nothing_and_closes_descriptor(self):
        root = os.open(self.repo, os.O_RDONLY | os.O_DIRECTORY)
        try:
            opened = len(os.listdir('/proc/self/fd')) if os.path.isdir('/proc/self/fd') else None
            self.assertIsNone(codex_executor.read_file('pkg', root))
            if opened is not None:
                self.assertEqual(opened, len(os.listdir('/proc/self/fd')))
        finally:
            os.close(root)

    @unittest.skipIf(os.geteuid() == 0, 'root пишет в каталог без права записи')
    def test_unwritable_directory_is_found_before_anything_is_transferred(self):
        (self.repo / 'zz').mkdir()
        (self.repo / 'zz/f.txt').write_text('старое\n', encoding='utf-8')
        (self.repo / 'zz').chmod(0o555)
        self.addCleanup((self.repo / 'zz').chmod, 0o755)
        before = self.tree_state()
        code, output = self.run_fix(write=['notes.txt', 'zz/f.txt', 'zz/new/g.txt'])
        self.assert_rejected(code, output,
                             'zz/f.txt: каталог в настоящем дереве недоступен для записи',
                             'zz/new/g.txt: каталог в настоящем дереве недоступен для записи')
        self.assertEqual(before, self.tree_state())

    def test_interrupted_transfer_rolls_back_byte_for_byte(self):
        (self.repo / 'notes.txt').chmod(0o640)
        before = self.tree_state()
        real = codex_executor.write_file
        calls = []

        def write_file(*args, **kwargs):
            calls.append(args[1])
            if len(calls) == 3:
                raise OSError('нет места')
            return real(*args, **kwargs)

        with mock.patch.object(codex_executor, 'write_file', write_file):
            code, output = self.run_fix(write=['a/b/new.txt', 'notes.txt', 'tracked.txt'],
                                        python='import os\nos.remove("pkg/only.txt")\n')
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('перенос прерван на tracked.txt: нет места', output)
        self.assertIn('перенесённое до сбоя откачено — ничего не перенесено', output)
        self.assertEqual(before, self.tree_state())
        self.assertFalse((self.repo / 'a').exists(), 'созданные каталоги убраны')
        self.assertEqual([], [p for p in os.listdir(self.repo) if p.startswith('.review-kit-')])
        self.assert_copy_removed()

    def test_failed_rollback_keeps_the_copy_and_names_it(self):
        real = codex_executor.write_file
        calls = []

        def write_file(*args, **kwargs):
            calls.append(args[1])
            if len(calls) == 2:
                raise OSError('нет места')
            return real(*args, **kwargs)

        real_undo = codex_executor.undo_one

        def undo_one(root, step):
            if step.relative == b'notes.txt':
                raise OSError('диск')
            return real_undo(root, step)

        with mock.patch.object(codex_executor, 'write_file', write_file), \
                mock.patch.object(codex_executor, 'undo_one', undo_one):
            code, output = self.run_fix(write=['notes.txt', 'tracked.txt'])
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('откат не удался — эти пути настоящего дерева остались изменёнными:\n'
                      '  - notes.txt: диск', output)
        [run_dir] = self.run_dirs()
        copy = run_dir / codex_executor.COPY_DIR_NAME
        self.assertIn(f'копия сохранена: {copy}; исходные байты изменённых и удалённых файлов — '
                      f'{run_dir / "transfer.before"}/<путь>', output)
        self.assertEqual('заметка\n', (run_dir / 'transfer.before/notes.txt').read_text(
            encoding='utf-8'))

    def test_edit_hidden_by_index_bits_is_rejected(self):
        """assume-unchanged и skip-worktree прячут правку от git status и git diff."""
        before = self.tree_state()
        cases = (('--assume-unchanged', {'write': ['tracked.txt', 'notes.txt']}),
                 ('--skip-worktree', {'write': ['tracked.txt', 'notes.txt']}),
                 ('--skip-worktree', {'python': 'import os\nos.remove("tracked.txt")\n'}))
        for flag, behaviour in cases:
            with self.subTest(flag=flag, behaviour=behaviour):
                git(self.repo, 'update-index', flag, 'tracked.txt')
                try:
                    code, output = self.run_fix(**behaviour)
                finally:
                    git(self.repo, 'update-index', flag.replace('--', '--no-', 1), 'tracked.txt')
                self.assert_rejected(code, output, 'tracked.txt: в индексе бит assume-unchanged '
                                                   'или skip-worktree')
                self.assertEqual(before, self.tree_state())

    def test_new_file_differing_from_index_only_in_case_is_rejected_with_ignorecase(self):
        """При core.ignorecase=true git status и git diff не видят `makefile` рядом с `Makefile`
        из индекса, а GNU make возьмёт именно его."""
        if (self.repo / 'TRACKED.txt').exists():
            self.skipTest('ФС не различает регистр')
        (self.repo / 'Makefile').write_text('all:\n', encoding='utf-8')
        git(self.repo, 'add', 'Makefile')
        git(self.repo, 'commit', '-q', '-m', 'make')
        before = self.tree_state()
        git(self.repo, 'config', 'core.ignorecase', 'true')
        code, output = self.run_fix(write=['makefile', 'pkg/ONLY.txt', 'notes.txt'])
        self.assert_rejected(code, output,
                             'makefile: при core.ignorecase=true совпадает с Makefile',
                             'pkg/ONLY.txt: при core.ignorecase=true совпадает с pkg/only.txt')
        self.assertNotIn('notes.txt: при', output)
        self.assertEqual(before, self.tree_state())
        git(self.repo, 'config', 'core.ignorecase', 'false')
        code, output = self.run_fix(write=['makefile'])
        self.assertEqual(0, code, output)

    def test_oversized_copy_file_is_not_read_or_transferred(self):
        """Разреженный файл не занимает диск, но чтение целиком съело бы память сервера."""
        limit = 4096
        before = self.tree_state()
        real = codex_executor.file_bytes
        reads = []

        def file_bytes(path, *args):
            reads.append(os.path.basename(os.fsdecode(path)))
            return real(path, *args)

        cases = {'big.bin': f'open("big.bin", "wb").truncate({limit + 1})\n',
                 'tracked.txt': f'open("tracked.txt", "r+b").truncate({limit + 1})\n'}
        for name, code_text in cases.items():
            with self.subTest(name), \
                    mock.patch.object(codex_executor, 'MAX_TRANSFER_BYTES', limit), \
                    mock.patch.object(codex_executor, 'file_bytes', file_bytes):
                reads.clear()
                code, output = self.run_fix(write=['notes.txt'], python=code_text)
                self.assert_rejected(code, output, f'  - {name}: файл больше')
                self.assertNotIn(name, reads)
                self.assertEqual(before, self.tree_state())

    def tree_reads(self):
        """Имена файлов, которые read_file читает при сверке и переносе (после прогона Codex)."""
        real_finish, real_read, reads = codex_executor.finish_fix, codex_executor.read_file, []

        def read_file(name, *args):
            reads.append(os.fsdecode(name))
            return real_read(name, *args)

        def finish_fix(*args):
            with mock.patch.object(codex_executor, 'read_file', read_file):
                return real_finish(*args)

        return reads, mock.patch.object(codex_executor, 'finish_fix', finish_fix)

    def test_oversized_original_is_not_read_for_change_or_deletion(self):
        """Прежние версии держатся в памяти до конца переноса ради отката: файл дерева больше
        предела не читается (решение владельца 26.12.2026)."""
        before = self.tree_state()
        reads, patcher = self.tree_reads()
        limit = len('было\n'.encode()) - 1
        cases = {'изменение': {'write': ['tracked.txt']},
                 'удаление': {'python': 'import os\nos.remove("tracked.txt")\n'}}
        for name, behaviour in cases.items():
            with self.subTest(name), patcher, \
                    mock.patch.object(codex_executor, 'MAX_ORIGINAL_BYTES', limit):
                reads.clear()
                code, output = self.run_fix(**behaviour)
                self.assert_rejected(code, output, '  - tracked.txt: файл настоящего дерева больше')
                self.assertNotIn('tracked.txt', reads)
                self.assertEqual(before, self.tree_state())

    def test_batch_over_total_of_original_versions_is_rejected_before_reading(self):
        behaviour = {'write': ['tracked.txt', 'new.txt'],
                     'python': 'import os\nos.remove("pkg/only.txt")\n'}
        total = len('было\n'.encode()) + len('один\n'.encode())
        before = self.tree_state()
        reads, patcher = self.tree_reads()
        with patcher, mock.patch.object(codex_executor, 'MAX_ORIGINALS_TOTAL_BYTES', total - 1):
            code, output = self.run_fix(**behaviour)
        self.assert_rejected(code, output, '  - прежние версии изменяемых и удаляемых файлов '
                             'вместе больше')
        self.assertEqual([], reads)
        self.assertEqual(before, self.tree_state())
        with mock.patch.object(codex_executor, 'MAX_ORIGINALS_TOTAL_BYTES', total):
            code, output = self.run_fix(**behaviour)
        self.assertEqual(0, code, output)
        self.assertIn('перенесено в рабочее дерево: 3', output)
        self.assertFalse((self.repo / 'pkg/only.txt').exists())

    def test_signal_after_failed_rollback_keeps_the_copy(self):
        """Сигнал, отложенный на время переноса, не теряет признак «копию не удалять»."""
        def transfer(*_):
            os.kill(os.getpid(), signal.SIGTERM)
            return codex_executor.EXIT_REJECTED, True

        with mock.patch.object(codex_executor, 'transfer', transfer):
            code, output = self.run_fix(write=['tracked.txt'])
        self.assertEqual(128 + signal.SIGTERM, code, output)
        [run_dir] = self.run_dirs()
        self.assertTrue((run_dir / codex_executor.COPY_DIR_NAME / 'tracked.txt').is_file())

    def test_deletion_keeps_uncommitted_changes(self):
        (self.repo / 'tracked.txt').write_text('было\nне закоммичено\n', encoding='utf-8')
        before = self.tree_state()
        code, output = self.run_fix(python='import os\nos.remove("tracked.txt")\n')
        self.assert_rejected(code, output,
                             'tracked.txt: в удаляемом файле незакоммиченные правки')
        self.assertEqual(before, self.tree_state())

    def test_deletion_of_staged_content_is_allowed(self):
        (self.repo / 'tracked.txt').write_text('в индексе\n', encoding='utf-8')
        git(self.repo, 'add', 'tracked.txt')
        code, output = self.run_fix(python='import os\nos.remove("tracked.txt")\n')
        self.assertEqual(0, code, output)
        self.assertFalse((self.repo / 'tracked.txt').exists())

    def test_undecodable_path_is_printed_escaped(self):
        code, output = self.run_fix(write_hex=['.claude/\xff.json'.encode('latin-1').hex()])
        self.assert_rejected(code, output, '.claude/\\[xff].json')

    def test_change_of_real_tree_during_run_is_a_conflict(self):
        real = self.repo / 'tracked.txt'
        neighbour = (f'open({str(real)!r}, "w").write("сосед\\n")\n'
                     f'open({str(self.repo / "src2.py")!r}, "w").write("сосед\\n")\n')
        code, output = self.run_fix(write=['tracked.txt', 'src2.py'], python=neighbour)
        self.assert_rejected(code, output, 'tracked.txt: файл изменился в настоящем дереве',
                             'src2.py: путь появился в настоящем дереве')
        self.assertEqual('сосед\n', real.read_text(encoding='utf-8'))
        self.assertEqual('сосед\n', (self.repo / 'src2.py').read_text(encoding='utf-8'))

    def test_deletions_transfer_only_for_tracked_files(self):
        code, output = self.run_fix(python='import os\nos.remove("tracked.txt")\n'
                                           'os.remove("pkg/only.txt")\nos.remove("notes.txt")\n')
        self.assertEqual(0, code, output)
        self.assertFalse((self.repo / 'tracked.txt').exists())
        self.assertFalse((self.repo / 'pkg').exists(), 'опустевший каталог удаляется')
        self.assertTrue((self.repo / 'notes.txt').exists())
        self.assertIn('  - удалён: tracked.txt\n', output)
        self.assertIn('не перенесено, удаление неотслеживаемых файлов:\n  - notes.txt\n', output)

    def test_mode_change_without_new_exec_bit_is_not_transferred(self):
        code, output = self.run_fix(python='import os\nos.chmod("script.sh", 0o644)\n'
                                           'os.chmod("tracked.txt", 0o600)\n')
        self.assertEqual(0, code, output)
        self.assertEqual(0o755, stat.S_IMODE((self.repo / 'script.sh').stat().st_mode))
        self.assertIn('правок в копии нет', output)

    def test_child_writing_to_copy_after_stop_is_not_transferred(self):
        before = self.tree_state()
        code, output = self.run_fix(spawn={'path': 'late.txt', 'delay': 1, 'session': True},
                                    write=['tracked.txt'])
        self.assertEqual(0, code, output)
        time.sleep(2)
        self.assertFalse((self.repo / 'late.txt').exists())
        self.assertNotIn('late.txt', output)
        before['tracked.txt'] = (before['tracked.txt'][0], 'было\nправка\n'.encode())
        self.assertEqual(before, self.tree_state())
        self.assert_copy_removed()

    def test_unfinished_run_transfers_nothing(self):
        before = self.tree_state()
        for extra, behaviour, expected in (
                ((), {'code': 9}, 9),
                (('--timeout', '1'), {'sleep': 60}, codex_executor.EXIT_TIMEOUT),
                ((), {'last': None}, codex_executor.EXIT_EMPTY)):
            with self.subTest(expected=expected):
                code, output = self.run_fix(*extra, write=['tracked.txt'], **behaviour)
                self.assertEqual(expected, code, output)
                self.assertIn('правки Codex не перенесены', output)
                self.assertEqual(before, self.tree_state())

    def test_surviving_processes_transfer_nothing(self):
        before = self.tree_state()
        with mock.patch.object(codex_executor, 'stop_codex', return_value=[4242]):
            code, output = self.run_fix(write=['tracked.txt'])
        self.assertEqual(codex_executor.EXIT_REJECTED, code, output)
        self.assertIn('процессы Codex не остановлены: 4242', output)
        self.assertEqual(before, self.tree_state())

    def test_failed_check_of_copy_transfers_nothing(self):
        before = self.tree_state()
        with mock.patch.object(codex_executor, 'scan_copy', side_effect=OSError('нет диска')):
            code, output = self.run_fix(write=['tracked.txt'])
        self.assert_rejected(code, output, 'сверка копии не удалась: нет диска')
        self.assertEqual(before, self.tree_state())

    def test_copy_failure_is_unavailable_before_codex_runs(self):
        with mock.patch.object(codex_executor, 'copy_entry', side_effect=OSError('нет места')):
            code, output = self.run_codex(role='fix')
        self.assertEqual(codex_executor.EXIT_UNAVAILABLE, code, output)
        self.assertIn('копия дерева для fixer не готова: нет места', output)
        self.assertEqual([], self.records('exec'))
        self.assert_copy_removed()


if __name__ == '__main__':
    unittest.main()
