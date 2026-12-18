#!/usr/bin/env python3
"""Исполнитель Codex для review-kit в Claude Code: ревьюер зоны или fixer, лимит Codex.

Правила вызова — references/codex-executor.md. Скрипт задаёт модель, effort и песочницу,
проверяет недельный лимит Codex до запуска и распознаёт песочницу, не исполнившую ни одной
команды. Коды выхода: 0 — прогон завершён, 3 — Codex недоступен или лимит почти исчерпан,
4 — песочница отказала во всех командах; иначе — код самого `codex exec`.
"""

import argparse
import datetime
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time

from review_storage import private_directory

EFFORTS = ('medium', 'high', 'xhigh', 'max')
LIMIT_STOP_PERCENT = 90
EXIT_UNAVAILABLE = 3
EXIT_SANDBOX = 4
SANDBOX_DENIED_LINE = 'Command denied by sandbox'
COMMAND_SUCCEEDED_MARK = ' succeeded in '
SANDBOX = {'review': 'read-only', 'fix': 'workspace-write'}
DEFAULT_OUT_DIR = Path.home() / '.cache' / 'review-kit' / 'codex'
CODEX_CONFIG = Path.home() / '.codex' / 'config.toml'

PREAMBLE = {
    'review': """\
Ты исполнитель review-kit: ревьюер одной зоны по поручению координатора в Claude Code.
- Только читай: ничего не меняй, не коммить, не переключай ветки, не создавай worktree.
- Не записывай заметки и память: итог отдай финальным сообщением координатору.
- Docker и сеть в песочнице недоступны. Проверку, которую не удалось запустить, пиши
  «не прогонялось», а не «passed»; песочницу не обходи.
- Отчёт — по формату ответа из чек-листа зоны, на русском, финальным сообщением.

Поручение координатора:
""",
    'fix': """\
Ты исполнитель review-kit: fixer по поручению координатора в Claude Code.
- Правь только текущее рабочее дерево. Не коммить, не пушь, не переключай ветки, не создавай
  worktree и не публикуй ничего в PR: это делает координатор.
- Не записывай заметки и память: итог отдай финальным сообщением координатору.
- Docker и сеть в песочнице недоступны: назначенные проверки после тебя запустит координатор.
  Песочницу не обходи.
- При существенной неоднозначности не выбирай сам: верни вопрос с вариантами.
- Финальное сообщение: статус каждого пункта, изменённые файлы, что не сделано и почему, вопросы.

Поручение координатора:
""",
}


def app_server_request(method, params=None, timeout=30.0):
    """Один запрос к локальному app-server Codex (JSON-RPC по stdio)."""
    proc = subprocess.Popen(['codex', 'app-server'], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    request = {'id': 2, 'method': method}
    if params is not None:
        request['params'] = params
    messages = [
        {'id': 1, 'method': 'initialize',
         'params': {'clientInfo': {'name': 'review-kit', 'version': '1'}}},
        {'method': 'initialized'},
        request,
    ]
    try:
        proc.stdin.write(''.join(json.dumps(m) + '\n' for m in messages).encode())
        proc.stdin.flush()
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        buffer = b''
        while (left := deadline - time.monotonic()) > 0 and selector.select(left):
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                break
            *lines, buffer = (buffer + chunk).split(b'\n')
            for line in lines:
                try:
                    message = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if message.get('id') == 2:
                    if 'error' in message:
                        raise RuntimeError(f'Codex отказал в {method}: {message["error"]}')
                    return message['result']
        raise RuntimeError(f'Codex не ответил на {method}')
    finally:
        proc.kill()
        proc.wait()


def model_version(model_id, family):
    match = re.fullmatch(rf'gpt-([\d.]+)-{re.escape(family)}', model_id)
    return tuple(int(part) for part in match[1].split('.')) if match else None


def freshest(model_ids, family):
    """Последняя версия семейства (astra, sol) среди доступных аккаунту моделей."""
    versions = [(v, model_id) for model_id in model_ids if (v := model_version(model_id, family))]
    return max(versions)[1] if versions else None


def available_models():
    return [m.get('id', '') for m in app_server_request('model/list', {}).get('data', [])]


def resolve_model(requested, model_ids):
    if requested.startswith('gpt-'):
        return requested
    model = freshest(model_ids, requested)
    if model is None:
        raise RuntimeError(f'в списке моделей Codex нет семейства {requested}')
    return model


def stale_default(configured, model_ids):
    """Свежая замена модели по умолчанию из настроек Codex или None, если она свежая."""
    match = re.fullmatch(r'gpt-[\d.]+-([a-z]+)', configured or '')
    if not match:
        return None
    fresh = freshest(model_ids, match[1])
    return fresh if fresh and fresh != configured else None


def limit_summary(result, tz=None):
    """Текст для отчёта, наибольший процент расхода и признак «работу Codex не отдавать»."""
    limits = result.get('rateLimits') or {}
    windows = [w for w in (limits.get('primary'), limits.get('secondary')) if w]
    used = max((w.get('usedPercent', 0) for w in windows), default=0)
    parts = []
    for window in windows:
        minutes = window.get('windowDurationMins', 0)
        span = {10080: 'неделю', 300: '5 ч'}.get(minutes, f'{minutes} мин')
        text = f'{window.get("usedPercent", 0)} % за {span}'
        if window.get('resetsAt'):
            reset = datetime.datetime.fromtimestamp(window['resetsAt'], tz)
            text += f', сброс {reset:%d.%m %H:%M}'
        parts.append(text)
    blocked = (used >= LIMIT_STOP_PERCENT or bool(limits.get('rateLimitReachedType'))
               or bool(limits.get('spendControlReached'))
               or not result.get('ordinaryUsageAllowed', True))
    return 'использовано ' + ('; '.join(parts) or '0 %'), used, blocked


def sandbox_broken(log_text):
    """Песочница сломана целиком: отказы есть, а ни одна команда не выполнилась.

    Отдельный отказ (docker, сеть) — нормальная работа песочницы. Строка отказа ищется
    целиком: Codex может прочитать заметки, где эта ошибка процитирована.
    """
    lines = log_text.splitlines()
    denied = any(line.strip() == SANDBOX_DENIED_LINE for line in lines)
    succeeded = any(COMMAND_SUCCEEDED_MARK in line for line in lines)
    return denied and not succeeded


def build_command(role, model, effort, cwd, last_message):
    return ['codex', 'exec', '-m', model, '-c', f'model_reasoning_effort="{effort}"',
            '-s', SANDBOX[role], '-C', str(cwd), '-o', str(last_message), '-']


def configured_model():
    try:
        import tomllib  # Python 3.11+; на старом Python предупреждение о модели просто не выводится
        return tomllib.loads(CODEX_CONFIG.read_text()).get('model', '')
    except (ImportError, OSError, ValueError):
        return ''


def command_limits(_args):
    try:
        text, _, blocked = limit_summary(app_server_request('account/rateLimits/read'))
        configured = configured_model()
        fresh = stale_default(configured, available_models())
    except RuntimeError as error:
        print(f'Codex недоступен: {error}')
        return EXIT_UNAVAILABLE
    print(f'Codex: {text}' + (' — работу не отдавать' if blocked else ''))
    if fresh:
        print(f'модель по умолчанию устарела: {CODEX_CONFIG} — {configured}, свежая — {fresh}')
    return EXIT_UNAVAILABLE if blocked else 0


def command_run(args):
    try:
        _, used_before, blocked = limit_summary(app_server_request('account/rateLimits/read'))
        model = resolve_model(args.model, available_models())
    except RuntimeError as error:
        print(f'Codex недоступен: {error}')
        return EXIT_UNAVAILABLE
    if blocked:
        print(f'Codex: лимит почти исчерпан ({used_before} %) — работу не отдаю')
        return EXIT_UNAVAILABLE

    Path(args.out_dir).absolute().parent.mkdir(parents=True, exist_ok=True)
    out_dir = private_directory(args.out_dir, create=True)
    stamp = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    run_dir = out_dir / f'{stamp}-{args.role}-{args.label}'
    run_dir.mkdir(mode=0o700)
    prompt = PREAMBLE[args.role] + Path(args.prompt_file).read_text()
    (run_dir / 'prompt.md').write_text(prompt)
    last_message = run_dir / 'last.md'
    log = run_dir / 'log.txt'
    cwd = Path(args.cwd).resolve()

    with log.open('w') as stream:
        returncode = subprocess.run(build_command(args.role, model, args.effort, cwd, last_message),
                                    cwd=cwd, input=prompt, stdout=stream,
                                    stderr=subprocess.STDOUT, text=True).returncode
    try:
        used_after = f'{limit_summary(app_server_request("account/rateLimits/read"))[1]} %'
    except RuntimeError:
        used_after = 'не прочитан'

    print(f'Codex {args.role} «{args.label}»: {model}, effort {args.effort}, код выхода {returncode}')
    print(f'итог: {last_message}')
    print(f'журнал: {log}')
    print(f'лимит Codex: было {used_before} %, стало {used_after}')
    if sandbox_broken(log.read_text(errors='replace')):
        print('песочница Codex не исполнила ни одной команды — результат недостоверен')
        return EXIT_SANDBOX
    return returncode


def run_label(value):
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{0,39}', value):
        raise argparse.ArgumentTypeError('метка — латиница в нижнем регистре, цифры и дефис')
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description='Исполнитель Codex для review-kit')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('limits', help='остаток лимита Codex и свежесть модели по умолчанию')
    run = commands.add_parser('run', help='прогон ревьюера зоны или fixer')
    run.add_argument('--role', choices=sorted(SANDBOX), required=True)
    run.add_argument('--label', type=run_label, required=True,
                     help='короткая метка: зона или партия (branch, security, fix-1)')
    run.add_argument('--prompt-file', required=True)
    run.add_argument('--cwd', required=True, help='рабочее дерево ветки')
    run.add_argument('--model', required=True, help='семейство (sol, astra) или точный id')
    run.add_argument('--effort', choices=EFFORTS, required=True)
    run.add_argument('--out-dir', default=str(DEFAULT_OUT_DIR),
                     help='приватный каталог прогонов (0700), например каталог артефактов ревью')
    args = parser.parse_args(argv)
    os.umask(0o077)
    return command_limits(args) if args.command == 'limits' else command_run(args)


if __name__ == '__main__':
    sys.exit(main())
