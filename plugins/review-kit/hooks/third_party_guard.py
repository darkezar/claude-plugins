#!/usr/bin/env python3
"""Не даёт агенту подключить к страницам ресурсы со сторонних серверов.

Шрифт с Google Fonts, скрипт или стиль с CDN, картинка или iframe с чужого хоста — каждый
такой запрос сообщает чужому серверу IP, браузер и время входа пользователя и домен
системы. Ресурс ставят пакетом через npm/composer и отдают со своего сервера или из бандла.

Хук смотрит только то, что правка добавляет: Edit, который убирает старое подключение,
проходит, а Write поверх файла не спотыкается о строки, которые в нём уже были.
Bash проверяется, когда команда пишет в файл вёрстки, стилей или скриптов.

Исключения проекта — `.claude/third-party-guard.json`:
  {"allow_hosts": ["pay.example.com"], "ignore_paths": ["legacy/selenium/**"]}
Корень проекта и файл ищутся одним проходом вверх от правимого файла (для Bash — от каждого
файла, в который пишет команда): первый каталог, где есть этот файл или .git, и есть корень.
Конфиг выше корня git не действует; если не нашлось ни того ни другого, корень —
CLAUDE_PROJECT_DIR или рабочий каталог. Исключения вносит человек, а не агент: правку этого
файла (Write, Edit, MultiEdit и любую Bash-команду с его именем, кроме чтения) хук отклоняет.

Модуль общий с package_manager_guard: корень проекта, конфиг, чтение файлов, каркас хука.
Если проверка упала или вход не разобрался, хук не пропускает действие молча, а просит
человека проверить его.

Переменные окружения:
  THIRD_PARTY_GUARD=off   выключить проверку
"""
import bisect
import fnmatch
import json
import os
import re
import shlex
import sys

HOOK_NAME = 'third_party_guard'
SWITCHES = ('THIRD_PARTY_GUARD',)
CONFIG_PATH = os.path.join('.claude', 'third-party-guard.json')
MAX_READ = 5 * 1024 * 1024  # больше не читаем: хук должен уложиться в таймаут

WEB_EXTENSIONS = (
    '.html', '.htm', '.php', '.twig', '.erb', '.ejs', '.hbs', '.njk', '.liquid', '.jinja', '.j2',
    '.css', '.scss', '.sass', '.less', '.styl',
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro',
)

# Файлы, которые браузер пользователя не получает или которые пишет не агент.
IGNORED_PATHS = (
    '*/node_modules/*', '*/vendor/*', '*.min.js', '*.min.css',
    '*/tests/*', '*/test/*', '*/__tests__/*', '*.test.*', '*.spec.*',
)

# Все повторы ограничены: на искусственном вводе (тысячи «import» или «<link» без конца)
# неограниченные повторы дают квадратичный перебор, и хук не укладывается в таймаут.
_WS = r'\s{0,40}'
_URL = r'''\{?''' + _WS + r'''["'`]?((?:https?:)?//[^\s"'`)>}]+)'''
_QUOTED_URL = r'''["'`]((?:https?:)?//[^"'`\s]+)'''
# Внутри тега нет «<»: так поиск атрибута не уходит дальше следующего тега.
_TAG_BODY = r'[^<>]{0,4000}'
# <link>, который ничего не загружает: ссылка на страницу, а не ресурс.
NAVIGATION_RELS = {'canonical', 'alternate', 'author', 'license', 'me', 'next', 'prev', 'search',
                   'help', 'bookmark', 'external', 'nofollow', 'noopener', 'noreferrer', 'tag'}
LINK_TAG = re.compile(r'<link\b' + _TAG_BODY + '>', re.I)
LINK_HREF = re.compile(r'\shref=' + _URL, re.I)
LINK_REL = re.compile(r'''\srel=\{?\s{0,40}["'`]?([^"'`}>]+)''', re.I)
# Тело import map — до следующего «<» (JSON внутри его не содержит) и не длиннее 50 000 знаков.
IMPORT_MAP = re.compile(
    r'''<script\b[^<>]{0,4000}?\stype=["']?importmap\b''' + _TAG_BODY + r'''>([^<]{0,50000})''', re.I)
ANY_URL = re.compile(r'''(?:https?:)?//[^\s"'`)>}]+''')
PATTERNS = [
    ('Google Fonts', re.compile(r'((?:https?:)?//fonts\.(?:googleapis|gstatic)\.com[^\s"\'`)>]*)', re.I)),
    ('@import стилей', re.compile(r'@import\s{1,40}(?:url\(' + _WS + ')?' + _URL, re.I)),
    ('<script>', re.compile(r'<script\b' + _TAG_BODY + r'\ssrc=' + _URL, re.I)),
    ('атрибут src', re.compile(r'^[ \t]*src=' + _URL, re.I | re.M)),
    ('картинка, фрейм или медиа', re.compile(
        r'<(?:img|iframe|video|audio|source|embed|object|track)\b' + _TAG_BODY
        + r'\s(?:src|data|poster|srcset)=' + _URL, re.I)),
    # Без re.I: url() в стилях пишут строчными, а new URL() в коде — не загрузка ресурса.
    ('url() в стилях', re.compile(r'(?:^|[^A-Za-z0-9_$.])url\(' + _WS + _URL, re.M)),
    ('registerCssFile/registerJsFile', re.compile(r'register(?:Css|Js)File\(' + _WS + _URL, re.I)),
    ('адрес стиля или скрипта в массиве ассетов', re.compile(
        r'''^[ \t]*["']((?:https?:)?//[^"'\n]+\.(?:css|js)(?:\?[^"'\n]*)?)["'][ \t]*,?[ \t]*$''', re.I | re.M)),
    ('src из кода', re.compile(r'\.src' + _WS + '=' + _WS + _URL, re.I)),
    # Только src (и data у <object>): href из кода — обычно ссылка, стили ловятся через <link>.
    ('setAttribute() с чужим адресом', re.compile(
        r'''setAttribute\(''' + _WS + r'''["'`](?:src|data)["'`]''' + _WS + ',' + _WS + _QUOTED_URL, re.I)),
    # import(/* webpackIgnore: true */ 'https://…') — комментарии перед адресом пропускаем.
    ('import() с чужого адреса', re.compile(
        r'import\(' + _WS + r'(?:/\*[\s\S]{0,500}?\*/' + _WS + '){0,3}' + _URL, re.I)),
    # Статический ES-модуль: import … from 'https://…', import 'https://…', export … from 'https://…'.
    # Между ключевым словом и from — имена и скобки: без кавычек, точки с запятой и «/», чтобы
    # не перескочить через комментарий; перенос строк можно.
    ('ES-импорт с чужого адреса', re.compile(
        r'''(?:^|[^\w$.])(?:import|export)\b(?:[^;"'`/]{0,300}?\bfrom)?''' + _WS + _QUOTED_URL, re.M)),
    # Service worker: importScripts('/local.js', 'https://…') — чужим может быть любой аргумент.
    ('importScripts()', re.compile(r'''importScripts\([^)]{0,500}?''' + _QUOTED_URL)),
    ('new Image()/new Audio()', re.compile(r'new\s{1,40}(?:Image|Audio)\(' + _WS + _URL, re.I)),
]

# Запись Bash в файл вёрстки, стилей или скриптов: >, tee, sed/perl -i, heredoc в интерпретатор.
_PATH = r'''[^\s"'`<>|;&()]{1,1000}'''
BASH_REDIRECT = re.compile(r'''(?:^|[^0-9&>])>>?[ \t]*["']?(''' + _PATH + ')')
BASH_WORD = re.compile(_PATH)
BASH_SEGMENT = re.compile(r'[^|;&]+')
INPLACE_EDITOR = re.compile(r'\b(?:sed|perl)\b')
INPLACE_FLAG = re.compile(r'(?:^|\s)(?:-[^\s-]{0,20}i|--in-place)')
INTERPRETER_HEREDOC = re.compile(r'\b(?:python3?|node|php|ruby|perl)\b[^|;&<]{0,2000}<<')

# Файл исключений в Bash: чтение — только этими командами и без записи в файл.
CONFIG_NAME = 'third-party-guard.json'
READERS = {'cat', 'less', 'head', 'tail', 'jq', 'grep', 'rg', 'wc', 'ls', 'stat', 'file', 'diff'}
GIT_READERS = {'diff', 'log', 'show', 'blame', 'status'}
# Опции читающих команд, которые пишут в файл или запускают команду.
READER_WRITE_OPTIONS = {
    'less': ('-o', '-O', '--log-file', '--LOG-FILE', '+'), 'rg': ('--pre',), 'file': ('-C', '--compile'),
    'git': ('--output',),
}
NEUTRAL_COMMANDS = READERS | {'cd', 'pushd', 'popd', 'pwd', 'echo', 'printf', 'true', 'test', '['}
ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
COPIERS = {'mv', 'cp', 'rsync', 'ln', 'install'}
GIT_RESTORERS = {'checkout', 'restore', 'apply', 'stash', 'reset'}
SHELL_PUNCTUATION = '();<>|&\n'
SHELL_OPERATORS = sorted({';', '&&', '||', '|', '&', '|&', ';;', '(', ')', '\n', '>', '>>', '>|', '&>', '&>>',
                          '<>', '>&', '<', '<<', '<<<', '<&'}, key=len, reverse=True)
COMMAND_SEPARATORS = {';', '&&', '||', '|', '&', '|&', ';;', '(', ')', '\n'}
FILE_REDIRECTS = {'>', '>>', '>|', '&>', '&>>', '<>', '>&'}
WRAPPER_WORDS = {'sudo', 'doas', 'command', 'builtin', 'nohup', 'exec', 'time', 'env', 'nice', 'stdbuf',
                 'do', 'then', 'else', 'elif', '!', '{', 'if', 'while', 'until'}


# ---------- общее для обоих хуков ----------

def read_text(path, limit=MAX_READ):
    """Текст обычного файла (не FIFO, не устройство), не больше limit; иначе пустая строка."""
    try:
        real = os.path.realpath(path)
        if not os.path.isfile(real):
            return ''
        with open(real, encoding='utf-8', errors='replace') as fh:
            return fh.read(limit)
    except (OSError, ValueError):
        return ''


def project_root(start, cwd):
    """Корень конфига и «своих» манифестов.

    Один проход вверх от start: первый каталог, где есть .claude/third-party-guard.json или .git.
    Конфиг выше корня git не действует: ~/.claude или каталог над репозиториями не открывают
    исключений репозиторию без своего файла. Ни того ни другого — CLAUDE_PROJECT_DIR, иначе cwd.
    """
    directory = os.path.realpath(start or cwd)
    while True:
        if os.path.isfile(os.path.join(directory, CONFIG_PATH)) \
                or os.path.exists(os.path.join(directory, '.git')):
            return directory
        parent = os.path.dirname(directory)
        if parent == directory:
            break
        directory = parent
    return os.path.realpath(os.environ.get('CLAUDE_PROJECT_DIR') or cwd)


def read_config(root):
    """Исключения проекта из .claude/third-party-guard.json; их же читает package_manager_guard."""
    try:
        data = json.loads(read_text(os.path.join(root, CONFIG_PATH)) or '{}')
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def config_list(data, key):
    """Список строк из конфига; всё, что не список строк, — пусто (не «разрешить всё»)."""
    value = data.get(key) if isinstance(data, dict) else None
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def text_of(value):
    return value if isinstance(value, str) else ''


def file_path_of(tool_input, cwd):
    """Абсолютный путь правимого файла или ''."""
    path = text_of(tool_input.get('file_path'))
    return os.path.abspath(os.path.join(cwd, os.path.expanduser(path))) if path else ''


def edit_pairs(tool_name, tool_input, path):
    """Пары (было, стало) для Write, Edit и MultiEdit; для Write «было» — текущий файл."""
    if tool_name == 'Write':
        yield read_text(path), text_of(tool_input.get('content'))
    elif tool_name == 'Edit':
        yield text_of(tool_input.get('old_string')), text_of(tool_input.get('new_string'))
    elif tool_name == 'MultiEdit':
        edits = tool_input.get('edits')
        for edit in edits if isinstance(edits, list) else []:
            if isinstance(edit, dict):
                yield text_of(edit.get('old_string')), text_of(edit.get('new_string'))


def is_disabled(*switches):
    return any(os.environ.get(name, '').lower() == 'off' for name in switches)


def emit(decision, reason):
    """Решение в stdout. Только ASCII (\\uXXXX): вывод не падает на stdout не в UTF-8.

    Если записать не удалось, код выхода 2: Claude Code блокирует действие, а не пропускает его.
    """
    try:
        sys.stdout.write(json.dumps({'hookSpecificOutput': {
            'hookEventName': 'PreToolUse',
            'permissionDecision': decision,
            'permissionDecisionReason': reason,
        }}, ensure_ascii=True) + '\n')
        sys.stdout.flush()
    except Exception as error:  # noqa: BLE001
        try:
            sys.stderr.write(f'hook output failed ({type(error).__name__}); check the action manually\n')
        finally:
            sys.exit(2)


def failure_reason(hook_name, error):
    return f'хук {hook_name} упал: {type(error).__name__}; проверь действие вручную'


def input_failure_reason(hook_name, error):
    return f'хук {hook_name} не смог разобрать вход: {type(error).__name__}; проверь действие вручную'


def read_payload():
    """JSON-объект из stdin: байты в UTF-8 строго, иначе исключение."""
    payload = json.loads(sys.stdin.buffer.read().decode('utf-8'))
    if not isinstance(payload, dict):
        raise TypeError('вход не объект JSON')
    return payload


def run_hook(hook_name, decide, switches):
    """Каркас PreToolUse: decide(tool_name, tool_input, cwd) -> (решение, причина) или None.

    Битый вход или ошибка проверки не пропускают действие молча: решение ask с причиной.
    """
    if is_disabled(*switches):
        return
    try:
        payload = read_payload()
    except Exception as error:  # noqa: BLE001 — не-UTF-8, битый JSON, не объект
        result = ('ask', input_failure_reason(hook_name, error))
    else:
        try:
            tool_input = payload.get('tool_input') or {}
            if not isinstance(tool_input, dict):
                raise TypeError('tool_input не объект')
            result = decide(text_of(payload.get('tool_name')), tool_input,
                            text_of(payload.get('cwd')) or os.getcwd())
        except Exception as error:  # noqa: BLE001 — любая ошибка проверки уходит человеку
            result = ('ask', failure_reason(hook_name, error))
    if result:
        emit(*result)


# ---------- проверка подключений ----------

def host_of(url):
    return re.sub(r'^(?:https?:)?//', '', url).split('/')[0].split('?')[0].split(':')[0].lower()


def findings(text, allow_hosts=()):
    """Подключения со сторонних серверов в тексте: (что найдено, строка)."""
    lines = text.split('\n')
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    found = []

    def add(kind, url, position):
        if host_of(url) not in allow_hosts:
            found.append((kind, lines[bisect.bisect_right(starts, position) - 1].strip()))

    for kind, pattern in PATTERNS:
        for match in pattern.finditer(text):
            add(kind, match.group(1), match.start())
    for tag in LINK_TAG.finditer(text):
        href = LINK_HREF.search(tag.group(0))
        rel = LINK_REL.search(tag.group(0))
        if href and not (rel and set(rel.group(1).lower().split()) <= NAVIGATION_RELS):
            add('<link>', href.group(1), tag.start() + href.start())
    for block in IMPORT_MAP.finditer(text):
        for url in ANY_URL.finditer(block.group(1)):
            add('import map', url.group(0), block.start(1) + url.start())
    return found


def introduced(old, new, allow_hosts=()):
    """Находки, которых не было в старом тексте: строку сравниваем целиком."""
    before = {line for _, line in findings(old or '', allow_hosts)}
    seen, result = set(), []
    for kind, line in findings(new or '', allow_hosts):
        if line not in before and line not in seen:
            seen.add(line)
            result.append((kind, line))
    return result


# ---------- разбор Bash ----------

def is_web_file(word):
    return word.lower().endswith(WEB_EXTENSIONS)


def bash_web_targets(command):
    """Файлы вёрстки, стилей и скриптов, в которые пишет команда; пустой список — не пишет."""
    targets = [m.group(1) for m in BASH_REDIRECT.finditer(command) if is_web_file(m.group(1))]
    for segment in BASH_SEGMENT.finditer(command):
        text = segment.group(0)
        words = text.split()
        tee = next((i for i, w in enumerate(words) if os.path.basename(w) == 'tee'), None)
        if tee is not None:
            targets += [w.strip('"\'') for w in words[tee + 1:]
                        if not w.startswith('-') and is_web_file(w.strip('"\''))]
        if INPLACE_EDITOR.search(text) and INPLACE_FLAG.search(text):
            targets += [w for w in BASH_WORD.findall(text) if is_web_file(w)]
    heredoc = INTERPRETER_HEREDOC.search(command)
    if heredoc:
        targets += [w for w in BASH_WORD.findall(command, heredoc.end()) if is_web_file(w)]
    return targets


def shell_words(command):
    """Слова и операторы оболочки; кавычки сняты. Незакрытая кавычка — грубое деление."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=SHELL_PUNCTUATION)
    lexer.whitespace = ' \t\r'
    lexer.whitespace_split = True
    lexer.commenters = ''
    try:
        raw = list(lexer)
    except ValueError:
        raw = re.findall(r'[();<>|&\n]+|[^\s();<>|&]+', command)
    result = []
    for token in raw:
        if token and set(token) <= set(SHELL_PUNCTUATION):
            while token:
                operator = next((o for o in SHELL_OPERATORS if token.startswith(o)), token[0])
                result.append(operator)
                token = token[len(operator):]
        else:
            result.append(token)
    return result


def simple_commands(command):
    """Простые команды: (слова без перенаправлений, пишет ли перенаправление в файл)."""
    commands, words, writes = [], [], False
    tokens = shell_words(command)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        following = tokens[i + 1] if i + 1 < len(tokens) else ''
        if token in COMMAND_SEPARATORS:
            if words or writes:
                commands.append((words, writes))
            words, writes = [], False
        elif token in FILE_REDIRECTS:
            if not (token == '>&' and (following.isdigit() or following == '-')) and following != '/dev/null':
                writes = True
            i += 1
        elif token in ('<', '<<', '<<<', '<&'):
            i += 1
        else:
            words.append(token)
        i += 1
    if words or writes:
        commands.append((words, writes))
    return commands


def command_name(words):
    """Настоящая команда без присваиваний, обёрток (sudo, env…) и слов оболочки (if, do…)."""
    index = 0
    while index < len(words):
        word = words[index]
        if ASSIGNMENT.match(word) or os.path.basename(word) in WRAPPER_WORDS \
                or (index and word.startswith('-')):
            index += 1
            continue
        return os.path.basename(word), words[index + 1:]
    return '', []


def reads_only(words):
    """Команда только читает: из списка читающих и без опций, которые пишут или запускают код.

    Обёртки и присваивания перед командой (sudo, env, LESSOPEN=…) чтением не считаются.
    """
    name, args = command_name(words)
    if not words or os.path.basename(words[0]) != name:
        return False
    if name == 'git':
        while args and args[0] in ('--no-pager', '-C'):
            args = args[2:] if args[0] == '-C' else args[1:]
        if not args or args[0] not in GIT_READERS:
            return False
    elif name not in READERS:
        return False
    if name == 'less' and any(a[:1] == '-' and a[:2] != '--' and ('o' in a or 'O' in a) for a in args):
        return False  # less -o/-O файл: журнал в файл
    return not any(a.startswith(READER_WRITE_OPTIONS.get(name, ())) for a in args)


def is_claude_dir(word):
    """Каталог .claude (в любом регистре) сам по себе: .claude, ./.claude/, x/.claude."""
    return os.path.basename(word.rstrip('/')).lower() == '.claude'


def inside_claude_dir(word):
    return '.claude' in [part.lower() for part in word.split('/')]


def writes_config_from_bash(command):
    """Bash-команда, которая может изменить файл исключений или подменить каталог .claude."""
    lowered = command.lower()
    if CONFIG_NAME not in lowered and '.claude' not in lowered:
        return False
    commands = simple_commands(command)
    if CONFIG_NAME in lowered and not all(reads_only(w) and not writes for w, writes in commands):
        return True
    in_claude = False
    for words, writes in commands:
        name, args = command_name(words)
        operands = [a for a in args if not a.startswith('-')]
        if name in COPIERS and operands and (
                any(is_claude_dir(a) for a in operands)
                or (inside_claude_dir(operands[-1]) and any(c in operands[-1] for c in '*?[$`'))):
            return True  # mv .claude x, cp -r x/.claude ., cp x .claude/$(…)
        if name == 'git' and operands and operands[0] in GIT_RESTORERS \
                and any(inside_claude_dir(a) for a in operands[1:]):
            return True
        if in_claude and (writes or name not in NEUTRAL_COMMANDS):
            return True  # cd .claude && … > файл: имя файла в команде может и не встретиться
        if name in ('cd', 'pushd') and any(is_claude_dir(a) for a in operands):
            in_claude = True
    return False


# ---------- решение ----------

def is_config_file(path):
    return any(os.path.basename(p).lower() == CONFIG_NAME and os.path.basename(os.path.dirname(p)).lower() == '.claude'
               for p in (path, os.path.realpath(path)))


def writes_config(tool_name, tool_input, cwd):
    """Правка файла исключений: его вносит человек, а не агент."""
    if tool_name == 'Bash':
        return writes_config_from_bash(text_of(tool_input.get('command')))
    path = file_path_of(tool_input, cwd)
    return tool_name in ('Write', 'Edit', 'MultiEdit') and bool(path) and is_config_file(path)


def is_checked_file(path, root, ignore_paths):
    if not path.lower().endswith(WEB_EXTENSIONS):
        return False
    relative = os.path.relpath(path, root)
    inside = not relative.startswith('..')
    probe = '/' + (relative if inside else path.lstrip('/')).replace(os.sep, '/')
    if any(fnmatch.fnmatch(probe, p) for p in IGNORED_PATHS):
        return False
    return not any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(path, p) for p in ignore_paths)


def allowed_hosts(root):
    return {h.lower() for h in config_list(read_config(root), 'allow_hosts')}


def bash_allowed_hosts(targets, cwd):
    """Хосты, разрешённые для всех целей записи: конфиг ищется от каждой цели, как для Write."""
    hosts = None
    for target in targets:
        path = os.path.abspath(os.path.join(cwd, os.path.expanduser(target)))
        root_hosts = allowed_hosts(project_root(os.path.dirname(path), cwd))
        hosts = root_hosts if hosts is None else hosts & root_hosts
    return hosts or set()


def check(tool_name, tool_input, cwd):
    """Находки, которые принесёт вызов инструмента; пустой список — пропустить."""
    if tool_name == 'Bash':
        command = text_of(tool_input.get('command'))
        targets = bash_web_targets(command)
        if not targets:
            return []
        return findings(command, bash_allowed_hosts(targets, cwd))
    if tool_name not in ('Write', 'Edit', 'MultiEdit'):
        return []
    path = file_path_of(tool_input, cwd)
    if not path:
        return []
    root = project_root(os.path.dirname(path), cwd)
    config = read_config(root)
    if not is_checked_file(path, root, config_list(config, 'ignore_paths')):
        return []
    allow_hosts = set(h.lower() for h in config_list(config, 'allow_hosts'))
    result = []
    for old, new in edit_pairs(tool_name, tool_input, path):
        result += introduced(old, new, allow_hosts)
    return result


def reason(tool_name, found):
    lines = '\n'.join(f'  - {kind}: {line[:160]}' for kind, line in found[:5])
    text = (
        'Правка подключает ресурс со стороннего сервера:\n' + lines + '\n\n'
        'Ничего не грузится с чужих хостов: ни шрифты (Google Fonts), ни стили, ни скрипты (CDN), '
        'ни картинки, ни медиа. Каждый такой запрос сообщает чужому серверу IP, браузер и время '
        'входа пользователя и домен системы.\n'
        'Что делать: поставь пакет через пакетный менеджер и отдавай со своего сервера или из бандла: '
        'шрифт — @fontsource/* через npm (в Yii2 — npm-asset/fontsource--* через composer), '
        'библиотеку — npm i или composer require. Если нужной версии нет в реестре — '
        'npm i <адрес архива .tgz>. Файл, скачанный curl или скопированный руками, не годится. '
        'Можно обойтись системным шрифтом. '
        'Обходить проверку через Bash или другой инструмент нельзя. Если подключение нужно '
        'по договорённости, спроси пользователя: исключение вносит он сам в '
        '.claude/third-party-guard.json (allow_hosts).'
    )
    if tool_name == 'Bash':
        text += ('\nЕсли команда убирает старое подключение, сделай это через Edit: хук пропускает '
                 'удаление и смотрит только добавленные строки.')
    return text


CONFIG_REASON = (
    'Действие меняет .claude/third-party-guard.json — файл исключений хуков third_party_guard и '
    'package_manager_guard (allow_hosts, ignore_paths, allow_vendored_paths): исключения вносит '
    'человек, а не агент. Не меняй этот файл ни этим, ни другим инструментом: если исключение нужно, '
    'скажи пользователю, какую строку добавить, — он внесёт её сам.'
)


def decide(tool_name, tool_input, cwd):
    found = check(tool_name, tool_input, cwd)
    if found:
        return 'deny', reason(tool_name, found)
    if writes_config(tool_name, tool_input, cwd):
        return 'deny', CONFIG_REASON
    return None


def main():
    run_hook(HOOK_NAME, decide, SWITCHES)


if __name__ == '__main__':
    main()
