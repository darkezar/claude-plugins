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

Модуль общий с package_manager_guard: корень проекта, конфиг, чтение файлов, каркас хука,
таблица опций команд и их разбор.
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
    # Service worker: importScripts('/local.js', 'https://…') — чужим может быть любой аргумент.
    ('importScripts()', re.compile(r'''importScripts\([^)]{0,500}?''' + _QUOTED_URL)),
    ('new Image()/new Audio()', re.compile(r'new\s{1,40}(?:Image|Audio)\(' + _WS + _URL, re.I)),
]

# Статический ES-модуль: import … from 'https://…', export … from 'https://…', import 'https://…'.
# Ищем от from назад, а не от import вперёд: список имён между ними бывает любой длины.
# Импорт — если ближайшее слово import/export левее from стоит после последней кавычки, «;» и «/»:
# так from внутри строки или комментария (// … from "https://…") не принимается за импорт.
ES_IMPORT = 'ES-импорт с чужого адреса'
ES_FROM = re.compile(r'(?<![\w$.])from' + _WS + _QUOTED_URL)
ES_BARE = re.compile(r'(?<![\w$.])(?:import|export)' + _WS + _QUOTED_URL)
ES_KEYWORD = re.compile(r'(?<![\w$.])(?:import|export)(?![\w$])')
ES_BLOCKER = re.compile(r'''[;"'`/]''')

# Запись Bash в файл вёрстки, стилей или скриптов: >, >>, >|, 1>, &>, &>>, tee, sed/perl -i,
# heredoc в интерпретатор. 2> (stderr) и >&2 (дубль дескриптора) — не запись в файл.
_PATH = r'''[^\s"'`<>|;&()]{1,1000}'''
BASH_REDIRECT = re.compile(r'''(?<![0-9&>])(?:&>>?|1?>>?\|?)[ \t]*["']?(''' + _PATH + ')')
BASH_WORD = re.compile(_PATH)
BASH_SEGMENT = re.compile(r'[^|;&]+')
INPLACE_EDITOR = re.compile(r'\b(?:sed|perl)\b')
INPLACE_FLAG = re.compile(r'(?:^|\s)(?:-[^\s-]{0,20}i|--in-place)')
INTERPRETER_HEREDOC = re.compile(r'\b(?:python3?|node|php|ruby|perl)\b[^|;&<]{0,2000}<<')

# Файл исключений в Bash: с его именем допустимы только читающие и нейтральные команды, без
# записи в файл (кроме /dev/null); операторы ;, &&, ||, | между ними — любые.
CONFIG_NAME = 'third-party-guard.json'
READERS = {'cat', 'less', 'head', 'tail', 'jq', 'grep', 'rg', 'wc', 'ls', 'stat', 'file', 'diff',
           'sort', 'uniq', 'tr', 'cut', 'sed', 'find', 'python', 'python3', 'git'}
NEUTRAL_COMMANDS = {'echo', 'printf', 'true', 'false', 'test', '[', '[[', ':', 'cd', 'pushd', 'popd', 'pwd'}
GIT_READERS = {'grep', 'ls-files', 'check-ignore', 'diff', 'log', 'show', 'blame', 'status'}
# Опции читающих команд, которые пишут в файл или запускают команду.
READER_WRITE_OPTIONS = {
    'less': ('-o', '-O', '--log-file', '--LOG-FILE', '+'), 'rg': ('--pre',), 'file': ('-C', '--compile'),
}
SORT_WRITE_OPTIONS = {'-o', '--output', '--compress-program'}
FIND_ACTIONS = ('-exec', '-execdir', '-ok', '-okdir', '-delete', '-fls', '-fprint')  # -fprint0, -fprintf тоже
ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
COPIERS = {'mv', 'cp', 'rsync', 'ln', 'install'}
INPLACE_EDITORS = {'sed', 'perl'}
TAR_NAMES = {'tar', 'bsdtar', 'gtar'}
GIT_RESTORERS = {'checkout', 'restore', 'apply', 'stash', 'reset'}
UNKNOWN_NAME = set('*?[{$`')  # имя в .claude по маске или из подстановки: может оказаться файлом исключений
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


# ---------- опции команд (общие для обоих хуков) ----------

# Опции со значением: команда -> (буквы коротких, длинные через пробел). У каждой команды свои:
# -f у rsync — фильтр, у cp — флаг. Значение опции — не операнд: rsync --exclude .claude ./ x:/
# ничего не пишет в .claude.
_VALUE_OPTIONS = {
    'curl': ('AbcCdDeEFHKmoPQrtTuUwxXyYz', '''
        --output --output-dir --url --header --data --data-raw --data-binary --data-urlencode --data-ascii
        --json --form --form-string --user --user-agent --referer --proxy --proxy-user --request --cookie
        --cookie-jar --config --max-time --connect-timeout --range --upload-file --write-out --cert --key
        --cacert --capath --retry --retry-delay --retry-max-time --resolve --connect-to --dump-header --trace
        --trace-ascii --stderr --limit-rate --max-filesize --interface --continue-at --time-cond
        --oauth2-bearer --variable'''),
    'wget': ('OPoaitTwUBeQlARDXI', '''
        --output-document --directory-prefix --output-file --append-output --input-file --tries --timeout
        --wait --waitretry --user-agent --base --execute --quota --level --accept --reject --domains
        --exclude-domains --exclude-directories --include-directories --header --user --password
        --http-user --http-password --referer --post-data --post-file --body-data --body-file --method
        --load-cookies --save-cookies --ca-certificate --certificate --private-key --limit-rate
        --dns-timeout --connect-timeout --read-timeout'''),
    'tar': ('fCTXbHKNVgFL', '''
        --file --directory --files-from --exclude-from --exclude --transform --xform --strip-components
        --use-compress-program --format --owner --group --mode --blocking-factor --newer --label
        --listed-incremental --warning --to-command'''),
    'unzip': ('dxP', ''),
    'cp': ('tS', '--target-directory --suffix --no-preserve --sparse'),
    'mv': ('tS', '--target-directory --suffix'),
    'ln': ('tS', '--target-directory --suffix'),
    'install': ('tSmog', '--target-directory --suffix --mode --owner --group --strip-program'),
    'rsync': ('efTBM', '''
        --rsh --filter --exclude --include --exclude-from --include-from --files-from --chmod --chown
        --temp-dir --compare-dest --copy-dest --link-dest --partial-dir --backup-dir --suffix --rsync-path
        --log-file --log-file-format --password-file --bwlimit --timeout --contimeout --max-size --min-size
        --max-delete --block-size --usermap --groupmap --out-format --remote-option --port --address
        --sockopts --modify-window --compress-level --compress-choice --checksum-choice --info --debug
        --iconv --skip-compress --outbuf --stop-after --stop-at --protocol'''),
    'npm': ('w', '--pack-destination --workspace --registry --tag'),
    'git': ('Cc', '--git-dir --work-tree --namespace --config-env'),
    'sed': ('efl', '--expression --file --line-length'),
    'sort': ('kStTo', '''--key --field-separator --buffer-size --temporary-directory --output
        --compress-program --files0-from --random-source --parallel --batch-size'''),
    'uniq': ('fsw', '--skip-fields --skip-chars --check-chars'),
    'json.tool': ('', '--indent'),
    'cat': ('', ''), 'head': ('nc', '--lines --bytes'), 'tail': ('nc', '--lines --bytes'),
    'command': ('', ''), 'builtin': ('', ''), 'nohup': ('', ''), 'exec': ('a', ''),
    'time': ('fo', '--format --output'), 'env': ('uCS', '--unset --chdir --split-string'),
    'nice': ('n', '--adjustment'),
    'sudo': ('ugCDhprtUT', '''--user --group --close-from --chdir --host --prompt --role --type --other-user
        --command-timeout'''),
    'doas': ('uC', ''), 'timeout': ('sk', '--signal --kill-after'),
    'xargs': ('adEILnPs', '--arg-file --delimiter --max-args --max-procs --max-chars --process-slot-var'),
    'stdbuf': ('ioe', '--input --output --error'),
}
VALUE_OPTIONS = {name: (short, frozenset(long.split())) for name, (short, long) in _VALUE_OPTIONS.items()}
TAR_EXTRACT = {'-x', '--extract', '--get'}
UNZIP_LISTING = {'-l', '-t', '-v', '-Z', '-z'}


def parse_options(args, short_value='', long_value=(), stop_at_positional=False):
    """Опции [(имя, значение)], позиционные аргументы и индекс, где разбор остановился.

    args[0] — имя команды. short_value — буквы коротких опций со значением (-oX, -o X,
    -sSLo X), long_value — длинные опции со значением (--opt X, --opt=X).
    """
    options, positional, i = [], [], 1
    while i < len(args):
        arg = args[i]
        if arg == '--':
            i += 1
            if not stop_at_positional:
                positional += args[i:]
                i = len(args)
            break
        if arg.startswith('--'):
            name, eq, value = arg.partition('=')
            if not eq and name in long_value:
                value = args[i + 1] if i + 1 < len(args) else ''
                i += 1
            options.append((name, value if eq or name in long_value else None))
        elif arg.startswith('-') and len(arg) > 1:
            for k in range(1, len(arg)):
                if arg[k] in short_value:
                    value = arg[k + 1:]
                    if not value and i + 1 < len(args):
                        value = args[i + 1]
                        i += 1
                    options.append(('-' + arg[k], value))
                    break
                options.append(('-' + arg[k], None))
        elif stop_at_positional:
            break
        else:
            positional.append(arg)
        i += 1
    return options, positional, i


def option_values(options, *names):
    return [value for name, value in options if name in names and value is not None]


def last_value(options, default, *names):
    return (option_values(options, *names) or [default])[-1]


def command_options(name, args):
    """parse_options по таблице VALUE_OPTIONS; args[0] — имя команды."""
    return parse_options(args, *VALUE_OPTIONS.get(name, ('', ())))


def tar_extract(args):
    """(архив или None для stdin, каталог) для распаковки tar; None, если это не распаковка."""
    rest, options = list(args[1:]), []
    short, long = VALUE_OPTIONS['tar']
    if rest and re.fullmatch(r'[A-Za-z]+', rest[0]):  # старый стиль: tar xzf архив
        for letter in rest.pop(0):
            value = rest.pop(0) if letter in short and rest else None
            options.append(('-' + letter, value))
    options += parse_options([args[0]] + rest, short, long)[0]
    if not TAR_EXTRACT & {name for name, _ in options}:
        return None
    return last_value(options, None, '-f', '--file'), last_value(options, '.', '-C', '--directory')


def unzip_extract(args):
    options, positional, _ = command_options('unzip', args)
    if UNZIP_LISTING & {name for name, _ in options} or not positional:
        return None
    return positional[0], last_value(options, '.', '-d')


def git_subcommand(args):
    """(глобальные опции git, подкоманда с аргументами): git -C dir -c k=v checkout … -> checkout …"""
    options, _, index = parse_options(args, *VALUE_OPTIONS['git'], stop_at_positional=True)
    return options, args[index:]


# ---------- проверка подключений ----------

def host_of(url):
    return re.sub(r'^(?:https?:)?//', '', url).split('/')[0].split('?')[0].split(':')[0].lower()


def es_imports(text):
    """Адреса статических ES-импортов: (адрес, позиция). Линейно: позиции ключевых слов и
    «преград» собраны заранее, для каждого from нужны два бинарных поиска."""
    keywords = [match.end() for match in ES_KEYWORD.finditer(text)]
    blockers = [match.start() for match in ES_BLOCKER.finditer(text)]
    for match in ES_FROM.finditer(text):
        keyword = bisect.bisect_right(keywords, match.start()) - 1
        blocker = bisect.bisect_left(blockers, match.start()) - 1
        if keyword >= 0 and (blocker < 0 or blockers[blocker] < keywords[keyword]):
            yield match.group(1), match.start()
    for match in ES_BARE.finditer(text):
        yield match.group(1), match.start()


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
    for url, position in es_imports(text):
        add(ES_IMPORT, url, position)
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
    """Простые команды: (слова без перенаправлений, файлы, куда пишут перенаправления).

    > /dev/null, 2>&1 и >&2 — не запись в файл.
    """
    commands, words, targets = [], [], []
    tokens = shell_words(command)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        following = tokens[i + 1] if i + 1 < len(tokens) else ''
        if token in COMMAND_SEPARATORS:
            if words or targets:
                commands.append((words, targets))
            words, targets = [], []
        elif token in FILE_REDIRECTS:
            if not (token == '>&' and (following.isdigit() or following == '-')) and following != '/dev/null':
                targets.append(following)
            i += 1
        elif token in ('<', '<<', '<<<', '<&'):
            i += 1
        else:
            words.append(token)
        i += 1
    if words or targets:
        commands.append((words, targets))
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


def skip_delimited(script, start, delimiter):
    """Индекс после закрывающего delimiter (с учётом \\-экранирования), начиная со start."""
    i = start
    while i < len(script) and script[i] != delimiter:
        i += 2 if script[i] == '\\' else 1
    return i + 1


def sed_script_writes(script):
    """В скрипте sed есть запись в файл или запуск команды: w, W, e или флаг w/e у s///."""
    i, size = 0, len(script)
    while i < size:
        char = script[i]
        if char == '/' or (char == '\\' and i + 1 < size):  # адрес /re/ или \%re%
            i = skip_delimited(script, i + 1, '/') if char == '/' else skip_delimited(script, i + 2, script[i + 1])
        elif char in 'wWe':
            return True
        elif char in 'sy' and i + 1 < size:
            delimiter = script[i + 1]
            i = skip_delimited(script, skip_delimited(script, i + 2, delimiter), delimiter)
            while i < size and script[i] not in ';\n}':
                if char == 's' and script[i] in 'we':
                    return True
                i += 1
        elif char in 'aic':  # текст до конца строки
            newline = script.find('\n', i)
            i = size if newline < 0 else newline + 1
        elif char in 'rRbtTv:':  # имя файла или метка
            while i < size and script[i] not in ';\n':
                i += 1
        else:
            i += 1
    return False


def sed_reads_only(args):
    options, positional, _ = command_options('sed', ['sed'] + args)
    names = {name for name, _ in options}
    if names & {'-i', '--in-place'}:
        return False
    if '--sandbox' in names:
        return True  # sed сам запрещает w, e и r
    if names & {'-f', '--file'}:
        return False  # скрипт из файла не видно
    scripts = option_values(options, '-e', '--expression') or positional[:1]
    return not any(sed_script_writes(script) for script in scripts)


def reads_only(words):
    """Команда только читает: из списка читающих и без опций, которые пишут или запускают код.

    Обёртки и присваивания перед командой (sudo, env, LESSOPEN=…) чтением не считаются.
    """
    name, args = command_name(words)
    if not words or os.path.basename(words[0]) != name:
        return False
    if name in NEUTRAL_COMMANDS:
        return True
    if name not in READERS:
        return False
    if name == 'git':
        options, sub = git_subcommand(['git'] + args)
        if not sub or sub[0] not in GIT_READERS or {'-c', '--config-env'} & {o for o, _ in options}:
            return False  # git -c core.pager=… запускает команду
        if sub[0] == 'grep' and any(a.startswith('--open-files-in-pager')
                                    or (a[:1] == '-' and a[:2] != '--' and 'O' in a) for a in sub[1:]):
            return False  # git grep -O<команда>
        return not any(a.startswith('--output') for a in sub[1:])
    if name == 'sed':
        return sed_reads_only(args)
    if name == 'find':
        return not any(a.startswith(FIND_ACTIONS) for a in args)
    if name in ('python', 'python3'):  # только python3 -m json.tool [файл]
        return args[:2] == ['-m', 'json.tool'] and len(command_options('json.tool', args[1:])[1]) <= 1
    if name == 'uniq' and len(command_options('uniq', ['uniq'] + args)[1]) > 1:
        return False  # uniq вход выход
    if name == 'sort' and {o for o, _ in command_options('sort', ['sort'] + args)[0]} & SORT_WRITE_OPTIONS:
        return False  # sort -o файл, sort -uo файл, --compress-program
    if name == 'less' and any(a[:1] == '-' and a[:2] != '--' and ('o' in a or 'O' in a) for a in args):
        return False  # less -o/-O файл: журнал в файл
    return not any(a.startswith(READER_WRITE_OPTIONS.get(name, ())) for a in args)


def is_claude_dir(word):
    """Каталог .claude (в любом регистре) сам по себе: .claude, ./.claude/, x/.claude, .claude/."""
    return os.path.basename(os.path.normpath(word)).lower() == '.claude'


def inside_claude_dir(word):
    return '.claude' in os.path.normpath(word).lower().split('/')


def is_relative(word):
    return not word.startswith(('/', '~'))


def enters_claude_dir(target, in_claude):
    """Остаётся ли команда в .claude после cd target."""
    if inside_claude_dir(target):
        return True
    normal = os.path.normpath(target)
    return in_claude and is_relative(target) and '$' not in target and normal.split('/')[0] != '..'


def rewrites_claude_dir(name, args, targets, in_claude):
    """Простая команда может записать в .claude (in_claude — после cd .claude): запись по маске
    или из подстановки в .claude, копия каталога .claude или в него, распаковка, git checkout."""
    def inside(path):  # путь внутри .claude: явно или относительный после cd .claude
        return inside_claude_dir(path) or (in_claude and is_relative(path))

    written = list(targets)
    if name == 'tee':
        written += command_options('tee', ['tee'] + args)[1]
    if name in INPLACE_EDITORS and any(a == '--in-place' or (a[:1] == '-' and a[:2] != '--' and 'i' in a)
                                       for a in args):
        written += [a for a in args if not a.startswith('-')]
    if any(inside(path) and (in_claude or UNKNOWN_NAME & set(path)) for path in written):
        return True
    if name in COPIERS:
        options, operands, _ = command_options(name, [name] + args)
        destinations = option_values(options, '-t', '--target-directory') or operands[-1:]
        if any(is_claude_dir(a) for a in operands + destinations):
            return True  # mv .claude x, cp -r x/.claude ., rsync x/ .claude/
        if any(inside(d) and (in_claude or UNKNOWN_NAME & set(d)) for d in destinations):
            return True  # cp x .claude/$(…), cp x .claude/t*.json
    if name in TAR_NAMES or name == 'unzip':
        parts = unzip_extract([name] + args) if name == 'unzip' else tar_extract([name] + args)
        return bool(parts) and inside(parts[1])
    if name == 'git':
        options, sub = git_subcommand(['git'] + args)
        return bool(sub) and sub[0] in GIT_RESTORERS and (
            in_claude or any(inside_claude_dir(d) for d in option_values(options, '-C'))
            or any(inside_claude_dir(a) for a in sub[1:]))
    return False


def writes_config_from_bash(command):
    """Bash-команда, которая может изменить файл исключений или подменить каталог .claude."""
    lowered = command.lower()
    if CONFIG_NAME not in lowered and '.claude' not in lowered:
        return False
    commands = simple_commands(command)
    if CONFIG_NAME in lowered and not all(reads_only(words) and not targets for words, targets in commands):
        return True
    in_claude, previous, stack = False, False, []
    for words, targets in commands:
        name, args = command_name(words)
        if rewrites_claude_dir(name, args, targets, in_claude):
            return True
        if name in ('cd', 'pushd'):
            operands = [a for a in args if a == '-' or not a.startswith('-')]
            target = operands[0] if operands else '~'
            if name == 'pushd':
                stack.append(in_claude)
            previous, in_claude = in_claude, previous if target == '-' else enters_claude_dir(target, in_claude)
        elif name == 'popd':
            previous, in_claude = in_claude, stack.pop() if stack else False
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


def bash_checked_hosts(targets, cwd):
    """Проверяются ли цели записи Bash и какие хосты разрешены для всех проверяемых целей.

    Конфиг ищется от каждой цели, как для Write; цели в tests/, node_modules и ignore_paths не
    проверяются. Корень и конфиг запоминаются: на тысячах целей хук не ходит по диску заново.
    """
    roots, configs, results = {}, {}, {}
    hosts, checked = None, False
    for target in targets:
        if target not in results:
            path = os.path.abspath(os.path.join(cwd, os.path.expanduser(target)))
            directory = os.path.dirname(path)
            if directory not in roots:
                roots[directory] = project_root(directory, cwd)
            root = roots[directory]
            if root not in configs:
                configs[root] = read_config(root)
            config = configs[root]
            results[target] = is_checked_file(path, root, config_list(config, 'ignore_paths')) and \
                frozenset(h.lower() for h in config_list(config, 'allow_hosts'))
        target_hosts = results[target]
        if target_hosts is False:
            continue
        checked = True
        hosts = target_hosts if hosts is None else hosts & target_hosts
    return checked, set(hosts or ())


def check(tool_name, tool_input, cwd):
    """Находки, которые принесёт вызов инструмента; пустой список — пропустить."""
    if tool_name == 'Bash':
        command = text_of(tool_input.get('command'))
        checked, hosts = bash_checked_hosts(bash_web_targets(command), cwd)
        return findings(command, hosts) if checked else []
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
    '.claude/third-party-guard.json — файл исключений хуков third_party_guard и '
    'package_manager_guard (allow_hosts, ignore_paths, allow_vendored_paths): исключения вносит '
    'человек, а не агент. Не меняй этот файл ни этим, ни другим инструментом: если исключение нужно, '
    'скажи пользователю, какую строку добавить, — он внесёт её сам.'
)
BASH_CONFIG_HINT = (
    '\nС именем этого файла в команде проходит только чтение (cat, jq, grep, sed -n, git diff/log/show '
    'и т. п.) без записи в файл; если имя попало в текст (сообщение коммита, описание PR), перефразируй.'
)


def config_reason(tool_name):
    if tool_name == 'Bash':
        return 'Команда может изменить ' + CONFIG_REASON + BASH_CONFIG_HINT
    return 'Действие меняет ' + CONFIG_REASON


def decide(tool_name, tool_input, cwd):
    found = check(tool_name, tool_input, cwd)
    if found:
        return 'deny', reason(tool_name, found)
    if writes_config(tool_name, tool_input, cwd):
        return 'deny', config_reason(tool_name)
    return None


def main():
    run_hook(HOOK_NAME, decide, SWITCHES)


if __name__ == '__main__':
    main()
