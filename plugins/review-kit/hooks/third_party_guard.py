#!/usr/bin/env python3
"""Не даёт агенту подключить к страницам ресурсы со сторонних серверов.

Шрифт с Google Fonts, скрипт или стиль с CDN, картинка или iframe с чужого хоста — каждый
такой запрос сообщает чужому серверу IP, браузер и время входа пользователя и домен
системы. Ресурс ставят пакетом через npm/composer и отдают со своего сервера или из бандла.

Хук — страховка от небрежности агента, а не граница защиты: он ищет известные способы
подключения регулярными выражениями и не видит всего (адрес из переменной, код, который
сам пишет файл, правка программой вне Claude Code). Основной контроль — ревью и CI проекта.

Хук сравнивает файл до и после правки и отклоняет подключения, которых до правки не было
(сравниваются вид подключения и адрес; закомментированное подключение не считается
действующим). Edit и MultiEdit применяются к текущему файлу; если old_string в файле не
нашёлся или файла нет, сравниваются old_string и new_string. Edit, который убирает старое
подключение, проходит, а Write поверх файла не спотыкается о то, что в нём уже было.
Bash проверяется, когда команда пишет в файл вёрстки, стилей или скриптов. Если содержимое
не видно (cp из чужого места, curl -o, dd, patch без файла), хук спрашивает человека.

Исключения проекта — `.claude/third-party-guard.json`:
  {"allow_hosts": ["pay.example.com", "*.example.net"], "ignore_paths": ["legacy/selenium/**"]}
allow_hosts — имя хоста; схема, порт и путь в записи отбрасываются, регистр не важен.
«*.example.net» и «.example.net» разрешают поддомены, но не сам example.net. Адрес с
userinfo (https://pay.example.com:x@evil.example.net/) не разрешается никогда.
ignore_paths — шаблоны fnmatch относительно корня проекта или абсолютные.
Корень проекта и файл ищутся одним проходом вверх от правимого файла (для Bash — от каждого
файла, в который пишет команда): первый каталог, где есть этот файл или .git, и есть корень.
Конфиг выше корня git не действует; если не нашлось ни того ни другого, корень —
CLAUDE_PROJECT_DIR или рабочий каталог. Исключения вносит человек, а не агент: правку этого
файла (Write, Edit, MultiEdit и любую Bash-команду с его именем, кроме чтения) хук отклоняет,
как и запись THIRD_PARTY_GUARD/PACKAGE_MANAGER_GUARD в .claude/settings*.json.

Модуль общий с package_manager_guard: корень проекта, конфиг, чтение файлов, каркас хука,
таблица опций команд и их разбор, разбор адресов.
Если проверка упала или вход не разобрался, хук не пропускает действие молча, а просит
человека проверить его.

Переменные окружения:
  THIRD_PARTY_GUARD=off   выключить проверку
"""
import bisect
import collections
import fnmatch
import glob
import json
import os
import re
import shlex
import sys
import urllib.parse

HOOK_NAME = 'third_party_guard'
SWITCHES = ('THIRD_PARTY_GUARD',)
CONFIG_PATH = os.path.join('.claude', 'third-party-guard.json')
MAX_READ = 5 * 1024 * 1024  # больше не читаем: хук должен уложиться в таймаут
# Больше этого текст не сканируем: на таком объёме проверка не укладывается в таймаут с запасом,
# поэтому решение отдаётся человеку (ask), а не пропускается молча.
MAX_SCAN = 1024 * 1024
MAX_FINDINGS = 5000  # столько подключений в одной правке не бывает; дальше — ask, а не перебор
MAX_COMMAND = 256 * 1024  # Bash без тел heredoc: shlex разбирает ~5 мкс на символ
MAX_COPY_FILES = 64  # файлов из маски или каталога, которые хук читает при копии; больше — ask

# Скрипты и стили: их скачивание и копирование в обход пакетного менеджера ведёт package_manager_guard.
ASSET_EXTENSIONS = ('.js', '.mjs', '.cjs', '.css', '.scss', '.sass', '.less')
WEB_EXTENSIONS = (
    '.html', '.htm', '.xhtml', '.shtml', '.php', '.phtml', '.twig', '.erb', '.ejs', '.hbs', '.njk',
    '.liquid', '.jinja', '.j2', '.pug', '.tpl', '.tmpl', '.cshtml', '.mdx', '.svg', '.webmanifest',
    '.css', '.scss', '.sass', '.less', '.styl',
    '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.cts', '.vue', '.svelte', '.astro',
)

# Файлы, которые браузер пользователя не получает или которые пишет не агент. vendor/ — только
# каталог composer (рядом composer.json или vendor/autoload.php, см. in_vendor_dir): public/vendor/
# и resources/views/vendor/ — опубликованные ассеты и шаблоны, их браузер получает.
IGNORED_PATHS = (
    '*/node_modules/*', '*.min.js', '*.min.css',
    '*/tests/*', '*/test/*', '*/__tests__/*', '*.test.*', '*.spec.*',
)

# Все повторы ограничены: на искусственном вводе (тысячи «import» или «<link» без конца)
# неограниченные повторы дают квадратичный перебор, и хук не укладывается в таймаут.
_WS = r'\s{0,40}'
_EQ = _WS + '=' + _WS
_URL = r'''\{?''' + _WS + r'''["'`]{0,2}((?:https?:)?//[^\s"'`)>}]+)'''
_QUOTED_URL = r'''["'`]((?:https?:)?//[^"'`\s]+)'''
# Vue: :src="'https://…'" и v-bind:src="…".
_BIND = r'(?::|v-bind:)?'
# Внутри тега нет «<»: так поиск атрибута не уходит дальше следующего тега.
_TAG_BODY = r'[^<>]{0,4000}'
# Значение атрибута целиком: в кавычках или до пробела.
_VALUE = r'''("[^"]{0,4000}"|'[^']{0,4000}'|[^\s>]{1,4000})'''
# <link>, который ничего не загружает: ссылка на страницу, а не ресурс.
NAVIGATION_RELS = {'canonical', 'alternate', 'author', 'license', 'me', 'next', 'prev', 'search',
                   'help', 'bookmark', 'external', 'nofollow', 'noopener', 'noreferrer', 'tag'}
LINK_TAG = re.compile(r'<link\b' + _TAG_BODY + '>', re.I)
LINK_HREF = re.compile(r'\s' + _BIND + 'href' + _EQ + _URL, re.I)
LINK_REL = re.compile(r'''\srel''' + _EQ + r'''\{?\s{0,40}["'`]?([^"'`}>]+)''', re.I)
# Тело import map — до следующего «<» (JSON внутри его не содержит) и не длиннее 50 000 знаков.
IMPORT_MAP = re.compile(
    r'''<script\b[^<>]{0,4000}?\stype''' + _EQ + r'''["']?importmap\b''' + _TAG_BODY + r'''>([^<]{0,50000})''',
    re.I)
ANY_URL = re.compile(r'''(?:https?:)?//[^\s"'`)>},]+''')
# Шаблоны: (вид, регулярка, в группе 1 несколько адресов). Уровень — deny.
PATTERNS = [
    # Только в контексте загрузки: после кавычки, «(» или «=». Упоминание в комментарии, CSP
    # (font-src https://fonts.gstatic.com) или документации — не подключение.
    ('Google Fonts', re.compile(
        r'''(?:[=(]''' + _WS + r'''["'`]?|["'`])((?:https?:)?//fonts\.(?:googleapis|gstatic)\.com[^\s"'`)>]*)''', re.I), False),
    ('@import стилей', re.compile(r'@import\s{1,40}(?:url\(' + _WS + ')?' + _URL, re.I), False),
    ('<script>', re.compile(r'<script\b' + _TAG_BODY + r'\s' + _BIND + r'(?:src|(?:xlink:)?href)' + _EQ + _URL,
                            re.I), False),
    # src= у любого тега (у <a> его нет: src всегда что-то загружает), в том числе на своей строке
    # многострочного тега, data-src ленивой загрузки, :src/v-bind:src во Vue и script(src=…) в Pug.
    ('атрибут src', re.compile(r'(?:^|[\s(,])' + _BIND + r'(?:data-)?src' + _EQ + _URL, re.I | re.M), False),
    ('картинка, фрейм или медиа', re.compile(
        r'<(?:img|iframe|video|audio|source|embed|object|track|input)\b' + _TAG_BODY
        + r'\s' + _BIND + r'(?:data|poster)' + _EQ + _URL, re.I), False),
    # srcset, imagesrcset у <link rel=preload>, data-srcset: чужим может быть любой кандидат.
    ('srcset', re.compile(r'(?:^|\s)' + _BIND + r'(?:data-)?(?:image)?srcset' + _EQ + _VALUE, re.I | re.M), True),
    # SVG: <image href>, <use href="https://…#id">, <feImage>, xlink:href.
    ('SVG <image>/<use>', re.compile(
        r'<(?:image|use|feImage)\b' + _TAG_BODY + r'\s' + _BIND + r'(?:xlink:)?href' + _EQ + _URL, re.I), False),
    # CSS регистронезависим: URL(…) и Url(…) тоже загрузка. new URL(…) в коде — нет.
    ('url() в стилях', re.compile(r'(?:^|[^A-Za-z0-9_$.])(?<!new\s)url\(' + _WS + _URL, re.I | re.M), False),
    ('image-set() в стилях', re.compile(r'image-set\(([^)]{0,4000})', re.I), True),
    ('registerCssFile/registerJsFile', re.compile(r'register(?:Css|Js)File\(' + _WS + _URL, re.I), False),
    ('адрес стиля или скрипта в массиве ассетов', re.compile(
        r'''^[ \t]*["']((?:https?:)?//[^"'\n]+\.(?:css|js)(?:\?[^"'\n]*)?)["'][ \t]*,?[ \t]*$''', re.I | re.M), False),
    ('src из кода', re.compile(r'\.src' + _EQ + _URL, re.I), False),
    # { src: 'https://…' } в конфиге head/загрузчика и "src" в иконках webmanifest.
    ('src в объекте', re.compile(r'''(?:^|[\s{,(\[])["']?src["']?''' + _WS + ':' + _WS + _QUOTED_URL, re.M), False),
    # Только src (и data у <object>): href из кода — обычно ссылка, стили ловятся через <link>.
    ('setAttribute() с чужим адресом', re.compile(
        r'''setAttribute\(''' + _WS + r'''["'`](?:src|data)["'`]''' + _WS + ',' + _WS + _QUOTED_URL, re.I), False),
    # import(/* webpackIgnore: true */ 'https://…') — комментарии перед адресом пропускаем.
    ('import() с чужого адреса', re.compile(
        r'import\(' + _WS + r'(?:/\*[\s\S]{0,500}?\*/' + _WS + '){0,3}' + _URL, re.I), False),
    # Service worker: importScripts('/local.js', 'https://…') — чужим может быть любой аргумент.
    ('importScripts()', re.compile(r'''importScripts\([^)]{0,500}?''' + _QUOTED_URL), False),
    ('new Image()/new Audio()', re.compile(r'new\s{1,40}(?:Image|Audio)\(' + _WS + _URL, re.I), False),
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

# Адрес, собранный из частей: 'https://' + 'cdn…', '//' + host. Неуверенный признак — ask.
CONCAT_URL = re.compile(r'''(["'`])((?:https?:)?//[^"'`/\s]{0,200})\1\s{0,40}\+''', re.I)
# Перед литералом — ссылка или переход, а не загрузка ресурса.
CONCAT_NAVIGATION = re.compile(
    r'''(?:new\s+URL\(|\bhref\s*[=:]\s*["'`{]?|\blocation(?:\.href)?\s*=|\b(?:open|assign|replace)\()\s*$''',
    re.I)
# Начало комментария: <!--, /*, // (не «://» и не «'//cdn…» в строке или атрибуте).
COMMENT_START = re.compile(r'''<!--|/\*|(?<![:\w"'`=(\\/*])//''')
HOSTNAME = re.compile(r'^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*|[0-9a-f:.]+)$')

# Запись Bash в файл вёрстки, стилей или скриптов: >, >>, >|, 1>, &>, &>>, tee, sed/perl -i,
# heredoc в интерпретатор. 2> (stderr) и >&2 (дубль дескриптора) — не запись в файл.
_PATH = r'''[^\s"'`<>|;&()]{1,1000}'''
BASH_REDIRECT = re.compile(r'''(?<![0-9&>])(?:&>>?|1?>>?\|?)[ \t]*["']?(''' + _PATH + ')')
BASH_WORD = re.compile(_PATH)
# Экранирование в тексте команды: src=\"https:\/\/…\" — тот же адрес.
BASH_ESCAPE = re.compile(r'''\\(["'/`])''')
INPLACE_FLAG = re.compile(r'(?:^|\s)(?:-[^\s-]{0,20}i|--in-place)')
# Код интерпретатора, похоже, пишет в файл: содержимое он может собрать сам — тогда ask.
WRITE_HINT = re.compile(r'''write|['"][wa]\+?b?['"]|>|\b(?:rename|copy|move|dump|save|append)''', re.I)
INTERPRETERS = {'python', 'python3', 'node', 'php', 'ruby', 'perl', 'deno', 'bun'}
EVAL_FLAG = re.compile(r'^(?:-[A-Za-z]{0,5}[ceEr]|--eval|--print|-p)$')
INTERPRETER_HEREDOC = re.compile(r'\b(?:python3?|node|php|ruby|perl)\b[^|;&<]{0,2000}<<')
# Начало heredoc; конец ищется отдельно, по строкам (см. strip_heredocs).
HEREDOC_START = re.compile(r'''<<-?[ \t]*(['"]?)(\w+)\1''')
HEREDOC_END = re.compile(r'^[ \t]*(\w+)[ \t]*$', re.M)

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


# Переключатели хуков в настройках Claude Code: агент не выключает проверку сам.
GUARD_SWITCH = re.compile(
    r'''\b(THIRD_PARTY_GUARD|PACKAGE_MANAGER_GUARD)\b["']?\s{0,40}[:=]?\s{0,40}["']?([^"'\s,}]{0,100})''', re.I)
# Выключение всех хуков и самого review-kit в настройках: disableAllHooks: true и
# enabledPlugins["review-kit@<каталог>"]: false. Значение — следующее слово; нет его — не поняли.
PLUGIN_NAME = 'review-kit'
DISABLE_ALL_HOOKS = re.compile(r'''["']?disableAllHooks["']?\s{0,40}(?::\s{0,40}(\w{0,20}))?''', re.I)
PLUGIN_SETTING = re.compile(r'''["'](review-kit@[^"'\s]{0,200})["']\s{0,40}(?::\s{0,40}(\w{0,20}))?''', re.I)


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


def readable(path):
    """Обычный файл, который можно прочитать: иначе read_text вернёт '' и проверка ничего не увидит."""
    try:
        real = os.path.realpath(path)
        return os.path.isfile(real) and os.access(real, os.R_OK)
    except (OSError, ValueError):
        return False


def within(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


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
    """Исключения проекта из .claude/third-party-guard.json; их же читает package_manager_guard.

    BOM в начале файла (так сохраняют некоторые редакторы) не делает конфиг битым.
    """
    try:
        data = json.loads(read_text(os.path.join(root, CONFIG_PATH)).lstrip('﻿') or '{}')
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def config_list(data, key):
    """Список строк из конфига; всё, что не список строк, — пусто (не «разрешить всё»)."""
    value = data.get(key) if isinstance(data, dict) else None
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def in_vendor_dir(path, root):
    """Путь внутри каталога пакетного менеджера: node_modules или vendor рядом с composer.json.

    Смотрим только на часть пути внутри проекта. public/vendor/ без composer.json рядом — это
    ручная копия или опубликованные ассеты, а не каталог composer.
    """
    if not within(path, root):
        return False
    parts = os.path.relpath(path, root).split(os.sep)
    for index, part in enumerate(parts):
        if part == 'node_modules':
            return True
        if part == 'vendor':
            parent = os.path.join(root, *parts[:index])
            if os.path.isfile(os.path.join(parent, 'composer.json')) \
                    or os.path.isfile(os.path.join(parent, 'vendor', 'autoload.php')):
                return True
    return False


def url_host(url):
    """Имя хоста адреса в нижнем регистре; None — в адресе есть userinfo или хост не разобрался.

    Схема необязательна (cdn.example.com/x.js, //cdn.example.com). «\\» браузер читает как «/»,
    поэтому https://evil.example.net\\@pay.example.com — это хост evil.example.net.
    """
    text = url.strip().replace('\\', '/')
    text = re.sub(r'^[a-z][\w+.-]*:(?=//)', '', text, flags=re.I)
    if not text.startswith('//'):
        text = '//' + text
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname
    except ValueError:
        return None
    if '@' in parts.netloc or not host:
        return None
    host = host.rstrip('.')
    return host if HOSTNAME.match(host) else None


def strip_heredocs(command):
    """Команда без тел heredoc: остаётся строка с <<МЕТКА, тело и строка с меткой убираются.

    Концы ищутся по заранее собранным строкам-меткам: без регулярки с [\\s\\S]*? на каждое <<,
    которая на тысячах незакрытых heredoc перебирает команду квадратично.
    """
    ends = {}
    for match in HEREDOC_END.finditer(command):
        ends.setdefault(match.group(1), []).append(match.start())
    parts, position = [], 0
    for start in HEREDOC_START.finditer(command):
        if start.start() < position:
            continue  # << внутри уже убранного тела
        newline = command.find('\n', start.end())
        candidates = ends.get(start.group(2), [])
        index = bisect.bisect_left(candidates, newline + 1) if newline >= 0 else len(candidates)
        if index == len(candidates):
            continue
        end = HEREDOC_END.match(command, candidates[index]).end()
        parts.append(command[position:newline])
        position = end
    parts.append(command[position:])
    return ''.join(parts)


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


def applied_edit(tool_name, tool_input, path):
    """(файл до, файл после) для Edit и MultiEdit; None — правку к файлу не применить.

    Замены идут по очереди, как их применяет Claude Code: replace_all — все вхождения, иначе
    первое. Нет файла, он больше MAX_SCAN или old_string не нашёлся — None: тогда сравниваются
    только old_string и new_string, как раньше.
    """
    if tool_name == 'Edit':
        edits = [tool_input]
    elif tool_name == 'MultiEdit':
        edits = tool_input.get('edits')
        if not isinstance(edits, list) or not all(isinstance(e, dict) for e in edits):
            return None
    else:
        return None
    try:
        real = os.path.realpath(path)
        if not os.path.isfile(real) or os.path.getsize(real) > MAX_SCAN:
            return None
    except OSError:
        return None
    before = after = read_text(real)
    for edit in edits:
        old, new = text_of(edit.get('old_string')), text_of(edit.get('new_string'))
        if not old or old not in after:
            return None
        after = after.replace(old, new) if edit.get('replace_all') is True else after.replace(old, new, 1)
    return before, after


def changed_texts(tool_name, tool_input, path):
    """Пары (было, стало): весь файл, если правку удалось применить, иначе как edit_pairs."""
    if tool_name == 'Write':
        return [(read_text(path), text_of(tool_input.get('content')))]
    whole = applied_edit(tool_name, tool_input, path)
    return [whole] if whole else list(edit_pairs(tool_name, tool_input, path))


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
    'patch': ('BdDFiopVYrz', '''--input --directory --output --prefix --suffix --basename-prefix
        --reject-file --ifdef --fuzz --strip --quoting-style --version-control'''),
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
URL_WITH_SCHEME = re.compile(r'^(?:https?|ftp)://', re.I)
# Адрес без схемы, как его понимают curl и wget: host.tld/путь.
HOST_AND_PATH = re.compile(r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?::\d+)?/', re.I)
ANY_SCHEME = r'^[a-z][\w+.-]*://'
# Цель копирования на другой машине: scheme://…, host:путь, user@host:путь.
REMOTE_TARGET = re.compile(ANY_SCHEME + r'|^(?:[^/\s@:]+@)?[^/\s:]+:', re.I)

RECURSIVE_FLAGS = {'-r', '-R', '-a', '--recursive', '--archive'}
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


def is_url(word):
    return bool(URL_WITH_SCHEME.match(word) or HOST_AND_PATH.match(word))


def url_basename(url):
    path = re.sub(r'^(?:[a-z][\w+.-]*://)?[^/]*', '', url, flags=re.I).split('?')[0].split('#')[0]
    return path.rstrip('/').rsplit('/', 1)[-1] or 'index.html'


def curl_outputs(args):
    """(файлы, куда пишет curl; пишет ли в stdout; адреса)."""
    options, positional, _ = parse_options(args, *VALUE_OPTIONS['curl'])
    urls = [p for p in positional if is_url(p)] + option_values(options, '--url')
    outputs = option_values(options, '-o', '--output')
    if any(name in ('-O', '--remote-name', '--remote-name-all') for name, _ in options):
        outputs += [url_basename(u) for u in urls]
    out_dir = last_value(options, '', '--output-dir')
    to_stdout = '-' in outputs or not outputs
    return [os.path.join(out_dir, o) for o in outputs if o != '-'], to_stdout, urls


def wget_outputs(args):
    """(файлы, куда пишет wget; пишет ли в stdout; адреса)."""
    options, positional, _ = parse_options(args, *VALUE_OPTIONS['wget'])
    urls = [p for p in positional if is_url(p)]
    document = last_value(options, None, '-O', '--output-document')
    if document == '-':
        return [], True, urls
    if document:
        return [document], False, urls
    prefix = last_value(options, '', '-P', '--directory-prefix')
    return [os.path.join(prefix, url_basename(u)) for u in urls], False, urls


def copy_parts(name, args):
    """(источники, назначение, рекурсивно ли, назначение — каталог ли) для cp/rsync/mv/install."""
    options, positional, _ = parse_options(args, *VALUE_OPTIONS[name])
    recursive = name in ('cp', 'rsync') and any(o in RECURSIVE_FLAGS for o, _ in options)
    target = last_value(options, None, '-t', '--target-directory') if name != 'rsync' else None
    if target is None and len(positional) >= 2:
        return positional[:-1], positional[-1], recursive, len(positional) > 2
    return positional, target, recursive, target is not None


# ---------- проверка подключений ----------

Finding = collections.namedtuple('Finding', 'kind url line commented level')


class TooLarge(Exception):
    """Вход больше пределов MAX_SCAN, MAX_FINDINGS или MAX_COMMAND: в таймаут хука его не проверить."""


def allow_entries(values):
    """Записи allow_hosts в виде для сравнения: 'host' — ровно хост, '.host' — его поддомены.

    Схема, порт, путь и регистр отбрасываются тем же разбором, что и у адресов.
    Нераспознанная запись ничего не разрешает.
    """
    entries = set()
    for value in values:
        value = value.strip().lower()
        suffix = value.startswith(('*.', '.'))
        host = url_host(value.lstrip('*.') if suffix else value)
        if host:
            entries.add('.' + host if suffix else host)
    return entries


def host_allowed(host, allow_hosts):
    if not host:
        return False
    return host in allow_hosts or any(e.startswith('.') and host.endswith(e) for e in allow_hosts)


def url_key(url):
    """Адрес для сравнения до и после: без схемы, хост в нижнем регистре."""
    rest = re.sub(r'^(?:https?:)?//', '', url.strip(), flags=re.I)
    host, slash, path = rest.partition('/')
    return host.lower() + slash + path


def comment_spans(text):
    """Отрезки комментариев <!-- -->, /* */ и // до конца строки; линейный проход."""
    spans, position, size = [], 0, len(text)
    while position < size:
        match = COMMENT_START.search(text, position)
        if not match:
            break
        closer = {'<!--': '-->', '/*': '*/'}.get(match.group(0), '\n')
        end = text.find(closer, match.end())
        end = size if end < 0 else end + (len(closer) if closer != '\n' else 0)
        spans.append((match.start(), end))
        position = max(end, match.end())
    return spans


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
    """Подключения со сторонних серверов в тексте: список Finding."""
    if len(text) > MAX_SCAN:
        raise TooLarge(len(text))
    lines = text.split('\n')
    starts = [0]
    for line in lines[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    spans = comment_spans(text)
    span_starts = [start for start, _ in spans]
    found = []

    def commented(position):
        index = bisect.bisect_right(span_starts, position) - 1
        return index >= 0 and position < spans[index][1]

    def line_at(position):
        """Строка находки; длинная — кусок вокруг адреса (копия всей строки на каждую находку квадратична)."""
        index = bisect.bisect_right(starts, position) - 1
        line = lines[index]
        if len(line) > 200:
            offset = position - starts[index]
            line = line[max(0, offset - 80):offset + 120]
        return line.strip()

    def add(kind, url, position, level='deny'):
        if len(found) >= MAX_FINDINGS:
            raise TooLarge(len(text))
        if not host_allowed(url_host(url), allow_hosts):
            found.append(Finding(kind, url_key(url), line_at(position), commented(position), level))

    for kind, pattern, several in PATTERNS:
        for match in pattern.finditer(text):
            if several:
                for url in ANY_URL.finditer(match.group(1)):
                    add(kind, url.group(0), match.start(1) + url.start())
            else:
                add(kind, match.group(1), match.start(1))
    for tag in LINK_TAG.finditer(text):
        href = LINK_HREF.search(tag.group(0))
        rel = LINK_REL.search(tag.group(0))
        if href and not (rel and set(rel.group(1).lower().split()) <= NAVIGATION_RELS):
            add('<link>', href.group(1), tag.start() + href.start(1))
    for block in IMPORT_MAP.finditer(text):
        for url in ANY_URL.finditer(block.group(1)):
            add('import map', url.group(0), block.start(1) + url.start())
    for url, position in es_imports(text):
        add(ES_IMPORT, url, position)
    for match in CONCAT_URL.finditer(text):
        window = max(0, match.start() - 200)
        window = text.rfind('\n', window, match.start()) + 1 or window
        if not CONCAT_NAVIGATION.search(text, window, match.start()):
            add('адрес собирается из частей', match.group(2), match.start(2), level='ask')
    return found


def introduced(old, new, allow_hosts=()):
    """Находки нового текста, которых не было в старом.

    Сравниваются вид, адрес и то, в комментарии ли находка, с учётом числа повторов: дубль
    существующего подключения — новое подключение, а раскомментированное — новое действующее.
    """
    before = collections.Counter((f.kind, f.url, f.commented) for f in findings(old or '', allow_hosts))
    result = []
    for finding in findings(new or '', allow_hosts):
        key = (finding.kind, finding.url, finding.commented)
        if before[key]:
            before[key] -= 1
        else:
            result.append(finding)
    return result


# ---------- разбор Bash ----------

def is_web_file(word):
    return word.lower().endswith(WEB_EXTENSIONS)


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


def parse_commands(command):
    """Простые команды: (слова без перенаправлений, куда пишут > и т. п., что читают через <,
    куда идёт не stdout: 2> файл). 2> файл — тоже запись (для защиты .claude), но не текст команды."""
    commands, words, outputs, inputs, streams = [], [], [], [], []
    tokens = shell_words(command)
    i = 0
    while i < len(tokens):
        token = tokens[i]
        following = tokens[i + 1] if i + 1 < len(tokens) else ''
        if token in COMMAND_SEPARATORS:
            if words or outputs or inputs:
                commands.append((words, outputs, inputs, streams))
            words, outputs, inputs, streams = [], [], [], []
        elif token in FILE_REDIRECTS:
            if not (token == '>&' and (following.isdigit() or following == '-')) and following != '/dev/null':
                outputs.append(following)
                if words and len(words[-1]) == 1 and words[-1] in '023456789':
                    streams.append(following)  # 2> файл: туда пишет не команда, а её ошибки
            i += 1
        elif token in ('<', '<<', '<<<', '<&'):
            if token == '<':
                inputs.append(following)
            i += 1
        else:
            words.append(token)
        i += 1
    if words or outputs or inputs:
        commands.append((words, outputs, inputs, streams))
    return commands


def simple_commands(command):
    """Простые команды: (слова без перенаправлений, файлы, куда пишут перенаправления).

    > /dev/null, 2>&1 и >&2 — не запись в файл.
    """
    return [(words, outputs) for words, outputs, _, _ in parse_commands(command)]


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


def is_settings_name(word):
    """settings.json, settings.local.json и подобные в каталоге .claude (без учёта регистра)."""
    return fnmatch.fnmatch(os.path.basename(word).lower(), 'settings*.json') \
        and is_claude_dir(os.path.dirname(word))


def switches_settings_from_bash(command):
    """Bash-команда, которая может выключить хуки через .claude/settings*.json: 'deny', 'ask' или None.

    Переключатель THIRD_PARTY_GUARD/PACKAGE_MANAGER_GUARD, disableAllHooks с true и review-kit с
    false — deny. disableAllHooks или review-kit без понятного значения (не true/false, не del) — ask.
    """
    lowered = command.lower()
    if 'settings' not in lowered:
        return None
    commands = simple_commands(strip_heredocs(command))
    writes = not all(reads_only(w) and not written for w, written in commands)
    if writes and GUARD_SWITCH.search(command):
        return 'deny'
    for words, _ in commands:
        name, args = command_name(words)
        operands = [a for a in args if not a.startswith('-')]
        if name in COPIERS and len(operands) > 1 and is_settings_name(operands[-1]):
            return 'deny'  # cp /tmp/s.json .claude/settings.local.json: содержимое не видно
    if not writes:
        return None
    words = set(re.findall(r'[a-z]+', lowered))
    if 'disableallhooks' in lowered:
        if 'true' in words:
            return 'deny'
        if not ({'false', 'del'} & words):
            return 'ask'
    if PLUGIN_NAME in lowered:
        if 'false' in words:
            return 'deny'
        if not ({'true', 'del'} & words):
            return 'ask'
    return None


def disabling_settings(text):
    """Что в тексте настроек выключает хуки: Counter меток и понят ли текст.

    Метки: переключатели хуков, ('disableAllHooks',) при true, ('plugin', ключ) при false. Если
    текст — JSON-объект, метки берутся и из разобранного JSON (обход через \\u-экранирование в
    ключе там тоже виден). Упоминание disableAllHooks или review-kit@… без значения true/false —
    текст не понят.
    """
    marks = collections.Counter((n.upper(), v.lower()) for n, v in GUARD_SWITCH.findall(text))
    understood = True
    for match in DISABLE_ALL_HOOKS.finditer(text):
        value = (match.group(1) or '').lower()
        if value == 'true':
            marks[('disableAllHooks',)] += 1
        elif value != 'false':
            understood = False
    for match in PLUGIN_SETTING.finditer(text):
        value = (match.group(2) or '').lower()
        if value == 'false':
            marks[('plugin', match.group(1).lower())] += 1
        elif value != 'true':
            understood = False
    try:
        data = json.loads(text.lstrip('\ufeff'))
    except (ValueError, RecursionError):
        data = None
    if isinstance(data, dict):
        if data.get('disableAllHooks') is True:
            marks[('json', 'disableAllHooks')] += 1
        plugins = data.get('enabledPlugins')
        for key, value in (plugins.items() if isinstance(plugins, dict) else ()):
            if isinstance(key, str) and key.lower().startswith(PLUGIN_NAME + '@') and value is False:
                marks[('json', 'plugin', key.lower())] += 1
    return marks, understood


# Разбор sed-скрипта: что команда вставит в файл.
SED_ADDRESS = re.compile(r'''\s*(?:\d+(?:~\d+)?|\$|/(?:\\.|[^/\\\n])*/[IM]{0,2}|\\(.)(?:\\.|(?!\1).)*\1[IM]{0,2})''')
SED_STEP = re.compile(r'\s*[+~]\d+')
SED_FLAGS = re.compile(r'[^;\n}]*')
SED_LABEL = re.compile(r'[^;\n]*')
SED_SIMPLE = 'dDpPnNgGhHxlqQ=zF'
# Команды, после которых моделирование построчной замены остаётся верным: они только удаляют
# или печатают строки. N, D, G, H, x, n и переходы меняют, к чему применится s, — тогда ask.
SED_HARMLESS = 'dpl=qQzF'
POSIX_CLASSES = {'alpha': 'a-zA-Z', 'digit': '0-9', 'alnum': 'a-zA-Z0-9', 'upper': 'A-Z', 'lower': 'a-z',
                 'space': r' \t\n\r\f\v', 'blank': r' \t', 'xdigit': '0-9A-Fa-f'}


def sed_split(script, position, delimiter):
    """Часть s-команды до неэкранированного разделителя: (текст, позиция после) или None."""
    part = []
    while position < len(script):
        char = script[position]
        if char == '\\' and position + 1 < len(script):
            following = script[position + 1]
            part.append(following if following in (delimiter, '/') else '\\' + following)
            position += 2
            continue
        if char == delimiter:
            return ''.join(part), position + 1
        if char == '\n':
            return None
        part.append(char)
        position += 1
    return None


def sed_commands(script):
    """Команды sed-скрипта: ('s', образец, замена, флаги, адрес), ('text', текст), (буква, адрес).

    Адрес — текст адреса ('' — все строки). None — в скрипте есть то, что хук не разбирает
    (r/w/e/y, неизвестная команда): содержимое не видно.
    """
    result, position, size = [], 0, len(script)
    while position < size:
        if script[position] in ' \t\n;{}':
            position += 1
            continue
        start = position
        for _ in range(2):
            match = SED_ADDRESS.match(script, position)
            if not match or not match.group(0).strip():
                break
            position = match.end()
            if script[position:position + 1] == ',':
                position += 1
                step = SED_STEP.match(script, position)
                if step:
                    position = step.end()
                    break
            else:
                break
        while position < size and script[position] in ' \t!':
            position += 1
        address = script[start:position].strip()
        if position >= size:
            break
        command = script[position]
        if command == 's' and position + 1 < size:
            delimiter = script[position + 1]
            pattern = sed_split(script, position + 2, delimiter)
            replacement = pattern and sed_split(script, pattern[1], delimiter)
            if not replacement:
                return None
            flags = SED_FLAGS.match(script, replacement[1])
            result.append(('s', pattern[0], replacement[0], flags.group(0).strip(), address))
            position = flags.end()
        elif command in 'aic':
            end = position + 1
            while True:
                newline = script.find('\n', end)
                if newline < 0 or script[newline - 1] != '\\':
                    break
                end = newline + 1
            end = size if newline < 0 else newline
            text = script[position + 1:end].lstrip()
            result.append(('text', (text[1:] if text.startswith('\\') else text).replace('\\\n', '\n')))
            position = end
        elif command in SED_SIMPLE or command in 'btT:':
            result.append((command, address))
            position = SED_LABEL.match(script, position + 1).end() if command in 'btT:' else position + 1
        else:
            return None  # r, w, e, y и прочее: содержимое не видно
    return result


def sed_script_and_files(args):
    """(скрипты, файлы, ERE ли) sed по общей таблице опций; None — скрипт из файла (-f)."""
    options, positional, _ = command_options('sed', ['sed'] + args)
    names = {name for name, _ in options}
    if names & {'-f', '--file'}:
        return None
    scripts = option_values(options, '-e', '--expression')
    files = positional if scripts else positional[1:]
    return scripts or positional[:1], files, bool(names & {'-E', '-r', '--regexp-extended'})


def sed_bracket(pattern, start):
    """Скобочное выражение [...] с позиции start: (регулярка Python, позиция после) или None."""
    position = start + 1
    if pattern[position:position + 1] == '^':
        position += 1
    if pattern[position:position + 1] == ']':
        position += 1
    while position < len(pattern) and pattern[position] != ']':
        if pattern.startswith('[:', position):
            close = pattern.find(':]', position)
            if close < 0:
                return None
            position = close + 2
        else:
            position += 1
    if position >= len(pattern):
        return None
    body, parts, cursor = pattern[start + 1:position], [], 0
    for match in re.finditer(r'\[:(\w+):\]', body):
        if match.group(1) not in POSIX_CLASSES:
            return None
        parts.append(body[cursor:match.start()].replace('\\', '\\\\').replace('[', '\\['))
        parts.append(POSIX_CLASSES[match.group(1)])
        cursor = match.end()
    parts.append(body[cursor:].replace('\\', '\\\\').replace('[', '\\['))
    return '[' + ''.join(parts) + ']', position + 1


def sed_regex(pattern, extended, ignore_case=False):
    """Образец sed (BRE или ERE) как регулярка Python; None — перевести нельзя.

    Квантификатор после группы и обратные ссылки в образце не моделируем: в Python нет таймаута
    регулярки, а катастрофический перебор уронил бы хук по таймауту, то есть пропустил бы команду.
    """
    if re.search(r'\)[*+?{]|\\\)\\?[*+?{]|\\[1-9]', pattern):
        return None
    out, position, size = [], 0, len(pattern)
    while position < size:
        char = pattern[position]
        if char == '\\' and position + 1 < size:
            following = pattern[position + 1]
            if following in '(){}+?|':
                out.append(following if not extended else '\\' + following)
            elif following.isdigit() or following in 'wWsSbB':
                out.append('\\' + following)
            elif following in 'nt':
                out.append({'n': '\n', 't': '\t'}[following])
            elif following in '<>':
                out.append(r'\b')
            elif following.isalpha():
                return None  # \U, \x41 и прочее GNU: не моделируем
            else:
                out.append(re.escape(following))
            position += 2
            continue
        if char == '[':
            bracket = sed_bracket(pattern, position)
            if bracket is None:
                return None
            out.append(bracket[0])
            position = bracket[1]
            continue
        if not extended and char in '(){}+?|':
            out.append('\\' + char)
        elif char == '*' and not extended and (not out or out[-1] in ('^', '\\(')):
            out.append(r'\*')
        else:
            out.append(char)
        position += 1
    try:
        return re.compile(''.join(out), re.I if ignore_case else 0)
    except (re.error, OverflowError, RecursionError):
        return None


def sed_replacement(replacement):
    """Замена sed как функция для re.sub; None — в ней то, что хук не моделирует (\\U, \\L…)."""
    parts, position = [], 0  # строка — текст, число — группа (0 — всё совпадение, &)
    while position < len(replacement):
        char = replacement[position]
        if char == '&':
            parts.append(0)
        elif char == '\\' and position + 1 < len(replacement):
            following = replacement[position + 1]
            position += 1
            if following.isdigit():
                parts.append(int(following))
            elif following in 'nt':
                parts.append({'n': '\n', 't': '\t'}[following])
            elif following in 'ULulE':
                return None
            else:
                parts.append(following)
        else:
            parts.append(char)
        position += 1
    return lambda match: ''.join(match.group(p) or '' if isinstance(p, int) else p for p in parts)


def sed_line_filter(address, extended, total):
    """Номера строк (с 0), к которым применится команда; None — адрес не моделируем."""
    if not address:
        return lambda index, line: True
    if re.fullmatch(r'\d+', address):
        return lambda index, line: index == int(address) - 1
    if address == '$':
        return lambda index, line: index == total - 1
    match = re.fullmatch(r'/((?:\\.|[^/\\])*)/(I?)', address)
    regex = match and sed_regex(match.group(1).replace('\\/', '/'), extended, bool(match.group(2)))
    return (lambda index, line: bool(regex.search(line))) if regex else None


def apply_sed(text, commands, extended):
    """Текст после sed-скрипта: построчные замены s; None — смоделировать нельзя."""
    if len(text) > MAX_SCAN:
        raise TooLarge(len(text))
    lines = text.split('\n')
    for command in commands:
        if command[0] == 'text':
            continue
        if command[0] != 's':
            if command[0] not in SED_HARMLESS:
                return None
            continue
        _, pattern, replacement, flags, address = command
        if not re.fullmatch(r'[gpIi]*', flags):
            return None  # N-е вхождение, w файл, e, m — не моделируем
        regex = sed_regex(pattern, extended, bool(re.search('[Ii]', flags)))
        replace = sed_replacement(replacement)
        selected = sed_line_filter(address, extended, len(lines))
        if regex is None or replace is None or selected is None:
            return None
        count = 0 if 'g' in flags else 1
        lines = [regex.sub(replace, line, count=count) if selected(index, line) else line
                 for index, line in enumerate(lines)]
    return '\n'.join(lines)


def copy_pairs(name, args, cwd):
    """(источник, цель, каталог ли) для cp/mv/install/rsync/ln по copy_parts; цель-каталог — с именем источника."""
    sources, target, recursive, into_dir = copy_parts(name, [name] + args)
    if not target or not sources:
        return []
    if not into_dir and len(sources) == 1 and is_web_file(target):
        return [(sources[0], target, False)]
    into_dir = into_dir or target.endswith('/') or os.path.isdir(os.path.join(cwd, os.path.expanduser(target)))
    pairs = []
    for source in sources:
        dest = os.path.join(target, os.path.basename(source.rstrip('/'))) \
            if into_dir and not source.endswith('/') else target
        if is_web_file(source.rstrip('/')) and into_dir:
            pairs.append((source, dest, False))
        elif recursive or source.endswith('/') or re.search(r'[*?\[$`]', source) or REMOTE_TARGET.match(source) \
                or os.path.isdir(os.path.join(cwd, os.path.expanduser(source))):
            pairs.append((source, dest, True))  # каталог, glob или другой хост: что внутри, не видно
    return pairs


def download_outputs(name, args):
    """Файлы, в которые пишут curl и wget (-o, -O, -P, имя из адреса)."""
    return (curl_outputs if name == 'curl' else wget_outputs)([name] + args)[0]


def patch_text(name, args, inputs, command, cwd):
    """Текст патча для patch и git apply (args — после имени, у git — после apply);
    '' — патч только проверяется; None — не виден."""
    options, positional, _ = command_options(name, [name] + args)
    names = {option for option, _ in options}
    if name == 'git':
        if names & {'--check', '--stat', '--numstat', '--summary'} and '--apply' not in names:
            return ''
        files = positional
    else:
        if names & {'--dry-run', '--check'}:
            return ''
        files = option_values(options, '-i', '--input') + positional[1:2]  # patch [исходный [патч]]
    files += inputs
    if not files:
        return command if '<<' in command else None  # heredoc: патч прямо в команде
    texts = []
    for path in (os.path.join(cwd, os.path.expanduser(f)) for f in files):
        if not readable(path):
            return None
        texts.append(read_text(path))
    return '\n'.join(texts)


def patch_changes(text, reverse=False):
    """(цели +++, удалённые строки, добавленные строки) из unified diff."""
    targets, removed, added = [], [], []
    for line in text.split('\n'):
        if line.startswith('+++ '):
            path = line[4:].split('\t')[0].strip()
            targets.append(path[2:] if path.startswith(('a/', 'b/')) else path)
        elif line.startswith('--- '):
            path = line[4:].split('\t')[0].strip()
            targets.append(path[2:] if path.startswith(('a/', 'b/')) else path)
        elif line.startswith('+'):
            added.append(line[1:])
        elif line.startswith('-'):
            removed.append(line[1:])
    if reverse:
        removed, added = added, removed
    return targets, '\n'.join(removed), '\n'.join(added)


class BashPlan:
    """Что Bash-команда пишет в файлы вёрстки, стилей и скриптов."""

    def __init__(self, command, cwd):
        self.command, self.cwd = command, cwd
        self.whole = []       # цели, содержимое которых — в тексте команды
        self.sed = []         # (цели, команды sed-скрипта)
        self.copies = []      # (источник, цель)
        self.unseen = []      # (вид, цель): содержимое не видно
        self.patches = []     # (текст патча или None, reverse)
        stripped = strip_heredocs(command)
        if len(stripped) > MAX_COMMAND:
            raise TooLarge(len(command))
        self.whole += [m.group(1) for m in BASH_REDIRECT.finditer(stripped) if is_web_file(m.group(1))]
        for words, outputs, inputs, streams in parse_commands(stripped):
            self.whole += [o for o in outputs if o not in streams and is_web_file(o)]
            self.add(words, inputs)
        heredoc = INTERPRETER_HEREDOC.search(command)
        if heredoc:
            self.whole += [w for w in BASH_WORD.findall(command, heredoc.end()) if is_web_file(w)]

    def add(self, words, inputs):
        name, args = command_name(words)
        if name == 'tee':
            self.whole += [a for a in command_options('tee', ['tee'] + args)[1] if is_web_file(a)]
        elif name in ('sed', 'perl') and any(INPLACE_FLAG.match(a) for a in args):
            parsed = sed_script_and_files(args) if name == 'sed' else None
            commands = parsed and [sed_commands(s) for s in parsed[0]]
            if parsed and all(c is not None for c in commands):
                self.sed.append(([f for f in parsed[1] if is_web_file(f)], [c for cs in commands for c in cs],
                                 parsed[2]))
            else:
                # perl -i, sed -f, sed с r/w/e/y: текст команды проверяем, но что выйдет в файле — не видно.
                targets = [a for a in args if is_web_file(a)]
                self.whole += targets
                self.unseen += [(f'{name} -i: результат хук не моделирует', t) for t in targets]
        elif name in INTERPRETERS and any(EVAL_FLAG.match(a) for a in args):
            targets = [w for a in args for w in BASH_WORD.findall(a) if is_web_file(w)]
            self.whole += targets
            if WRITE_HINT.search(' '.join(args)):
                self.unseen += [(f'{name} пишет в файл кодом', t) for t in targets]
        elif name in COPIERS:
            self.copies += copy_pairs(name, args, self.cwd)
        elif name == 'dd':
            self.unseen += [('dd of=', a[3:]) for a in args if a.startswith('of=') and is_web_file(a[3:])]
        elif name in ('curl', 'wget'):
            # .js/.css и подобные скачанные файлы ведёт package_manager_guard (deny или allow_vendored_paths
            # человека); здесь — страницы и шаблоны, в которых может быть подключение.
            self.unseen += [(f'{name} пишет в файл', o) for o in download_outputs(name, args)
                            if is_web_file(o) and not o.lower().endswith(ASSET_EXTENSIONS)]
        elif name == 'patch':
            reverse = bool({'-R', '--reverse'} & set(args))
            self.patches.append((patch_text(name, args, inputs, self.command, self.cwd), reverse))
        elif name == 'git':
            sub = git_subcommand(['git'] + args)[1]
            if sub[:1] == ['apply']:
                reverse = bool({'-R', '--reverse'} & set(sub))
                self.patches.append((patch_text('git', sub[1:], inputs, self.command, self.cwd), reverse))


class BashCheck:
    """Находки Bash-команды с учётом корня, ignore_paths и allow_hosts каждой цели."""

    def __init__(self, cwd):
        self.cwd, self.command = cwd, ''
        self.configs, self.roots = {}, {}

    def path(self, word):
        return os.path.abspath(os.path.join(self.cwd, os.path.expanduser(word)))

    def config(self, path):
        directory = os.path.dirname(path)
        if directory not in self.roots:
            self.roots[directory] = project_root(directory, self.cwd)
        root = self.roots[directory]
        if root not in self.configs:
            config = read_config(root)
            self.configs[root] = (allow_entries(config_list(config, 'allow_hosts')),
                                  config_list(config, 'ignore_paths'))
        return root, self.configs[root]

    def checked(self, word):
        """Абсолютный путь цели, если её проверяем (не тест, не зависимость, не ignore_paths)."""
        path = self.path(word)
        root, (_, ignore_paths) = self.config(path)
        return path if is_checked_file(path, root, ignore_paths) else None

    def hosts(self, paths):
        """Хосты, разрешённые для всех целей: конфиг ищется от каждой цели, как для Write."""
        result = None
        for path in paths:
            root_hosts = self.config(path)[1][0]
            result = root_hosts if result is None else result & root_hosts
        return result or set()

    def run(self, command):
        self.command = command
        plan = BashPlan(command, self.cwd)
        found = []
        whole = [p for p in map(self.checked, plan.whole) if p]
        if whole:
            found += findings(BASH_ESCAPE.sub(r'\1', command), self.hosts(whole))
        for targets, commands, extended in plan.sed:
            found += self.sed_findings([p for p in map(self.checked, targets) if p], commands, extended)
        for source, target, tree in dict.fromkeys(plan.copies):
            found += self.copy_findings(source, target, tree)
        for kind, target in plan.unseen:
            if self.checked(target):
                found.append(Finding(kind, '', f'{target}: содержимое хук не видит', False, 'ask'))
        for text, reverse in plan.patches:
            found += self.patch_findings(text, reverse)
        return found

    def sed_findings(self, paths, commands, extended):
        """Вставки a/i/c — как текст; замены s — моделируются на файле. Не вышло — ask."""
        if not paths:
            return []
        hosts = self.hosts(paths)
        found = findings('\n'.join(c[1] for c in commands if c[0] == 'text'), hosts)
        for path in paths:
            before = read_text(path)
            after = apply_sed(before, commands, extended) if os.path.isfile(path) else None
            if after is not None:
                found += introduced(before, after, hosts)
                continue
            for command in commands:
                if command[0] == 's':
                    found += findings(command[2], hosts)
            found.append(Finding('sed: результат хук не моделирует', '', path, False, 'ask'))
        return found

    def copy_findings(self, source, target, tree):
        """Копия в веб-файл или каталог проекта: читаем источник (маску — до MAX_COPY_FILES файлов,
        каталог — его веб-файлы) и проверяем как Write. Файл проекта не проверяем: он уже прошёл
        проверку. Источника нет — команда упадёт, если только его не создаёт эта же команда (имя
        встречается в ней ещё раз): тогда, как и для другого хоста или подстановки, — ask."""
        target_path = self.path(target)
        if tree:
            if not within(os.path.realpath(target_path), self.config(target_path)[0]) \
                    or not self.checked(os.path.join(target, 'index.html')):
                return []  # вне проекта (/tmp) или в исключённом каталоге
        elif not self.checked(target):
            return []
        unseen = [Finding('копия из места, которое хук не видит', '', f'{source} -> {target}', False, 'ask')]
        if REMOTE_TARGET.match(source) or re.search(r'[$`]', source):
            return unseen
        source_path = self.path(source)
        paths = sorted(glob.glob(source_path))[:MAX_COPY_FILES + 1] if re.search(r'[*?\[]', source) else \
            [source_path] if os.path.lexists(source_path) else []
        if not paths:
            return unseen if self.command.count(source) > 1 else []
        files = []
        for path in paths:
            if os.path.isdir(path):
                if tree:
                    files += self.web_files(path)
            else:
                files.append(path)
        if len(files) > MAX_COPY_FILES:
            return unseen
        single = not tree and len(paths) == 1 and not os.path.isdir(paths[0])
        hosts = self.hosts([target_path]) if not tree else self.config(target_path)[1][0]
        found = []
        for path in files:
            if not readable(path):
                return unseen
            if within(os.path.realpath(path), self.config(path)[0]) and self.checked(path):
                continue  # файл проекта: его содержимое уже проверялось при записи
            found += introduced(read_text(target_path) if single else '', read_text(path), hosts)
        return found

    @staticmethod
    def web_files(directory):
        """Веб-файлы каталога; не больше MAX_COPY_FILES + 1, чтобы не обходить огромное дерево."""
        result = []
        for base, _, names in os.walk(directory):
            result += [os.path.join(base, n) for n in names if is_web_file(n)]
            if len(result) > MAX_COPY_FILES:
                break
        return result

    def patch_findings(self, text, reverse):
        if text is None:
            return [Finding('патч, который хук не видит', '', 'patch / git apply', False, 'ask')]
        targets, removed, added = patch_changes(text, reverse)
        if text.strip() and not targets:
            return [Finding('патч без заголовков +++, хук его не разобрал', '', 'patch / git apply', False, 'ask')]
        paths = [p for p in map(self.checked, targets) if p and p != '/dev/null']
        return introduced(removed, added, self.hosts(paths)) if paths else []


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


def is_settings_file(path):
    return any(is_settings_name(p) for p in (path, os.path.realpath(path)))


def switches_guard(tool_name, tool_input, cwd):
    """Выключение хуков через .claude/settings*.json: 'deny', 'ask' или None.

    Переключатель THIRD_PARTY_GUARD/PACKAGE_MANAGER_GUARD, disableAllHooks: true и false у
    review-kit@… в enabledPlugins, которых до правки не было, — deny. Сравнивается весь файл до и
    после, поэтому true → false тоже ловится. Включение, другие плагины, disableAllHooks: false и
    удаление ключа проходят.
    """
    if tool_name == 'Bash':
        return switches_settings_from_bash(text_of(tool_input.get('command')))
    if tool_name not in ('Write', 'Edit', 'MultiEdit'):
        return None
    path = file_path_of(tool_input, cwd)
    if not path or not is_settings_file(path):
        return None
    result = None
    for old, new in changed_texts(tool_name, tool_input, path):
        before, _ = disabling_settings(old)
        after, understood = disabling_settings(new)
        if after - before:
            return 'deny'
        if not understood:
            result = 'ask'
    return result


def is_checked_file(path, root, ignore_paths):
    if not path.lower().endswith(WEB_EXTENSIONS):
        return False
    relative = os.path.relpath(path, root)
    inside = not relative.startswith('..')
    probe = '/' + (relative if inside else path.lstrip('/')).replace(os.sep, '/')
    if any(fnmatch.fnmatch(probe, p) for p in IGNORED_PATHS) or in_vendor_dir(os.path.realpath(path), root):
        return False
    return not any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(path, p) for p in ignore_paths)


def check(tool_name, tool_input, cwd):
    """Находки, которые принесёт вызов инструмента; пустой список — пропустить."""
    if tool_name == 'Bash':
        return BashCheck(cwd).run(text_of(tool_input.get('command')))
    if tool_name not in ('Write', 'Edit', 'MultiEdit'):
        return []
    path = file_path_of(tool_input, cwd)
    if not path:
        return []
    root = project_root(os.path.dirname(path), cwd)
    config = read_config(root)
    if not is_checked_file(path, root, config_list(config, 'ignore_paths')):
        return []
    allow_hosts = allow_entries(config_list(config, 'allow_hosts'))
    result = []
    for old, new in changed_texts(tool_name, tool_input, path):
        result += introduced(old, new, allow_hosts)
    return result


def listed(found):
    """Строки находок без повторов: одно подключение ловят несколько шаблонов."""
    seen, lines = set(), []
    for finding in found:
        if (finding.url, finding.line) not in seen:
            seen.add((finding.url, finding.line))
            lines.append(f'  - {finding.kind}: {finding.line[:160]}')
    return '\n'.join(lines[:5])


def reason(tool_name, found):
    text = (
        'Правка подключает ресурс со стороннего сервера:\n' + listed(found) + '\n\n'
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
                 'удаление и смотрит только то, что правка добавляет.')
    return text


def ask_reason(found):
    return (
        'Хук third_party_guard не может уверенно проверить правку:\n' + listed(found) + '\n\n'
        'Проверь, что она не подключает к страницам ресурсы со сторонних серверов (шрифты, '
        'скрипты, стили, картинки с чужих хостов). Правку через Write или Edit хук проверяет '
        'целиком.'
    )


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


SWITCH_REASON = (
    'Действие выключает хуки через .claude/settings*.json: переключатель THIRD_PARTY_GUARD или '
    'PACKAGE_MANAGER_GUARD, "disableAllHooks": true или false у review-kit в enabledPlugins (или '
    'копирует туда файл, содержимое которого хук не видит). Выключать хуки third_party_guard и '
    'package_manager_guard решает человек, а не агент. Не обходи это другим инструментом: если '
    'проверка мешает, объясни пользователю почему — он решит сам.'
)

SWITCH_ASK_REASON = (
    'Действие меняет disableAllHooks или review-kit в .claude/settings*.json, а хук не понял, '
    'выключает ли это хуки: проверь вручную. Выключать хуки решает человек, а не агент.'
)


def decide(tool_name, tool_input, cwd):
    try:
        found = check(tool_name, tool_input, cwd)
    except TooLarge as error:
        return 'ask', (f'Правка слишком большая для хука third_party_guard ({error.args[0]} символов) или '
                       'в ней слишком много адресов: проверь вручную, что она не подключает ресурсы со '
                       'сторонних серверов.')
    denied = [f for f in found if f.level == 'deny']
    if denied:
        return 'deny', reason(tool_name, denied)
    if writes_config(tool_name, tool_input, cwd):
        return 'deny', config_reason(tool_name)
    switch = switches_guard(tool_name, tool_input, cwd)
    if switch == 'deny':
        return 'deny', SWITCH_REASON
    if switch == 'ask':
        return 'ask', SWITCH_ASK_REASON
    if found:
        return 'ask', ask_reason(found)
    return None


def main():
    run_hook(HOOK_NAME, decide, SWITCHES)


if __name__ == '__main__':
    main()
