#!/usr/bin/env python3
"""Сторонний код попадает в проект только через пакетный менеджер.

Библиотеку, шрифт или SDK ставят через npm (package.json + lock) или composer (composer.json +
lock; в Yii2 — asset-packagist: npm-asset/*, bower-asset/*). Тогда версия и контрольная сумма
лежат в lock-файле, пакет получает обновления и проходит аудит уязвимостей, а лицензия учтена.
Файл, скачанный curl/wget или скопированный руками из node_modules, ничего этого не имеет.

Хук отклоняет:
  - Bash: curl/wget, которые кладут в проект .js/.css/.less/шрифты/.map (в том числе через
    | tee или > любой команды того же конвейера), и распаковку в проект архива, скачанного
    в этой же команде или лежащего во временном каталоге;
  - Bash: cp/rsync/mv/install/cat/head/tail из node_modules/ или vendor/ в другое место
    репозитория (пакет или файл, а не каталог пакетов целиком), копию ассетов из временного
    каталога или ~/Downloads и копию в проект файла, скачанного или распакованного в этой же
    команде, или каталога с ним (curl -o ~/x.js && cp ~/x.js public/, mv x.part x.js);
  - Bash: *.min.*, текст которого агент вводит сам (echo, printf, cat/tee с heredoc);
  - Write/Edit/MultiEdit: минифицированный бандл (*.min.js, строки длиннее ~1000 символов
    кода) или файл с лицензионной шапкой чужой библиотеки вне node_modules/vendor.

Пропускает npm/yarn/pnpm/composer (в том числе npm i <адрес архива>), скачивание за пределы
проекта (/tmp и т. п.), сборку, минификацию своими инструментами и скрипты из package.json.

Исключения вносит человек в `.claude/third-party-guard.json` (общий файл с third_party_guard,
ищется так же: вверх от правимого файла, для Bash — от каждой цели записи, до корня git):
  {"allow_vendored_paths": ["www/js_library/**"]}

Переменные окружения:
  PACKAGE_MANAGER_GUARD=off   выключить эту проверку
  THIRD_PARTY_GUARD=off       выключить обе проверки
"""
import bisect
import fnmatch
import json
import os
import re
import shlex
import sys
import tempfile

HOOK_NAME = 'package_manager_guard'
SWITCHES = ('THIRD_PARTY_GUARD', 'PACKAGE_MANAGER_GUARD')

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from third_party_guard import (  # noqa: E402
        VALUE_OPTIONS, config_list, edit_pairs, file_path_of, last_value, option_values, parse_options,
        project_root, read_config, read_text, run_hook, tar_extract, text_of, unzip_extract,
    )
except Exception as error:  # noqa: BLE001 — без общего модуля проверить нечем; спросим человека в main()
    IMPORT_ERROR = error
else:
    IMPORT_ERROR = None

# ---------- константы ----------

SCRIPT_EXTENSIONS = ('.js', '.mjs', '.cjs')
STYLE_EXTENSIONS = ('.css', '.scss', '.sass', '.less')
FONT_EXTENSIONS = ('.woff', '.woff2', '.ttf', '.otf', '.eot')
ASSET_EXTENSIONS = SCRIPT_EXTENSIONS + STYLE_EXTENSIONS + FONT_EXTENSIONS + ('.map',)
CODE_EXTENSIONS = SCRIPT_EXTENSIONS + STYLE_EXTENSIONS + ('.ts', '.tsx', '.jsx', '.vue')
# Из node_modules/vendor копией приносят и исходники компонентов, и WebAssembly.
VENDORED_EXTENSIONS = ASSET_EXTENSIONS + ('.wasm', '.ts', '.tsx', '.jsx', '.vue')
# Из vendor/ по делу копируют конфиги и заготовки, а не код для браузера.
VENDOR_CONFIG_EXTENSIONS = ('.php', '.stub', '.json', '.yaml', '.yml', '.neon', '.xml')
MINIFIED_NAME = re.compile(r'\.min\.(?:js|mjs|cjs|css)$', re.I)
LONG_LINE = 1000          # длиннее — кандидат в минифицированный код
MIN_CODE_TOKENS = 20      # ключевых слов JS или правил CSS в такой строке, чтобы счесть её кодом
BANNER_HEAD = 2000        # лицензионную шапку ищем в начале текста
MIN_NAME_LENGTH = 4       # короче имя проекта легко совпадает случайно (app, js)

SEPARATORS = {';', '&&', '||', '|', '&', '|&', ';;', '(', ')'}
REDIRECTS = {'>', '>>', '>|', '&>', '&>>'}
INPUTS = {'<', '<<', '<<<', '>&', '<&'}
OPERATORS = sorted(SEPARATORS | REDIRECTS | INPUTS, key=len, reverse=True)
PUNCTUATION = set('();<>|&')
QUOTING = re.compile(r'["\'\\\\]')
PLAIN_TOKEN = re.compile(r'[();<>|&]+|[^ \t\r\n();<>|&]+')  # слова как у shlex: пробел, таб, перевод строки
ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
# Слова оболочки перед настоящей командой.
KEYWORDS = {'do', 'then', 'else', 'elif', '!', '{', 'if', 'while', 'until'}
SHELLS = {'bash', 'sh', 'zsh', 'dash', 'ksh'}
PASS_THROUGH = {'cat', 'tee', 'head', 'tail'}  # отдают дальше то, что пришло на вход
# Начало heredoc; конец ищется отдельно, по строкам (см. strip_heredocs).
HEREDOC_START = re.compile(r'''<<-?[ \t]*(['"]?)(\w+)\1''')
HEREDOC_END = re.compile(r'^[ \t]*(\w+)[ \t]*$', re.M)

URL_WITH_SCHEME = re.compile(r'^(?:https?|ftp)://', re.I)
# Адрес без схемы, как его понимают curl и wget: host.tld/путь.
HOST_AND_PATH = re.compile(r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?::\d+)?/', re.I)
ANY_SCHEME = r'^[a-z][\w+.-]*://'
# Цель копирования на другой машине: scheme://…, host:путь, user@host:путь.
REMOTE_TARGET = re.compile(ANY_SCHEME + r'|^(?:[^/\s@:]+@)?[^/\s:]+:', re.I)

# Опции со значением (VALUE_OPTIONS) и их разбор — в общем модуле third_party_guard.
# Обёртки перед настоящей командой: сколько позиционных аргументов пропустить (timeout 60 …).
WRAPPERS = {'command': 0, 'builtin': 0, 'nohup': 0, 'exec': 0, 'time': 0, 'env': 0, 'nice': 0, 'sudo': 0,
            'doas': 0, 'timeout': 1, 'xargs': 0, 'stdbuf': 0}
RECURSIVE_FLAGS = {'-r', '-R', '-a', '--recursive', '--archive'}

STRING = re.compile(r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`''')
CSS_URL = re.compile(r'url\([^)]{0,2000}\)', re.I)
# Только слова управления: null, undefined, void, typeof часты и в данных.
JS_KEYWORDS = re.compile(r'\b(?:function|return|var|let|const|if|else|for|while|this|new|'
                         r'throw|try|catch|switch|case|break)\b')
BLOCK_COMMENT = re.compile(r'/\*[\s\S]*?(?:\*/|$)')
BANNER_MARK = re.compile(r'^/\*!|@license(?![\w-])|@preserve(?![\w-])', re.I)
VERSION = re.compile(r'\bv?\d+\.\d+')
COPYRIGHT = re.compile(r'\(c\)|©|copyright', re.I)

# Подстановки, значение которых хук знает сам: каталог команды, прежний каталог, корень git,
# домашний и временный каталог. Остальные переменные и $(…) не раскрываются: окружение хука —
# не окружение команды. Известные подстановки заменяются метками MARK+буква+MARK до разбора.
MARK = '\0'
_SPACE = r'[ \t]{0,40}'
KNOWN_EXPANSION = re.compile(
    r'(?P<G>\$\(' + _SPACE + r'git[ \t]{1,40}rev-parse[ \t]{1,40}--show-toplevel(?:[ \t]{1,40}--)?' + _SPACE + r'\)'
    r'|`' + _SPACE + r'git[ \t]{1,40}rev-parse[ \t]{1,40}--show-toplevel(?:[ \t]{1,40}--)?' + _SPACE + '`)'
    r'|(?P<P>\$\(' + _SPACE + r'pwd(?:[ \t]{1,40}-[LP])?' + _SPACE + r'\)|`' + _SPACE + r'pwd(?:[ \t]{1,40}-[LP])?'
    + _SPACE + r'`|\$\{PWD\}|\$PWD(?!\w))'
    r'|(?P<O>\$\{OLDPWD\}|\$OLDPWD(?!\w))|(?P<H>\$\{HOME\}|\$HOME(?!\w))|(?P<T>\$\{TMPDIR\}|\$TMPDIR(?!\w))')
# Путь длиннее или глубже не разрешаем через realpath: cd a;cd a;… иначе растёт квадратично.
MAX_PATH = 4096
MAX_DEPTH = 200
# Маска сверяется со скачанным в своём каталоге; если его там больше, маска считается задевающей
# скачанное: перебор не растёт квадратично на тысячах curl и cp с масками.
GLOB_LIMIT = 64


# ---------- пути ----------

def temp_roots():
    roots = {'/tmp', '/var/tmp', '/dev', os.path.realpath(tempfile.gettempdir())}
    if os.environ.get('TMPDIR'):
        roots.add(os.path.realpath(os.environ['TMPDIR']))
    return roots


def downloads_dir():
    return os.path.realpath(os.path.expanduser('~/Downloads'))


def drop_zones():
    """Временные каталоги и ~/Downloads: туда кладут скачанное."""
    return temp_roots() | {downloads_dir()}


def is_unknown(path):
    """Псевдопуть неизвестного каталога: MARK + /…; не совпадает ни с одним настоящим путём."""
    return bool(path) and path.startswith(MARK)


def pseudo(path):
    """Псевдопуть: «..» не выводит за его корень."""
    return MARK + os.path.normpath('/' + path.lstrip('/'))


def too_long(path):
    return len(path) > MAX_PATH or path.count('/') > MAX_DEPTH


def within(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


def in_project(path, root, session_root=None, zones=None):
    """Путь внутри своего корня root. Временные каталоги и ~/Downloads — вне проекта, если
    сама сессия (session_root, корень от рабочего каталога) не работает в них. Псевдопуть
    неизвестного каталога — вне проекта."""
    if not path or is_unknown(path) or not within(path, root):
        return False
    session_root = session_root or root
    return all(within(session_root, zone) and within(path, session_root)
               for zone in (drop_zones() if zones is None else zones) if within(path, zone))


def in_drop_zone(path, root, session_root=None, zones=None):
    """Временный каталог или ~/Downloads вне проекта: туда кладут скачанное."""
    zones = drop_zones() if zones is None else zones
    return bool(path) and any(within(path, zone) for zone in zones) \
        and not in_project(path, root, session_root, zones)


def in_vendor_dir(path, root):
    """Путь внутри каталога пакетного менеджера: node_modules или vendor рядом с composer.json.

    Смотрим только на часть пути внутри проекта. public/vendor/ без composer.json рядом — это
    ручная копия, а не каталог composer.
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


def is_allowed(path, root, allow_paths):
    """Путь из allow_vendored_paths; 'dir/**' покрывает и сам каталог dir."""
    relative = os.path.relpath(path, root)
    for pattern in allow_paths:
        candidates = (pattern, pattern[:-3]) if pattern.endswith('/**') else (pattern,)
        if any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(path, p) for p in candidates):
            return True
    return False


def has_ext(name, extensions):
    return name.lower().split('?')[0].split('#')[0].endswith(extensions)


def has_glob(path):
    return any(char in path for char in '*?[')


# ---------- разбор команды ----------

def logical_lines(command):
    """Строки команды: перенос внутри кавычек и после \\ команды не разделяет; комментарии убраны."""
    lines, current, quote, i, size = [], [], None, 0, len(command)
    while i < size:
        char = command[i]
        if quote:
            current.append(char)
            if char == '\\' and quote == '"' and i + 1 < size:
                current.append(command[i + 1])
                i += 1
            elif char == quote:
                quote = None
        elif char == '\\' and i + 1 < size:
            current.append(' ' if command[i + 1] == '\n' else command[i:i + 2])
            i += 1
        elif char in '"\'':
            quote = char
            current.append(char)
        elif char == '#' and (not current or current[-1] in (' ', '\t', ';', '&', '|', '(', ')')):
            while i + 1 < size and command[i + 1] != '\n':
                i += 1
        elif char == '\n':
            lines.append(''.join(current))
            current = []
        else:
            current.append(char)
        i += 1
    tail = ''.join(current)
    lines += tail.split('\n') if quote else [tail]  # незакрытая кавычка: режем как есть
    return [line for line in lines if line.strip()]


def split_operators(token):
    """';(' и подобные слипшиеся знаки — по отдельным операторам."""
    result = []
    while token:
        operator = next((o for o in OPERATORS if token.startswith(o)), token[0])
        result.append(operator)
        token = token[len(operator):]
    return result


def tokens(line):
    # Без кавычек и обратной косой черты shlex не нужен, а на длинной команде он медленный.
    raw = PLAIN_TOKEN.findall(line) if not QUOTING.search(line) else shlex_tokens(line)
    result = []
    for token in raw:
        if token and set(token) <= PUNCTUATION and token not in OPERATORS:
            result += split_operators(token)
        else:
            result.append(token)
    return result


def shlex_tokens(line):
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ''
    try:
        return list(lexer)
    except ValueError:
        return line.split()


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


def mark_known_expansions(command):
    """$(pwd), $PWD, $(git rev-parse --show-toplevel), $HOME… -> метки, которые раскроет resolve."""
    return KNOWN_EXPANSION.sub(lambda match: MARK + match.lastgroup + MARK, command.replace(MARK, ''))


def events(command):
    """Простые команды по порядку: ('cmd', слова, после | ли) и ('(' | ')', [], False)."""
    command = strip_heredocs(mark_known_expansions(command))
    for line in logical_lines(command):
        words, piped = [], False
        for token in tokens(line):
            if token not in SEPARATORS:
                words.append(token)
                continue
            if words:
                yield 'cmd', words, piped
            words, piped = [], token in ('|', '|&')
            if token in ('(', ')'):
                yield token, [], False
        if words:
            yield 'cmd', words, piped


def split_redirects(words):
    """Слова без перенаправлений, куда уходит stdout и откуда stdin ('file' | 'text' | None)."""
    args, stdout, stdin, i = [], None, None, 0
    while i < len(words):
        word = words[i]
        following = words[i + 1] if i + 1 < len(words) else None
        if word in REDIRECTS:
            if args and args[-1].isdigit() and args[-1] != '1':
                args.pop()  # 2> файл — это stderr
            else:
                stdout = following
        elif word in INPUTS:
            if word == '>&' and args and args[-1].isdigit():
                args.pop()  # 2>&1
            elif word == '<':
                stdin = 'file'
            elif word in ('<<', '<<<'):
                stdin = 'text'
        else:
            args.append(word)
            i += 1
            continue
        i += 2
    return args, stdout, stdin


def strip_wrappers(args):
    """Настоящая команда без присваиваний, ключевых слов оболочки и обёрток (sudo, timeout…)."""
    while args:
        if ASSIGNMENT.match(args[0]):
            args = args[1:]
            continue
        name = os.path.basename(args[0])
        if name in KEYWORDS:
            args = args[1:]
            continue
        if name not in WRAPPERS:
            break
        _, _, index = parse_options(args, *VALUE_OPTIONS[name], stop_at_positional=True)
        args = args[index + WRAPPERS[name]:]
    return args


def shell_script(args):
    """Строка из bash -c '…' (и sh/zsh) или None."""
    i, has_command = 1, False
    while i < len(args) and args[i][:1] in ('-', '+') and args[i] not in ('-', '--'):
        if not args[i].startswith('--'):
            letters = args[i][1:]
            has_command = has_command or 'c' in letters
            if 'o' in letters or 'O' in letters:
                i += 1  # -o pipefail
        i += 1
    if args[i:i + 1] == ['--']:
        i += 1
    return args[i] if has_command and i < len(args) else None


def is_url(word):
    return bool(URL_WITH_SCHEME.match(word) or HOST_AND_PATH.match(word))


def url_basename(url):
    path = re.sub(r'^(?:[a-z][\w+.-]*://)?[^/]*', '', url, flags=re.I).split('?')[0].split('#')[0]
    return path.rstrip('/').rsplit('/', 1)[-1] or 'index.html'


def is_local_url(url):
    host = re.sub(ANY_SCHEME, '', url, flags=re.I).split('/')[0].split(':')[0].lower()
    return host in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or host.endswith('.localhost')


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


def vendored_source(path, recursive):
    """Источник из node_modules/vendor, копия которого — сторонний код в обход менеджера.

    Каталог пакетов целиком (cp -r node_modules dist/, cp -r vendor/. build/, mv node_modules x) —
    бэкап или сборка артефакта, а не копия пакета: не считаем. Пакет или файл внутри — считаем.
    """
    parts = os.path.normpath(path.replace(os.sep, '/')).split('/')
    for marker in ('node_modules', 'vendor'):
        if marker not in parts:
            continue
        inside = [p for p in parts[len(parts) - parts[::-1].index(marker):] if p]
        if not inside:
            return False
        if marker == 'vendor' and has_ext(path, VENDOR_CONFIG_EXTENSIONS):
            return False
        return has_ext(path, VENDORED_EXTENSIONS) or recursive or has_glob(path)
    return False


def read_files(name, args):
    """Файлы, которые читают cat/head/tail ('-' — stdin)."""
    return parse_options(args, *VALUE_OPTIONS[name])[1]


def tee_files(args):
    return parse_options(args)[1]


class BashScan:
    """Проход по простым командам Bash: текущий каталог, стек pushd, подоболочки и то,
    откуда идут данные в конвейере (скачаны, взяты из пакетов, введены агентом).

    Корень и исключения ищутся от каждой цели записи, как для Write. Неизвестный каталог
    (cd "$X", cd "$(mktemp -d)", cd - без известного прежнего) — псевдокаталог: относительные
    пути разрешаются в него и отслеживаются как скачанные или распакованные, но в проект не
    попадают. Относительная цель записи, первый компонент которой есть в каталоге сессии,
    проверяется от каталога сессии: cd "$X" && curl -o public/js/x.js.
    """

    def __init__(self, cwd):
        self.base_cwd = cwd
        self.session_root = project_root(cwd, cwd)
        self.zones = drop_zones()
        self.cwd, self.oldpwd = cwd, None
        self.found, self.seen = [], set()
        self.dir_stack, self.subshells = [], []
        self.downloaded, self.extracted, self.packed_dirs = set(), set(), set()
        self.fetched_dirs = set()  # каталоги, внутри которых лежит скачанный ассет или распакованное
        self.by_dir = {}  # каталог -> скачанное и распакованное прямо в нём (для масок)
        self.configs, self.roots, self.dirs, self.resolved, self.git_roots = {}, {}, {}, {}, {}
        self.unknowns = 0
        self.stream = None  # (вид, команда-источник, пути) для следующей команды конвейера

    def run(self, command):
        for kind, words, piped in events(command):
            if kind == '(':
                self.subshells.append((self.cwd, self.oldpwd, list(self.dir_stack)))
                self.stream = None
            elif kind == ')':
                if self.subshells:
                    self.cwd, self.oldpwd, self.dir_stack = self.subshells.pop()
                self.stream = None
            else:
                self.simple_command(words, piped)
        return self.found

    def simple_command(self, words, piped):
        args, stdout, stdin = split_redirects(words)
        args = strip_wrappers(args)
        inherited, self.stream = (self.stream if piped else None), None
        if not args:
            return
        name = os.path.basename(args[0])
        script = shell_script(args) if name in SHELLS else None
        if script is not None:
            self.nested(script)
            return
        handler = self.HANDLERS.get(name)
        own = handler(self, name, args, piped, stdin, inherited) if handler else None
        stream = own or self.passed_on(name, args, inherited)
        for target in ([stdout] if stdout else []) + (tee_files(args) if name == 'tee' else []):
            self.check_write(name, target, stream)
        self.stream = stream

    def nested(self, script):
        """bash -c '…': свой процесс, cd внутри не меняет каталог снаружи."""
        saved = self.cwd, self.oldpwd, list(self.dir_stack), list(self.subshells)
        self.run(script)
        self.cwd, self.oldpwd, self.dir_stack, self.subshells = saved
        self.stream = None

    @staticmethod
    def passed_on(name, args, inherited):
        """Что команда отдаёт дальше из пришедшего на вход."""
        if not inherited:
            return None
        if inherited[0] == 'download':
            return inherited  # скачанное остаётся скачанным до конца конвейера
        if name == 'tee' or (name in PASS_THROUGH and set(read_files(name, args)) <= {'-'}):
            return inherited
        return None

    # Пути

    def unknown(self):
        """Новый псевдокаталог: cd - без известного прежнего, слишком длинный путь."""
        self.unknowns += 1
        return f'{MARK}/{MARK}{self.unknowns}'

    def git_root(self, cwd):
        if is_unknown(cwd):
            return None
        if cwd not in self.git_roots:
            directory, root = cwd, None
            while True:
                if os.path.exists(os.path.join(directory, '.git')):
                    root = directory
                    break
                parent = os.path.dirname(directory)
                if parent == directory:
                    break
                directory = parent
            self.git_roots[cwd] = root
        return self.git_roots[cwd]

    def expand(self, text, cwd):
        """Текст с раскрытыми метками известных подстановок; None, если значение неизвестно."""
        if MARK not in text:
            return text
        values = {'P': lambda: cwd, 'O': lambda: self.oldpwd, 'H': lambda: os.path.expanduser('~'),
                  'T': lambda: os.environ.get('TMPDIR') or tempfile.gettempdir(),
                  'G': lambda: self.git_root(cwd)}
        parts = text.split(MARK)
        for index in range(1, len(parts), 2):
            value = values[parts[index]]() if parts[index] in values else None
            if value is None:
                return None
            parts[index] = value
        return ''.join(parts)

    def resolve(self, path, cwd=None):
        """Абсолютный путь, псевдопуть неизвестного каталога или None для пустого пути."""
        if not path:
            return None
        cwd = self.cwd if cwd is None else cwd
        key = (path, cwd, self.oldpwd if MARK + 'O' in path else None)
        if key not in self.resolved:
            if len(self.resolved) > 50_000:
                self.resolved.clear()
            self.resolved[key] = self.resolve_uncached(path, cwd)
        return self.resolved[key]

    def resolve_uncached(self, text, cwd):
        path = self.expand(text, cwd)
        if path is None or '$' in path or '`' in path or MARK in path[1:]:
            # Неизвестная переменная или подстановка: псевдопуть по тексту, тот же текст — тот же путь.
            base = '' if text.startswith(('/', '~', '$', '`', MARK)) else cwd.lstrip(MARK)
            return self.bounded(pseudo(base + '/' + text))
        if is_unknown(path):
            return self.bounded(pseudo(path[1:]))
        path = os.path.expanduser(path)
        if not os.path.isabs(path):
            if is_unknown(cwd):
                return self.bounded(pseudo(cwd[1:] + '/' + path))
            path = os.path.join(cwd, path)
        return self.unknown() if too_long(path) else os.path.realpath(path)

    def bounded(self, path):
        return self.unknown() if too_long(path) else path

    def target(self, path):
        """Путь цели записи. При неизвестном каталоге относительную цель, первый компонент которой
        есть в каталоге сессии (public/js/x.js), проверяем от каталога сессии."""
        absolute = self.resolve(path)
        if is_unknown(absolute) and is_unknown(self.cwd) and not path.startswith(('/', '~')) \
                and not any(char in path for char in '$`' + MARK):
            first = os.path.normpath(path).split('/')[0]
            if first not in ('.', '..') and os.path.lexists(os.path.join(self.base_cwd, first)):
                return self.resolve(path, self.base_cwd)
        return absolute

    def is_dir(self, path):
        if path not in self.dirs:
            self.dirs[path] = bool(path) and not is_unknown(path) and os.path.isdir(path)
        return self.dirs[path]

    # Корень и исключения цели

    def root_of(self, absolute):
        """Корень проекта для абсолютного пути: от самого каталога или от его родителя."""
        if absolute not in self.roots:
            start = absolute if self.is_dir(absolute) else os.path.dirname(absolute)
            self.roots[absolute] = project_root(start, self.base_cwd)
        return self.roots[absolute]

    def allow_paths(self, root):
        if root not in self.configs:
            self.configs[root] = config_list(read_config(root), 'allow_vendored_paths')
        return self.configs[root]

    def check_write(self, name, target, stream):
        kind, source, paths = stream or (None, None, ())
        if kind in ('download', 'fetched'):
            self.mark(self.downloaded, target)
            if has_ext(target, ASSET_EXTENSIONS):
                what = f'{name} скачивает файл в проект' if kind == 'download' and name == source \
                    else f'{source} | {name} пишет скачанное в проект' if kind == 'download' \
                    else f'{source} копирует в проект скачанное в этой же команде'
                self.report(self.target(target), what)
        elif kind == 'vendored':
            self.report(self.target(target), f'{source} копирует из node_modules/vendor', skip_vendor=True)
        elif kind == 'drop':
            absolute = self.target(target)
            if not is_unknown(absolute) and any(
                    in_drop_zone(p, self.root_of(absolute), self.session_root, self.zones) for p in paths):
                self.report(absolute, f'{source} копирует в проект файл из временного каталога или загрузок')
        elif kind == 'agent' and MINIFIED_NAME.search(target):
            self.report(self.target(target), f'{name} пишет минифицированный файл')

    def report(self, absolute, what, skip_vendor=False):
        if not absolute or is_unknown(absolute):
            return
        root = self.root_of(absolute)
        if not in_project(absolute, root, self.session_root, self.zones) \
                or is_allowed(absolute, root, self.allow_paths(root)) \
                or (skip_vendor and in_vendor_dir(absolute, root)):
            return
        entry = (what, os.path.relpath(absolute, root))
        if entry not in self.seen:
            self.seen.add(entry)
            self.found.append(entry)

    # Скачанное в этой команде

    def remember(self, collection, path):
        """Запомнить скачанное или распакованное; для ассета и распакованного — и каталоги над ним."""
        if not path:
            return
        collection.add(path)
        self.by_dir.setdefault(os.path.dirname(path), set()).add(path)
        if collection is self.downloaded and not has_ext(path, ASSET_EXTENSIONS):
            return
        directory = path if collection is self.extracted else os.path.dirname(path)
        while directory and directory not in self.fetched_dirs:
            self.fetched_dirs.add(directory)
            parent = os.path.dirname(directory)
            if parent == directory:
                break
            directory = parent

    def mark(self, collection, path):
        """Запомнить путь из команды: и в текущем каталоге, и цель, проверяемую от каталога сессии."""
        for absolute in {self.resolve(path), self.target(path)}:
            self.remember(collection, absolute)

    def under_extracted(self, absolute):
        directory = absolute
        while directory:
            if directory in self.extracted:
                return True
            parent = os.path.dirname(directory)
            if parent == directory:
                break
            directory = parent
        return False

    def fetched(self, absolute, bulk=False):
        """Путь скачан в этой команде или лежит в каталоге, куда распаковали скачанный архив.
        Для копии каталога (bulk) — и каталог, внутри которого лежит скачанный ассет."""
        if not absolute:
            return False
        if absolute in self.downloaded or (self.extracted and self.under_extracted(absolute)):
            return True
        if bulk and absolute in self.fetched_dirs:
            return True
        if not has_glob(absolute):
            return False
        directory = os.path.dirname(absolute)
        if has_glob(directory):
            if len(self.downloaded) + len(self.extracted) > GLOB_LIMIT:
                return True
            candidates = self.downloaded | self.extracted
        else:
            candidates = self.by_dir.get(directory, ())
        return len(candidates) > GLOB_LIMIT or any(fnmatch.fnmatch(d, absolute) for d in candidates)

    def downloaded_archive(self, archive, inherited, root):
        if archive in (None, '-'):
            return bool(inherited) and inherited[0] in ('download', 'fetched')
        absolute = self.resolve(archive)
        return self.fetched(absolute) \
            or (absolute.endswith('.tgz') and os.path.dirname(absolute) in self.packed_dirs) \
            or in_drop_zone(absolute, root, self.session_root, self.zones)

    # Обработчики: (self, имя, аргументы, после | ли, stdin, поток на входе) -> поток на выходе.

    def change_dir(self, new):
        self.oldpwd, self.cwd = self.cwd, new

    def on_cd(self, name, args, *_):
        positional = [a for a in args[1:] if a == '-' or not a.startswith('-')]
        if positional[:1] == ['-']:
            self.change_dir(self.oldpwd or self.unknown())
        else:
            self.change_dir(self.resolve(positional[0] if positional else '~') or self.cwd)  # cd '' — на месте

    def on_pushd(self, name, args, *_):
        positional = [a for a in args[1:] if not a.startswith(('-', '+'))]
        if positional:
            self.dir_stack.append(self.cwd)
            self.change_dir(self.resolve(positional[0]) or self.cwd)

    def on_popd(self, *_):
        if self.dir_stack:
            self.change_dir(self.dir_stack.pop())

    def on_download(self, name, args, *_):
        files, to_stdout, urls = (curl_outputs if name == 'curl' else wget_outputs)(args)
        if all(is_local_url(u) for u in urls):
            return None
        for path in files:
            self.mark(self.downloaded, path)
            if has_ext(path, ASSET_EXTENSIONS):
                self.report(self.target(path), f'{name} скачивает файл в проект')
        return ('download', name, ()) if to_stdout else None

    def on_npm(self, name, args, *_):
        if len(args) < 2 or args[1] != 'pack':
            return None
        options, positional, _ = parse_options(args[1:], *VALUE_OPTIONS['npm'])
        if '--dry-run' in {o for o, _ in options}:
            return None
        if any(not p.startswith(('.', '/', '~')) for p in positional):  # пакет, а не свой каталог
            self.packed_dirs.add(self.resolve(last_value(options, '.', '--pack-destination')))
        return None

    def on_extract(self, name, args, piped, stdin, inherited):
        parts = unzip_extract(args) if name == 'unzip' else tar_extract(args)
        if not parts:
            return None
        destination = self.target(parts[1])
        root = self.session_root if is_unknown(destination) else self.root_of(destination)
        if self.downloaded_archive(parts[0], inherited, root):
            self.mark(self.extracted, parts[1])
            self.report(destination, f'{name} распаковывает скачанный архив в проект')
        return None

    def on_copy(self, name, args, *_):
        sources, target, recursive, into_dir = copy_parts(name, args)
        if not target or REMOTE_TARGET.match(target):
            return None
        destination = self.target(target)
        known = not is_unknown(destination)
        into_dir = into_dir or target.endswith('/') or self.is_dir(destination)
        root = self.root_of(destination) if known else None
        for source in sources:
            absolute = self.resolve(source)
            # mv переносит каталог целиком; каталога из только что распакованного архива ещё нет
            # на диске — имя без расширения считаем каталогом.
            deep = recursive or (name == 'mv' and (
                self.is_dir(absolute)
                or (self.under_extracted(absolute) and '.' not in os.path.basename(absolute))))
            final = os.path.join(destination, os.path.basename(source.rstrip('/'))) if into_dir else destination
            bulk = deep or has_glob(source)
            if vendored_source(source, deep):
                self.report(destination, f'{name} копирует из node_modules/vendor', skip_vendor=True)
            elif self.fetched(absolute, bulk):
                self.remember(self.extracted if deep else self.downloaded, final)
                if bulk or has_ext(source, ASSET_EXTENSIONS) or has_ext(final, ASSET_EXTENSIONS):
                    self.report(destination, f'{name} копирует в проект скачанное в этой же команде')
            elif known and in_drop_zone(absolute, root, self.session_root, self.zones) \
                    and (bulk or has_ext(source, ASSET_EXTENSIONS)):
                self.report(destination, f'{name} копирует в проект файл из временного каталога или загрузок')
        return None

    def on_read(self, name, args, piped, stdin, *_):
        files = [f for f in read_files(name, args) if f != '-']
        if any(vendored_source(f, False) for f in files):
            return 'vendored', name, ()
        paths = [self.resolve(f) for f in files]
        if any(self.fetched(p) for p in paths):
            return 'fetched', name, ()
        drops = [p for f, p in zip(files, paths)
                 if not is_unknown(p) and (has_ext(f, ASSET_EXTENSIONS) or has_glob(f))]
        if drops:
            return 'drop', name, drops  # временный ли это каталог, решает корень цели записи
        if name == 'cat' and not files and not piped and stdin != 'file':
            return 'agent', name, ()  # cat > файл <<EOF — текст вводит агент
        return None

    def on_tee(self, name, args, piped, stdin, *_):
        return ('agent', name, ()) if not piped and stdin != 'file' else None

    def on_text(self, name, *_):
        return 'agent', name, ()

    HANDLERS = {
        'cd': on_cd, 'pushd': on_pushd, 'popd': on_popd,
        'curl': on_download, 'wget': on_download, 'npm': on_npm,
        'tar': on_extract, 'bsdtar': on_extract, 'gtar': on_extract, 'unzip': on_extract,
        'cp': on_copy, 'rsync': on_copy, 'mv': on_copy, 'install': on_copy,
        'cat': on_read, 'head': on_read, 'tail': on_read, 'tee': on_tee,
        'echo': on_text, 'printf': on_text,
    }


# ---------- содержимое файла ----------

def own_names(root):
    """Имя и автор проекта целым словом: собственная шапка с ними — не чужая библиотека."""
    names = set()
    for manifest in ('package.json', 'composer.json'):
        try:
            data = json.loads(read_text(os.path.join(root, manifest)) or 'null')
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue
        authors = data.get('authors') if isinstance(data.get('authors'), list) else []
        for value in [data.get('name'), data.get('author')] + authors:
            if isinstance(value, dict):
                value = value.get('name')
            if not isinstance(value, str):
                continue
            value = re.sub(r'\s*[<(].*$', '', value)  # npm: "Имя <почта> (сайт)"
            for candidate in (value.strip(), value.split('/')[-1].strip()):
                if len(candidate) >= MIN_NAME_LENGTH:
                    names.add(candidate.lower())
    return [re.compile(r'(?<!\w)' + re.escape(name) + r'(?!\w)', re.I) for name in sorted(names)]


def normalized(text):
    return ' '.join(text.split())


def minified_line(line, path):
    """Строка минифицированного кода, а не длинная строка данных (base64, словарь, JSON)."""
    if len(line) <= LONG_LINE:
        return False
    code = STRING.sub('""', line)
    if path.lower().endswith(STYLE_EXTENSIONS):
        code = CSS_URL.sub('url()', code)
        return len(code) > LONG_LINE and code.count('}') >= MIN_CODE_TOKENS
    return len(code) > LONG_LINE and len(JS_KEYWORDS.findall(code)) >= MIN_CODE_TOKENS


def foreign_banner(text, names):
    """Чужая лицензионная шапка: (строка с версией или копирайтом, весь комментарий) или None.

    Чужая — блочный комментарий с /*!, @license или @preserve, в котором есть номер версии
    или это /*!-баннер с копирайтом, и нет имени или автора проекта.
    """
    for match in BLOCK_COMMENT.finditer(text[:BANNER_HEAD]):
        comment = match.group(0)
        if not BANNER_MARK.search(comment):
            continue
        if not (VERSION.search(comment) or (comment.startswith('/*!') and COPYRIGHT.search(comment))):
            continue
        if any(name.search(comment) for name in names):
            continue
        line = next(line for line in comment.split('\n') if VERSION.search(line) or COPYRIGHT.search(line))
        return line.strip(' \t*/!')[:160], normalized(comment)
    return None


def content_findings(path, old, new, names):
    found = []
    banner = foreign_banner(new, names)
    if banner and banner[1] not in normalized(old):
        found.append(('лицензионная шапка сторонней библиотеки', banner[0]))
    old_lines = set(old.split('\n'))
    for line in new.split('\n'):
        if line not in old_lines and minified_line(line, path):
            found.append(('минифицированный код', f'строка из {len(line)} символов: {line[:80]}…'))
            break
    return found


def file_findings(tool_name, tool_input, cwd):
    path = file_path_of(tool_input, cwd)
    if not path:
        return []
    absolute = os.path.realpath(path)
    root = project_root(os.path.dirname(absolute), cwd)
    allow_paths = config_list(read_config(root), 'allow_vendored_paths')
    if not in_project(absolute, root, project_root(cwd, cwd)) or in_vendor_dir(absolute, root) \
            or is_allowed(absolute, root, allow_paths):
        return []
    if tool_name == 'Write' and MINIFIED_NAME.search(absolute):
        return [('минифицированный файл', os.path.relpath(absolute, root))]
    if not has_ext(absolute, CODE_EXTENSIONS):
        return []
    names = own_names(root)
    found = []
    for old, new in edit_pairs(tool_name, tool_input, absolute):
        found += content_findings(absolute, old, new, names)
    return found


# ---------- вход ----------

def check(tool_name, tool_input, cwd):
    if tool_name == 'Bash':
        return BashScan(os.path.realpath(cwd)).run(text_of(tool_input.get('command')))
    if tool_name in ('Write', 'Edit', 'MultiEdit'):
        return file_findings(tool_name, tool_input, cwd)
    return []


def reason(found):
    lines = '\n'.join(f'  - {kind}: {where}' for kind, where in found[:5])
    return (
        'Действие кладёт сторонний код в репозиторий в обход пакетного менеджера:\n' + lines + '\n\n'
        'Библиотеки, шрифты и SDK подключаются только через npm или composer. У скачанного или '
        'скопированного руками файла нет версии и контрольной суммы в lock-файле, он не получает '
        'обновлений и не проходит аудит уязвимостей (npm audit, composer audit), а его лицензия '
        'нигде не учтена.\n'
        'Что делать: npm i <пакет> или composer require <пакет> (в Yii2 — npm-asset/<пакет> через '
        'asset-packagist и AssetBundle::$sourcePath = \'@npm/<пакет>/dist\'); шрифт — @fontsource/<шрифт>. '
        'Если нужной версии нет в реестре, ставь по адресу архива: '
        'npm i https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz — версия и контрольная сумма '
        'попадут в lock-файл. Файлы из node_modules подключай сборкой или AssetBundle, а не копией.\n'
        'Обходить отказ другим инструментом (Write вместо curl, cp вместо Write и т. п.) нельзя. '
        'Если копия действительно нужна, спроси пользователя: исключение вносит он сам в '
        '.claude/third-party-guard.json (allow_vendored_paths).'
    )


def decide(tool_name, tool_input, cwd):
    found = check(tool_name, tool_input, cwd)
    return ('deny', reason(found)) if found else None


def main():
    if IMPORT_ERROR is None:
        run_hook(HOOK_NAME, decide, SWITCHES)
        return
    if any(os.environ.get(name, '').lower() == 'off' for name in SWITCHES):
        return
    print(json.dumps({'hookSpecificOutput': {
        'hookEventName': 'PreToolUse',
        'permissionDecision': 'ask',
        'permissionDecisionReason': f'хук {HOOK_NAME} упал: {type(IMPORT_ERROR).__name__}; '
                                    'проверь действие вручную',
    }}, ensure_ascii=True))


if __name__ == '__main__':
    main()
