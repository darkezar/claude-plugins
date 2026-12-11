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
    репозитория и копию ассетов из временного каталога или ~/Downloads;
  - Bash: *.min.*, текст которого агент вводит сам (echo, printf, cat/tee с heredoc);
  - Write/Edit/MultiEdit: минифицированный бандл (*.min.js, строки длиннее ~1000 символов
    кода) или файл с лицензионной шапкой чужой библиотеки вне node_modules/vendor.

Пропускает npm/yarn/pnpm/composer (в том числе npm i <адрес архива>), скачивание за пределы
проекта (/tmp и т. п.), сборку, минификацию своими инструментами и скрипты из package.json.

Исключения вносит человек в `.claude/third-party-guard.json` (общий файл с third_party_guard,
ищется так же — вверх от правимого файла или рабочего каталога):
  {"allow_vendored_paths": ["www/js_library/**"]}

Переменные окружения:
  PACKAGE_MANAGER_GUARD=off   выключить эту проверку
  THIRD_PARTY_GUARD=off       выключить обе проверки
"""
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
        config_list, edit_pairs, file_path_of, project_root, read_config, read_text, run_hook, text_of,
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
ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
# Слова оболочки перед настоящей командой.
KEYWORDS = {'do', 'then', 'else', 'elif', '!', '{', 'if', 'while', 'until'}
# Обёртки: (короткие опции со значением, длинные опции со значением, позиционных до команды).
WRAPPERS = {
    'command': ('', (), 0), 'builtin': ('', (), 0), 'nohup': ('', (), 0), 'exec': ('a', (), 0),
    'time': ('fo', ('--format', '--output'), 0),
    'env': ('uCS', ('--unset', '--chdir', '--split-string'), 0),
    'nice': ('n', ('--adjustment',), 0),
    'sudo': ('ugCDhprtUT', ('--user', '--group', '--close-from', '--chdir', '--host', '--prompt', '--role',
                            '--type', '--other-user', '--command-timeout'), 0),
    'doas': ('uC', (), 0),
    'timeout': ('sk', ('--signal', '--kill-after'), 1),
    'xargs': ('adEILnPs', ('--arg-file', '--delimiter', '--max-args', '--max-procs', '--max-chars',
                           '--process-slot-var'), 0),
    'stdbuf': ('ioe', ('--input', '--output', '--error'), 0),
}
SHELLS = {'bash', 'sh', 'zsh', 'dash', 'ksh'}
PASS_THROUGH = {'cat', 'tee', 'head', 'tail'}  # отдают дальше то, что пришло на вход
HEREDOC = re.compile(r'''<<-?\s*(['"]?)(\w+)\1[^\n]*\n[\s\S]*?\n\s*\2[ \t]*(?=\n|$)''')

URL_WITH_SCHEME = re.compile(r'^(?:https?|ftp)://', re.I)
# Адрес без схемы, как его понимают curl и wget: host.tld/путь.
HOST_AND_PATH = re.compile(r'^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?::\d+)?/', re.I)
ANY_SCHEME = r'^[a-z][\w+.-]*://'
# Цель копирования на другой машине: scheme://…, host:путь, user@host:путь.
REMOTE_TARGET = re.compile(ANY_SCHEME + r'|^(?:[^/\s@:]+@)?[^/\s:]+:', re.I)

CURL_SHORT_VALUE = 'AbcCdDeEFHKmoPQrtTuUwxXyYz'
CURL_LONG_VALUE = {
    '--output', '--output-dir', '--url', '--header', '--data', '--data-raw', '--data-binary',
    '--data-urlencode', '--data-ascii', '--json', '--form', '--form-string', '--user', '--user-agent',
    '--referer', '--proxy', '--proxy-user', '--request', '--cookie', '--cookie-jar', '--config',
    '--max-time', '--connect-timeout', '--range', '--upload-file', '--write-out', '--cert', '--key',
    '--cacert', '--capath', '--retry', '--retry-delay', '--retry-max-time', '--resolve', '--connect-to',
    '--dump-header', '--trace', '--trace-ascii', '--stderr', '--limit-rate', '--max-filesize',
    '--interface', '--continue-at', '--time-cond', '--oauth2-bearer', '--variable',
}
WGET_SHORT_VALUE = 'OPoaitTwUBeQlARDXI'
WGET_LONG_VALUE = {
    '--output-document', '--directory-prefix', '--output-file', '--append-output', '--input-file',
    '--tries', '--timeout', '--wait', '--waitretry', '--user-agent', '--base', '--execute', '--quota',
    '--level', '--accept', '--reject', '--domains', '--exclude-domains', '--exclude-directories',
    '--include-directories', '--header', '--user', '--password', '--http-user', '--http-password',
    '--referer', '--post-data', '--post-file', '--body-data', '--body-file', '--method', '--load-cookies',
    '--save-cookies', '--ca-certificate', '--certificate', '--private-key', '--limit-rate',
    '--dns-timeout', '--connect-timeout', '--read-timeout',
}
TAR_SHORT_VALUE = 'fCTXbHKNVgFL'
TAR_LONG_VALUE = {
    '--file', '--directory', '--files-from', '--exclude-from', '--exclude', '--transform', '--xform',
    '--strip-components', '--use-compress-program', '--format', '--owner', '--group', '--mode',
    '--blocking-factor', '--newer', '--label', '--listed-incremental', '--warning', '--to-command',
}
TAR_EXTRACT = {'-x', '--extract', '--get'}
UNZIP_LISTING = {'-l', '-t', '-v', '-Z', '-z'}
# Опции со значением у копирующих команд: у каждой свои (-f у rsync — фильтр, у cp — флаг).
COPY_OPTIONS = {
    'cp': ('tS', {'--target-directory', '--suffix', '--no-preserve', '--sparse'}),
    'mv': ('tS', {'--target-directory', '--suffix'}),
    'install': ('tSmog', {'--target-directory', '--suffix', '--mode', '--owner', '--group', '--strip-program'}),
    'rsync': ('efTBM', {
        '--rsh', '--filter', '--exclude', '--include', '--exclude-from', '--include-from', '--files-from',
        '--chmod', '--chown', '--temp-dir', '--compare-dest', '--copy-dest', '--link-dest', '--partial-dir',
        '--backup-dir', '--suffix', '--rsync-path', '--log-file', '--log-file-format', '--password-file',
        '--bwlimit', '--timeout', '--contimeout', '--max-size', '--min-size', '--max-delete', '--block-size',
        '--usermap', '--groupmap', '--out-format', '--remote-option', '--port', '--address', '--sockopts',
        '--modify-window', '--compress-level', '--compress-choice', '--checksum-choice', '--info', '--debug',
        '--iconv', '--skip-compress', '--outbuf', '--stop-after', '--stop-at', '--protocol',
    }),
}
RECURSIVE_FLAGS = {'-r', '-R', '-a', '--recursive', '--archive'}
NPM_SHORT_VALUE = 'w'
NPM_LONG_VALUE = {'--pack-destination', '--workspace', '--registry', '--tag'}
READ_SHORT_VALUE = {'head': 'nc', 'tail': 'nc', 'cat': ''}

STRING = re.compile(r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`''')
CSS_URL = re.compile(r'url\([^)]*\)', re.I)
# Только слова управления: null, undefined, void, typeof часты и в данных.
JS_KEYWORDS = re.compile(r'\b(?:function|return|var|let|const|if|else|for|while|this|new|'
                         r'throw|try|catch|switch|case|break)\b')
BLOCK_COMMENT = re.compile(r'/\*[\s\S]*?(?:\*/|$)')
BANNER_MARK = re.compile(r'^/\*!|@license(?![\w-])|@preserve(?![\w-])', re.I)
VERSION = re.compile(r'\bv?\d+\.\d+')
COPYRIGHT = re.compile(r'\(c\)|©|copyright', re.I)


# ---------- пути ----------

def temp_roots():
    roots = {'/tmp', '/var/tmp', '/dev', os.path.realpath(tempfile.gettempdir())}
    if os.environ.get('TMPDIR'):
        roots.add(os.path.realpath(os.environ['TMPDIR']))
    return roots


def downloads_dir():
    return os.path.realpath(os.path.expanduser('~/Downloads'))


def resolve(path, cwd):
    """Абсолютный путь или None, если в нём неизвестная переменная или подстановка."""
    if not path:
        return None
    path = os.path.expandvars(os.path.expanduser(path))
    if '$' in path or '`' in path:
        return None
    return os.path.realpath(os.path.join(cwd, path))


def within(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


def in_project(path, root):
    """Путь в проекте; временные каталоги — вне его, если сам проект не лежит во временном."""
    if not path or not within(path, root):
        return False
    return not any(within(path, t) and not within(root, t) for t in temp_roots())


def in_drop_zone(path, root):
    """Временный каталог или ~/Downloads вне проекта: туда кладут скачанное."""
    return bool(path) and not within(path, root) \
        and any(within(path, place) for place in temp_roots() | {downloads_dir()})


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
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ''
    try:
        raw = list(lexer)
    except ValueError:
        raw = line.split()
    result = []
    for token in raw:
        if token and set(token) <= PUNCTUATION and token not in OPERATORS:
            result += split_operators(token)
        else:
            result.append(token)
    return result


def events(command):
    """Простые команды по порядку: ('cmd', слова, после | ли) и ('(' | ')', [], False)."""
    command = HEREDOC.sub(lambda m: m.group(0).split('\n', 1)[0], command)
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
        short, long, skip = WRAPPERS[name]
        _, _, index = parse_options(args, short, long, stop_at_positional=True)
        args = args[index + skip:]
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
    options, positional, _ = parse_options(args, CURL_SHORT_VALUE, CURL_LONG_VALUE)
    urls = [p for p in positional if is_url(p)] + option_values(options, '--url')
    outputs = option_values(options, '-o', '--output')
    if any(name in ('-O', '--remote-name', '--remote-name-all') for name, _ in options):
        outputs += [url_basename(u) for u in urls]
    out_dir = last_value(options, '', '--output-dir')
    to_stdout = '-' in outputs or not outputs
    return [os.path.join(out_dir, o) for o in outputs if o != '-'], to_stdout, urls


def wget_outputs(args):
    """(файлы, куда пишет wget; пишет ли в stdout; адреса)."""
    options, positional, _ = parse_options(args, WGET_SHORT_VALUE, WGET_LONG_VALUE)
    urls = [p for p in positional if is_url(p)]
    document = last_value(options, None, '-O', '--output-document')
    if document == '-':
        return [], True, urls
    if document:
        return [document], False, urls
    prefix = last_value(options, '', '-P', '--directory-prefix')
    return [os.path.join(prefix, url_basename(u)) for u in urls], False, urls


def tar_extract(args):
    """(архив или None для stdin, каталог) для распаковки tar; None, если это не распаковка."""
    rest, options = list(args[1:]), []
    if rest and re.fullmatch(r'[A-Za-z]+', rest[0]):  # старый стиль: tar xzf архив
        for letter in rest.pop(0):
            value = rest.pop(0) if letter in TAR_SHORT_VALUE and rest else None
            options.append(('-' + letter, value))
    options += parse_options([args[0]] + rest, TAR_SHORT_VALUE, TAR_LONG_VALUE)[0]
    if not TAR_EXTRACT & {name for name, _ in options}:
        return None
    return last_value(options, None, '-f', '--file'), last_value(options, '.', '-C', '--directory')


def unzip_extract(args):
    options, positional, _ = parse_options(args, 'dxP')
    if UNZIP_LISTING & {name for name, _ in options} or not positional:
        return None
    return positional[0], last_value(options, '.', '-d')


def copy_parts(name, args):
    """(источники, назначение, рекурсивно ли) для cp/rsync/mv/install."""
    short, long = COPY_OPTIONS[name]
    options, positional, _ = parse_options(args, short, long)
    recursive = name in ('cp', 'rsync') and any(o in RECURSIVE_FLAGS for o, _ in options)
    target = last_value(options, None, '-t', '--target-directory') if name != 'rsync' else None
    if target is None and len(positional) >= 2:
        return positional[:-1], positional[-1], recursive
    return positional, target, recursive


def vendored_source(path, recursive, renaming=False):
    """Источник из node_modules/vendor, копия которого — сторонний код в обход менеджера.

    Каталог целиком (cp -r node_modules …) — тоже копия; mv node_modules <имя> — переименование.
    """
    parts = path.replace(os.sep, '/').split('/')
    for marker in ('node_modules', 'vendor'):
        if marker not in parts:
            continue
        inside = [p for p in parts[len(parts) - parts[::-1].index(marker):] if p]
        if not inside:
            return recursive and not renaming
        if marker == 'vendor' and has_ext(path, VENDOR_CONFIG_EXTENSIONS):
            return False
        return has_ext(path, ASSET_EXTENSIONS) or recursive or has_glob(path)
    return False


def read_files(name, args):
    """Файлы, которые читают cat/head/tail ('-' — stdin)."""
    return parse_options(args, READ_SHORT_VALUE[name], {'--lines', '--bytes'})[1]


def tee_files(args):
    return parse_options(args)[1]


class BashScan:
    """Проход по простым командам Bash: текущий каталог, стек pushd, подоболочки и то,
    откуда идут данные в конвейере (скачаны, взяты из пакетов, введены агентом)."""

    def __init__(self, cwd, root, allow_paths):
        self.cwd, self.root, self.allow_paths = cwd, root, allow_paths
        self.found = []
        self.dir_stack, self.subshells = [], []
        self.downloaded, self.packed_dirs = set(), set()
        self.stream = None  # (вид, команда-источник) для следующей команды конвейера

    def run(self, command):
        for kind, words, piped in events(command):
            if kind == '(':
                self.subshells.append((self.cwd, list(self.dir_stack)))
                self.stream = None
            elif kind == ')':
                if self.subshells:
                    self.cwd, self.dir_stack = self.subshells.pop()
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
        saved = self.cwd, list(self.dir_stack), list(self.subshells)
        self.run(script)
        self.cwd, self.dir_stack, self.subshells = saved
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

    def check_write(self, name, target, stream):
        kind, source = stream or (None, None)
        if kind == 'download':
            self.mark_downloaded(target)
            if has_ext(target, ASSET_EXTENSIONS):
                what = f'{name} скачивает файл в проект' if name == source \
                    else f'{source} | {name} пишет скачанное в проект'
                self.report_if_in_project(target, what)
        elif kind == 'vendored':
            self.report_if_in_project(target, f'{source} копирует из node_modules/vendor', skip_vendor=True)
        elif kind == 'drop':
            self.report_if_in_project(target, f'{source} копирует в проект файл из временного каталога или загрузок')
        elif kind == 'agent' and MINIFIED_NAME.search(target):
            self.report_if_in_project(target, f'{name} пишет минифицированный файл')

    def report_if_in_project(self, path, what, skip_vendor=False):
        absolute = resolve(path, self.cwd)
        if not absolute or not in_project(absolute, self.root) \
                or is_allowed(absolute, self.root, self.allow_paths) \
                or (skip_vendor and in_vendor_dir(absolute, self.root)):
            return
        entry = (what, os.path.relpath(absolute, self.root))
        if entry not in self.found:
            self.found.append(entry)

    def mark_downloaded(self, path):
        absolute = resolve(path, self.cwd)
        if absolute:
            self.downloaded.add(absolute)

    def from_drop_zone(self, path, recursive):
        """Ассеты, каталог или glob из временного каталога или ~/Downloads."""
        return in_drop_zone(resolve(path, self.cwd), self.root) \
            and (has_ext(path, ASSET_EXTENSIONS) or recursive or has_glob(path))

    def downloaded_archive(self, archive, inherited):
        if archive in (None, '-'):
            return bool(inherited) and inherited[0] == 'download'
        absolute = resolve(archive, self.cwd)
        return bool(absolute) and (
            absolute in self.downloaded
            or (absolute.endswith('.tgz') and os.path.dirname(absolute) in self.packed_dirs)
            or in_drop_zone(absolute, self.root))

    # Обработчики: (self, имя, аргументы, после | ли, stdin, поток на входе) -> поток на выходе.

    def on_cd(self, name, args, *_):
        if args[1:] == ['-']:
            return  # cd - : прежний каталог не отслеживаем, остаёмся где были
        positional = [a for a in args[1:] if not a.startswith('-')]
        self.cwd = resolve(positional[0] if positional else '~', self.cwd) or self.cwd

    def on_pushd(self, name, args, *_):
        positional = [a for a in args[1:] if not a.startswith(('-', '+'))]
        moved = resolve(positional[0], self.cwd) if positional else None
        if moved:
            self.dir_stack.append(self.cwd)
            self.cwd = moved

    def on_popd(self, *_):
        if self.dir_stack:
            self.cwd = self.dir_stack.pop()

    def on_download(self, name, args, *_):
        files, to_stdout, urls = (curl_outputs if name == 'curl' else wget_outputs)(args)
        if all(is_local_url(u) for u in urls):
            return None
        for path in files:
            self.mark_downloaded(path)
            if has_ext(path, ASSET_EXTENSIONS):
                self.report_if_in_project(path, f'{name} скачивает файл в проект')
        return ('download', name) if to_stdout else None

    def on_npm(self, name, args, *_):
        if len(args) < 2 or args[1] != 'pack':
            return None
        options, positional, _ = parse_options(args[1:], NPM_SHORT_VALUE, NPM_LONG_VALUE)
        if '--dry-run' in {o for o, _ in options}:
            return None
        if any(not p.startswith(('.', '/', '~')) for p in positional):  # пакет, а не свой каталог
            destination = resolve(last_value(options, '.', '--pack-destination'), self.cwd)
            if destination:
                self.packed_dirs.add(destination)
        return None

    def on_extract(self, name, args, piped, stdin, inherited):
        parts = unzip_extract(args) if name == 'unzip' else tar_extract(args)
        if parts and self.downloaded_archive(parts[0], inherited):
            self.report_if_in_project(parts[1], f'{name} распаковывает скачанный архив в проект')
        return None

    def on_copy(self, name, args, *_):
        sources, target, recursive = copy_parts(name, args)
        if not target or REMOTE_TARGET.match(target):
            return None
        for source in sources:
            absolute = resolve(source, self.cwd)
            deep = recursive or (name == 'mv' and bool(absolute) and os.path.isdir(absolute))
            if vendored_source(source, deep, renaming=name == 'mv'):
                self.report_if_in_project(target, f'{name} копирует из node_modules/vendor', skip_vendor=True)
            elif self.from_drop_zone(source, deep):
                self.report_if_in_project(
                    target, f'{name} копирует в проект файл из временного каталога или загрузок')
        return None

    def on_read(self, name, args, piped, stdin, *_):
        files = [f for f in read_files(name, args) if f != '-']
        if any(vendored_source(f, False) for f in files):
            return 'vendored', name
        if any(self.from_drop_zone(f, False) for f in files):
            return 'drop', name
        if name == 'cat' and not files and not piped and stdin != 'file':
            return 'agent', name  # cat > файл <<EOF — текст вводит агент
        return None

    def on_tee(self, name, args, piped, stdin, *_):
        return ('agent', name) if not piped and stdin != 'file' else None

    def on_text(self, name, *_):
        return 'agent', name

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
    if not in_project(absolute, root) or in_vendor_dir(absolute, root) \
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
        root = project_root(cwd, cwd)
        allow_paths = config_list(read_config(root), 'allow_vendored_paths')
        return BashScan(os.path.realpath(cwd), root, allow_paths).run(text_of(tool_input.get('command')))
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
    }}, ensure_ascii=False))


if __name__ == '__main__':
    main()
