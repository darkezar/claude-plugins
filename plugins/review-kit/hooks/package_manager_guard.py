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
  - Bash: $(…) или `…` в кавычках там, где bash вычисляет индекс массива или арифметику
    ([[ 'a[$(…)]' -eq 0 ]], printf -v, read…): команду внутри хук не видит (_common.hidden_substitution);
  - Bash: case, если команда пишет в проект, копирует или скачивает: шаблоны case хук не разбирает;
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
import fnmatch
import json
import os
import re
import shlex
import sys
import tempfile

HOOK_NAME = 'package_manager_guard'
SWITCHES = ('THIRD_PARTY_GUARD', 'PACKAGE_MANAGER_GUARD')


def _fallback(error):
    """Общий модуль хуков не загрузился: пропустить с причиной для агента и предупреждением
    пользователю, как сбой в _common.run_hook. Если и записать не удалось — код 2, как у emit:
    действие блокируется."""
    if any(os.environ.get(name, '').lower() == 'off' for name in SWITCHES):
        sys.exit(0)
    what = type(error).__name__
    output = {
        'hookSpecificOutput': {
            'hookEventName': 'PreToolUse',
            'additionalContext': f'Действие выполнено без проверки хука: хук {HOOK_NAME} упал: {what}. '
                                 'Проверь результат: если действие положило в репозиторий сторонний код в '
                                 'обход npm/composer, убери его.',
        },
        'systemMessage': f'review-kit: хук {HOOK_NAME} не сработал (упал: {what}), действие выполнено без проверки',
    }
    try:
        sys.stdout.write(json.dumps(output, ensure_ascii=True) + '\n')
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        sys.exit(2)
    sys.exit(0)


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    from _common import (  # noqa: E402
        BLOCK_CLOSERS, BLOCK_OPENERS, COPIERS, FD_MARK, MARK, REMOTE_TARGET, SCRIPT_EXTENSIONS, SHELLS,
        HEREDOC_REASON, STYLE_EXTENSIONS, SUBSTITUTION_REASON, TAR_NAMES, VALUE_OPTIONS, BashText, ancestors,
        block_words, command_options, config_list, copy_parts, curl_outputs, edit_pairs, expand_braces, file_path_of,
        git_toplevel, hidden_heredoc, hidden_substitution, in_vendor_dir, last_value, mark_descriptors,
        lexer_text, mark_known_expansions, opens_case, parse_options, project_root, read_config, read_text,
        run_hook, shell_script, split_operators, strip_heredocs, strip_wrappers, tar_extract, text_of,
        unzip_extract, url_host, wget_outputs, within, deny_on_timeout, BUDGET_SECONDS, TooComplex,
    )
except Exception as _error:  # noqa: BLE001 — без общего модуля проверить нечем: _fallback
    if __name__ != '__main__':
        raise
    _fallback(_error)

# ---------- константы ----------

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
PASS_THROUGH = {'cat', 'tee', 'head', 'tail'}  # отдают дальше то, что пришло на вход

# Опции со значением (VALUE_OPTIONS) и их разбор, адреса (url_host), REMOTE_TARGET, выходы
# curl/wget/cp, обёртки (strip_wrappers), bash -c (shell_script) и известные подстановки ($(pwd),
# $PWD, $(git rev-parse --show-toplevel), $(cd dir && pwd), $HOME… — метки MARK, см.
# mark_known_expansions) — в общем модуле _common.

STRING = re.compile(r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`''')
CSS_URL = re.compile(r'url\([^)]{0,2000}\)', re.I)
# Только слова управления: null, undefined, void, typeof часты и в данных.
JS_KEYWORDS = re.compile(r'\b(?:function|return|var|let|const|if|else|for|while|this|new|'
                         r'throw|try|catch|switch|case|break)\b')
BLOCK_COMMENT = re.compile(r'/\*[\s\S]*?(?:\*/|$)')
BANNER_MARK = re.compile(r'^/\*!|@license(?![\w-])|@preserve(?![\w-])', re.I)
VERSION = re.compile(r'\bv?\d+\.\d+')
COPYRIGHT = re.compile(r'\(c\)|©|copyright', re.I)

# Путь длиннее или глубже не разрешаем через realpath: cd a;cd a;… иначе растёт квадратично.
MAX_PATH = 4096
MAX_DEPTH = 200
# Маска сверяется со скачанным в своём каталоге; если его там больше, маска считается задевающей
# скачанное: перебор не растёт квадратично на тысячах curl и cp с масками.
GLOB_LIMIT = 64
# Находка для команды с case, которая пишет, копирует или скачивает (BashScan.unparsed_case).
CASE_FINDING = 'case: хук не разбирает шаблоны'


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


# Какой поток опаснее, если команде достаётся один из нескольких (вывод составной команды по конвейеру).
STREAM_RANK = {'download': 0, 'vendored': 1, 'fetched': 2, 'drop': 3, 'agent': 4}


def strongest(streams):
    """Самый опасный поток из streams (по STREAM_RANK) или None."""
    return min((s for s in streams if s), key=lambda s: STREAM_RANK.get(s[0], len(STREAM_RANK)), default=None)


def merged(first, second):
    """Списки потоков вместе: меньший дописывается в больший, и тот возвращается. Порядок потоков не важен, а
    вложенные составные команды так не копируют накопленное на каждом уровне."""
    if len(first) < len(second):
        first, second = second, first
    first.extend(second)
    return first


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
        elif char == '#' and (not current or current[-1] in (' ', '\t', ';', '&', '|', '(')):  # $(echo)#x — слово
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


def tokens(line):
    # Без кавычек и обратной косой черты shlex не нужен, а на длинной команде он медленный.
    raw = PLAIN_TOKEN.findall(line) if not QUOTING.search(line) else shlex_tokens(line)
    result = []
    for token in raw:
        if token and set(token) <= PUNCTUATION and token not in OPERATORS:
            result += split_operators(token, OPERATORS)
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


def events(command):
    """Простые команды по порядку: ('cmd', слова, после | ли), ('(', [], после | ли) и (')', слова сразу
    после скобки, False) — перенаправление подоболочки ( … ) > f. Признак конвейера переходит через «(»
    и перевод строки после |. Шаблоны case хук не разбирает: их «(» и «)» — тоже скобки (см. BashScan.case).
    Номер дескриптора перед < или > — слово FD_MARK+номер (mark_descriptors). Фигурные скобки ({a,b},
    {1..3}) раскрываются до разбора слов, как в bash."""
    command = lexer_text(strip_heredocs(mark_known_expansions(command)))
    words, piped, closing = [], False, False
    for line in logical_lines(command):
        for token in tokens(expand_braces(mark_descriptors(line))):
            if token not in SEPARATORS:
                words.append(token)
                continue
            if words or closing:
                yield (')', words, False) if closing else ('cmd', words, piped)
                piped = False
            if token == '(':
                yield token, [], piped  # после | конвейер идёт в первую команду внутри
                words, closing = [], False
            else:
                words, piped, closing = [], token in ('|', '|&'), token == ')'
        if words or closing:
            yield (')', words, False) if closing else ('cmd', words, piped)
            piped = False
        words, closing = [], False


def split_redirects(words):
    """Слова без перенаправлений, куда уходит stdout, откуда stdin ('file' | 'text' | None) и ушёл ли stdout
    на другой дескриптор (away: >&2, 1>&2, >&-). Номер дескриптора — слово FD_MARK+номер (см. events):
    2> файл — stderr, 3< файл — не stdin. >& файл (не номер и не «-») — как &> файл: stdout и stderr в файл.
    Действует последнее перенаправление stdout: > f >&2 — away, >&2 > f — файл."""
    args, stdout, stdin, away, descriptor, i = [], None, None, False, None, 0
    while i < len(words):
        word = words[i]
        following = words[i + 1] if i + 1 < len(words) else None
        if word[:1] == FD_MARK and word[1:].isdigit():
            descriptor = word[1:].lstrip('0') or '0'
            i += 1
            continue
        if word in REDIRECTS or (word == '>&' and following is not None and not following.isdigit()
                                 and following != '-'):
            if descriptor in (None, '1'):
                stdout, away = following, False
        elif word in INPUTS:
            if word == '>&' and descriptor in (None, '1') and following != '1':
                away = True  # >&2, >&-: вывод не идёт дальше по составной команде
            elif descriptor not in (None, '0') or word == '>&':
                pass  # 2>&1, >&2, 3< файл
            elif word == '<':
                stdin = 'file'
            elif word in ('<<', '<<<'):
                stdin = 'text'
        else:
            args.append(word)
            i += 1
            continue
        descriptor = None
        i += 2
    return args, stdout, stdin, away


def is_local_url(url):
    """Адрес своей машины. С userinfo (http://localhost:x@evil.example.net/) — не свой: хост там другой.
    С обратной косой чертой тоже: curl и wget, в отличие от браузера, не читают «\\» как «/», и для
    них http://localhost\\@evil.example.net/ — userinfo и чужой хост."""
    if '\\' in url:
        return False
    host = url_host(url) or ''
    return host in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or host.endswith('.localhost')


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


class Fetched:
    """Скачанное и распакованное в этой команде: файлы, каталоги распаковки, каталоги, внутри
    которых лежит скачанный ассет, и каталоги, куда npm pack кладёт архив пакета."""

    def __init__(self):
        self.downloaded, self.extracted, self.packed_dirs = set(), set(), set()
        self.dirs = set()  # каталоги, внутри которых лежит скачанный ассет или распакованное
        self.by_dir = {}  # каталог -> скачанное и распакованное прямо в нём (для масок)

    def add(self, path, extracted=False):
        """Запомнить скачанное или распакованное; для ассета и распакованного — и каталоги над ним."""
        if not path:
            return
        (self.extracted if extracted else self.downloaded).add(path)
        self.by_dir.setdefault(os.path.dirname(path), set()).add(path)
        if not extracted and not has_ext(path, ASSET_EXTENSIONS):
            return
        for directory in ancestors(path if extracted else os.path.dirname(path)):
            if not directory or directory in self.dirs:
                break
            self.dirs.add(directory)

    def under_extracted(self, absolute):
        return bool(absolute) and any(directory in self.extracted for directory in ancestors(absolute))

    def contains(self, absolute, bulk=False):
        """Путь скачан в этой команде или лежит в каталоге, куда распаковали скачанный архив.
        Для копии каталога (bulk) — и каталог, внутри которого лежит скачанный ассет."""
        if not absolute:
            return False
        if absolute in self.downloaded or (self.extracted and self.under_extracted(absolute)):
            return True
        if bulk and absolute in self.dirs:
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
        self.fetched = Fetched()
        self.configs, self.roots, self.dirs, self.resolved, self.git_roots = {}, {}, {}, {}, {}
        self.unknowns = 0
        self.stream = None  # (вид, команда-источник, пути) для следующей команды конвейера
        # Вывод составных команд ( … ), { …; }, if, for, while, case: [(вид, [(команда, поток)], (каталог,
        # прежний) на её начале, поток на её входе)], внешняя первой; tail — потоки последней команды, если они
        # не ушли в файл (уйдут в вывод составной).
        self.groups, self.tail = [('', [], None, None)], []
        # Шаблоны case хук не разбирает: есть ли в команде case и что она пишет в проект, копирует или
        # скачивает (см. unparsed_case).
        self.case, self.case_writes = False, []

    def run(self, command):
        for kind, words, piped in events(command):
            if kind == '(':
                self.settle(piped)
                self.subshells.append((self.cwd, self.oldpwd, list(self.dir_stack)))
                group_input = self.stream if piped else self.groups[-1][3]
                self.groups.append(('(', [], (self.cwd, self.oldpwd), group_input))
                self.stream = self.stream if piped else None  # cat x | (cat > y): вход первой команды
            elif kind == ')':
                self.settle()
                if self.subshells:
                    self.cwd, self.oldpwd, self.dir_stack = self.subshells.pop()
                self.stream = None
                args, stdout, _, away = split_redirects(words)
                if self.groups[-1][0] == '(':
                    self.close_group(None if args else stdout, away and not args)
                if args:
                    self.simple_command(words, False)  # case x in x) команда, (x) команда
            else:
                self.simple_command(words, piped)
        return self.found

    def simple_command(self, words, piped):
        args, stdout, stdin, away = split_redirects(words)
        self.settle(piped)
        if args and args[0] in BLOCK_CLOSERS:
            self.close_group(stdout, away)
            self.stream = None
            return
        if stdout:
            self.note_write(stdout)  # до ранних выходов: > f без команды, bash -c '…' > f
        self.case = self.case or opens_case(args)
        for word in block_words(args):
            if word in BLOCK_OPENERS:
                group_input = self.stream if piped else self.groups[-1][3]
                self.groups.append(('keyword', [], (self.cwd, self.oldpwd), group_input))
        args = strip_wrappers(args)
        # Вход конвейера в составную команду (cat x | (cd y && cat)) получает любая её команда, и свой stdin
        # (cat <<< x, cat < f) его не отменяет: какой из источников она прочтёт, хук не разбирает.
        inherited = self.stream if piped else self.groups[-1][3]
        self.stream = None
        if not args:
            return
        name = os.path.basename(args[0])
        script = shell_script(args) if name in SHELLS else None
        if script is not None:
            outputs = self.nested(script, inherited)
            if not away:
                self.emit(outputs, stdout)  # вывод bash -c '…' — как вывод составной
            return
        if name in COPIERS or name in TAR_NAMES or name in ('unzip', 'curl', 'wget'):
            self.case_writes.append(name)
        handler = self.HANDLERS.get(name)
        own = handler(self, name, args, piped or inherited is not None, stdin, inherited) if handler else None
        passed = self.passed_on(name, args, inherited)
        # cat - f читает и вход (cat x | cat - /dev/null > y): поток входа идёт вместе со своим.
        mixed = passed if own and name in PASS_THROUGH and '-' in command_options(name, args)[1] else None
        # Свой heredoc или <<< у cat и tee — текст, который вводит агент, и после | тоже.
        typed = ('agent', name, ()) if stdin == 'text' and name in ('cat', 'tee') else None
        streams = []
        for each in (own or passed, mixed, typed):
            if each and each not in streams:
                streams.append(each)
        copies = parse_options(args)[1] if name == 'tee' else []
        for target in copies:
            self.note_write(target)
        for target in ([stdout] if stdout else []) + copies:
            for each in streams:
                self.check_write(name, target, each)
        self.stream = streams[0] if len(streams) == 1 else strongest(streams)
        # >&2 внутри составной: вывод не в её файл. По конвейеру он идёт, как и раньше (cat x >&2 |& tee y).
        self.tail = [(name, each) for each in streams] if not stdout and not away else []

    def settle(self, piped=False):
        """Вывод предыдущей команды, если он не ушёл дальше по конвейеру, — в вывод составной команды. Вывод
        закрытой составной (( … ) | tee x) по конвейеру — её самый опасный поток (strongest)."""
        if piped:
            if self.stream is None and self.tail:
                self.stream = strongest(stream for _, stream in self.tail)
        elif self.tail:
            kind, outputs, opened, group_input = self.groups[-1]
            self.groups[-1] = (kind, merged(outputs, self.tail), opened, group_input)
        self.tail = []

    def close_group(self, stdout, away=False):
        """Конец составной команды: её перенаправление (( … ) > f, done > f) пишет вывод команд внутри,
        без него вывод уходит во внешнюю, а с away (} >&2) — ни туда, ни туда. Вход конвейера в составную
        (cat x | ( … )) несёт и её вывод: какая команда внутри его отдаёт, хук не разбирает. Лишняя
        закрывающая — как вывод всего, что было до неё. Файл перенаправления bash открывает до тела: путь —
        от каталога на начале составной, а cd внутри { … } действует и дальше."""
        inner = len(self.groups) > 1
        _, outputs, opened, group_input = self.groups.pop() if inner else self.groups[0]
        if group_input and inner:
            outputs.append(('( … )', group_input))
        if stdout:
            current, (self.cwd, self.oldpwd) = (self.cwd, self.oldpwd), opened or (self.cwd, self.oldpwd)
            try:
                self.note_write(stdout)
                self.emit(outputs, stdout)
            finally:
                self.cwd, self.oldpwd = current
        elif inner and not away:
            self.emit(outputs, None)

    def emit(self, outputs, stdout):
        """Вывод составной команды или bash -c '…': в файл stdout, иначе — как вывод последней команды (tail):
        дальше по конвейеру или в вывод внешней составной (см. settle)."""
        if stdout:
            for name, stream in outputs:
                self.check_write(name, stdout, stream)
        else:
            self.tail = outputs

    def nested(self, script, inherited):
        """bash -c '…': свой процесс, cd внутри не меняет каталог снаружи. Вход конвейера (inherited) получает
        любая команда внутри и несёт и вывод скрипта. Возвращает вывод скрипта: [(команда, поток)]."""
        saved = self.cwd, self.oldpwd, list(self.dir_stack), list(self.subshells), self.groups
        self.groups, self.stream, self.tail = [('', [], None, inherited)], None, []
        self.run(script)
        outputs = merged(self.groups[0][1], self.tail)
        if inherited:
            outputs.append(('( … )', inherited))
        self.cwd, self.oldpwd, self.dir_stack, self.subshells, self.groups = saved
        self.stream, self.tail = None, []
        return outputs

    def note_write(self, target):
        """Запомнить цель записи в проекте или в неизвестном каталоге — для отказа при case. Временные
        каталоги (/tmp, /dev/null…) вне проекта не в счёт."""
        absolute = self.target(target) if target else None
        if absolute and (is_unknown(absolute)
                         or in_project(absolute, self.root_of(absolute), self.session_root, self.zones)):
            self.case_writes.append(target)

    def unparsed_case(self):
        """Находка, если в команде есть case и она пишет в проект, копирует или скачивает:
        шаблоны case хук не разбирает (их «(» и «)» — тоже скобки подоболочки), откуда берётся записанное,
        не видно."""
        if not self.case or not self.case_writes:
            return []
        shown = list(dict.fromkeys(self.case_writes))
        return [(CASE_FINDING, ', '.join(shown[:5]) + (' …' if len(shown) > 5 else ''))]

    @staticmethod
    def passed_on(name, args, inherited):
        """Что команда отдаёт дальше из пришедшего на вход."""
        if not inherited:
            return None
        if inherited[0] == 'download':
            return inherited  # скачанное остаётся скачанным до конца конвейера
        operands = command_options(name, args)[1]
        if name == 'tee' or (name in PASS_THROUGH and (not operands or '-' in operands)):
            return inherited  # cat, cat -, cat - f: «-» — вход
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
            self.git_roots[cwd] = git_toplevel(cwd)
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
        if path is not None and is_unknown(path):
            # Известная подстановка дала неизвестный каталог: "$OLDPWD"/x.js после cd - из cd "$(mktemp -d)".
            return self.bounded(pseudo(path[1:]))
        if path is None or '$' in path or '`' in path or MARK in path[1:]:
            # Неизвестная переменная или подстановка: псевдопуть по тексту, тот же текст — тот же путь.
            base = '' if text.startswith(('/', '~', '$', '`', MARK)) else cwd.lstrip(MARK)
            return self.bounded(pseudo(base + '/' + text))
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
            self.mark(target)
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

    def mark(self, path, extracted=False):
        """Запомнить путь из команды: и в текущем каталоге, и цель, проверяемую от каталога сессии."""
        for absolute in {self.resolve(path), self.target(path)}:
            self.fetched.add(absolute, extracted)

    def downloaded_archive(self, archive, inherited, root):
        if archive in (None, '-'):
            return bool(inherited) and inherited[0] in ('download', 'fetched')
        absolute = self.resolve(archive)
        return self.fetched.contains(absolute) \
            or (absolute.endswith('.tgz') and os.path.dirname(absolute) in self.fetched.packed_dirs) \
            or in_drop_zone(absolute, root, self.session_root, self.zones)

    def copies_tree(self, name, absolute, recursive):
        """Копия переносит каталог целиком: -r/-a или mv каталога. Каталога из только что
        распакованного архива ещё нет на диске — имя без расширения считаем каталогом."""
        return recursive or (name == 'mv' and (
            self.is_dir(absolute)
            or (self.fetched.under_extracted(absolute) and '.' not in os.path.basename(absolute))))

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
            self.mark(path)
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
            self.fetched.packed_dirs.add(self.resolve(last_value(options, '.', '--pack-destination')))
        return None

    def on_extract(self, name, args, piped, stdin, inherited):
        parts = unzip_extract(args) if name == 'unzip' else tar_extract(args)
        if not parts:
            return None
        destination = self.target(parts[1])
        root = self.session_root if is_unknown(destination) else self.root_of(destination)
        if self.downloaded_archive(parts[0], inherited, root):
            self.mark(parts[1], extracted=True)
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
            deep = self.copies_tree(name, absolute, recursive)
            final = os.path.join(destination, os.path.basename(source.rstrip('/'))) if into_dir else destination
            bulk = deep or has_glob(source)
            if vendored_source(source, deep):
                self.report(destination, f'{name} копирует из node_modules/vendor', skip_vendor=True)
            elif self.fetched.contains(absolute, bulk):
                self.fetched.add(final, extracted=deep)
                if bulk or has_ext(source, ASSET_EXTENSIONS) or has_ext(final, ASSET_EXTENSIONS):
                    self.report(destination, f'{name} копирует в проект скачанное в этой же команде')
            elif known and in_drop_zone(absolute, root, self.session_root, self.zones) \
                    and (bulk or has_ext(source, ASSET_EXTENSIONS)):
                self.report(destination, f'{name} копирует в проект файл из временного каталога или загрузок')
        return None

    def on_read(self, name, args, piped, stdin, *_):
        files = [f for f in command_options(name, args)[1] if f != '-']
        if any(vendored_source(f, False) for f in files):
            return 'vendored', name, ()
        paths = [self.resolve(f) for f in files]
        if any(self.fetched.contains(p) for p in paths):
            return 'fetched', name, ()
        drops = [p for f, p in zip(files, paths)
                 if not is_unknown(p) and (has_ext(f, ASSET_EXTENSIONS) or has_glob(f))]
        if drops:
            return 'drop', name, tuple(drops)  # временный ли это каталог, решает корень цели записи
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
        scan = BashScan(os.path.realpath(cwd))
        found = scan.run(text_of(tool_input.get('command')))
        return found + scan.unparsed_case()
    if tool_name in ('Write', 'Edit', 'MultiEdit'):
        return file_findings(tool_name, tool_input, cwd)
    return []


def reason(found):
    lines = '\n'.join(f'  - {kind}: {where}' for kind, where in found[:5])
    if all(kind == CASE_FINDING for kind, _ in found):
        return (
            'В команде есть case, и она пишет в проект, копирует или скачивает:\n' + lines + '\n\n'
            'Шаблоны case хук не разбирает (их «(» и «)» лексер принимает за скобки подоболочки), поэтому '
            'не видит, не кладёт ли команда в проект сторонний код в обход npm или composer, и отклоняет её. '
            'Запиши проверку без case (if, [[ … ]]) или вынеси запись, копию и загрузку в отдельную команду.'
        )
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


UNPARSED_REASON = (
    'Команду не удалось разобрать в пределах хука ({}): что она копирует и куда пишет, не видно, поэтому она '
    'отклонена. Раздели команду на части.'
)


def decide(tool_name, tool_input, cwd):
    """Подстановка, которую bash выполнит из индекса массива или арифметики (hidden_substitution), и heredoc с
    меткой, которую хук не разбирает (hidden_heredoc), — отказ до разбора: команду внутри хук не видит. Иначе —
    находки check."""
    if tool_name == 'Bash':
        # Не разобрать в пределах (вложенность, фигурные скобки, бюджет времени) — тоже отказ, а не ask.
        try:
            with deny_on_timeout(UNPARSED_REASON.format(f'не уложилась в {BUDGET_SECONDS:g} с')):
                if hidden_substitution(BashText(text_of(tool_input.get('command')))):
                    return deny_on_timeout.settle(('deny', SUBSTITUTION_REASON))
                if hidden_heredoc(text_of(tool_input.get('command'))):
                    return deny_on_timeout.settle(('deny', HEREDOC_REASON))
        except TooComplex as error:
            return deny_on_timeout.settle(('deny', UNPARSED_REASON.format(error.args[0])))
    found = check(tool_name, tool_input, cwd)
    return ('deny', reason(found)) if found else None


def main():
    run_hook(HOOK_NAME, decide, SWITCHES)


if __name__ == '__main__':
    main()
