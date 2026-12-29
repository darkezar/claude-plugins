"""Общая основа хуков review-kit third_party_guard и package_manager_guard.

Каркас PreToolUse (вход, решение, вывод, бюджет времени), корень проекта и файл исключений,
чтение файлов, применение Edit/MultiEdit, разбор и наложение apply_patch Codex (инструментом и из
Bash), разбор адресов, таблица опций команд и их разбор (curl, wget, cp, tar, unzip, git), обёртки
(sudo, timeout, xargs…), bash -c и eval, известные подстановки ($(pwd), $PWD, $HOME…), лексер Bash
для third_party_guard и защиты настроек.

Модуль лежит рядом с хуками: hooks.json запускает python3 <каталог>/<хук>.py, и каталог скрипта
уже в sys.path. Если модуль не загрузился, хук пропускает действие с причиной для агента и
предупреждением пользователю (_fallback).
"""
import bisect
import collections
import functools
import json
import os
import re
import shlex
import signal
import sys
import tempfile
import threading
import time
import urllib.parse

CONFIG_NAME = 'third-party-guard.json'
CONFIG_PATH = os.path.join('.claude', CONFIG_NAME)
MAX_READ = 5 * 1024 * 1024  # больше не читаем: хук должен уложиться в таймаут
# Больше этого текст не сканируем: на таком объёме проверка не укладывается в таймаут с запасом,
# поэтому решение — ask (причина уходит агенту; в защите настроек — отказ), а не молчаливый пропуск.
MAX_SCAN = 1024 * 1024
# Сколько всего хук читает с диска на одну проверку (копии, sed, патчи); больше — ask (в защите
# настроек — отказ).
READ_BUDGET = 4 * 1024 * 1024
# Бюджет времени на проверку (без запуска Python): дольше — ask (в защите настроек — отказ). Таймаут
# хука в hooks.json — 10 с, а хук, который не уложился в него, Claude Code пропускает молча. Обычная
# команда проверяется за 5–50 мс; 2,5 с оставляют запас и на машине под нагрузкой, а весь процесс
# укладывается в 5 с.
BUDGET_SECONDS = 2.5
FILE_TOOLS = ('Write', 'Edit', 'MultiEdit')

# Скрипты и стили: их скачивание и копирование в обход пакетного менеджера ведёт package_manager_guard.
SCRIPT_EXTENSIONS = ('.js', '.mjs', '.cjs')
STYLE_EXTENSIONS = ('.css', '.scss', '.sass', '.less')

HOSTNAME = re.compile(r'^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*|[0-9a-f:.]+)$')
# Начало heredoc (<<< — строка, не heredoc; слитно с цифрой, ) или ] — сдвиг: 1<<20, $((x)<<2), a[i]<<1);
# конец ищется отдельно, по строкам (см. strip_heredocs). Метка без кавычек — \w+, в кавычках — слово без
# пробелов ('MSG-END', "PY.1"). Метка, после которой слово продолжается (<<E'O'P, <<E-P, ${x:-<<EOF}),
# не разбирается.
HEREDOC_OPERATOR = re.compile(r'(?<![<\d)\]])<<(?![<\d])')
HEREDOC_START = re.compile(HEREDOC_OPERATOR.pattern + r'''(-?)[ \t]*(?:'([^'\s]+)'|"([^"\s\\$`]+)"|(\w+))''')
HEREDOC_LABEL_END = re.compile(r'[ \t\n;&|<>]|\Z')
HEREDOC_END = re.compile(r'^(\t*)(\S+)$', re.M)  # строка-метка: ровно метка, у <<- — с табами впереди
BODY_SUBSTITUTION = re.compile(r'\$\(|`')  # подстановка в теле heredoc под меткой без кавычек
ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
# Слова оболочки и обёртки перед настоящей командой (sudo -u x curl …, if curl …).
SHELL_KEYWORDS = {'do', 'then', 'else', 'elif', '!', '{', 'if', 'while', 'until'}
COMMAND_WRAPPERS = {'sudo', 'doas', 'command', 'builtin', 'nohup', 'exec', 'time', 'env', 'nice', 'stdbuf',
                    'setsid', 'ionice', 'unshare'}
COPIERS = {'mv', 'cp', 'rsync', 'ln', 'install'}
TAR_NAMES = {'tar', 'bsdtar', 'gtar'}
INTERPRETERS = {'python', 'python3', 'node', 'php', 'ruby', 'perl', 'deno', 'bun'}
# Код интерпретатора, похоже, пишет, переносит или удаляет файл: содержимое он может собрать сам.
# write ловит и write_text, write_bytes, writeFileSync; rm( и rmSync — удаление в Node; truncate,
# os.open/O_TRUNC, link(/symlink/hardlink_to, system/popen/subprocess/spawn — усечение, ссылка, запуск команды.
WRITE_HINT = re.compile(
    r'''write|['"][wa]\+?b?['"]|>|\b(?:rename|copy|move|dump|save|append|replace|remove|removedirs|rmdir|rmtree'''
    r'''|unlink|truncate|O_TRUNC|os\.open|symlink|hardlink|system|popen|subprocess|spawn)'''
    r'''|\b(?:rm|link)(?:Sync)?\s{0,40}\(''', re.I)
MAX_PATH = 4096  # путь длиннее не разрешаем: cd a;cd a;… иначе растёт квадратично


class TooLarge(Exception):
    """Вход больше пределов MAX_SCAN, MAX_FINDINGS, MAX_COMMAND или READ_BUDGET: в таймаут хука его
    не проверить."""


class OverBudget(BaseException):
    """Проверка не уложилась в BUDGET_SECONDS или заведомо не уложится (args[0] — почему).
    BaseException: обычные except Exception внутри проверки его не глотают."""


class TooComplex(OverBudget):
    """Команду не разобрать в пределах (args[0] — почему): раскрытие фигурных скобок больше
    BRACE_OUTPUT. Хук сразу отвечает ask (в защите настроек — отказ)."""


# ---------- файлы, корень проекта, конфиг ----------

class Reads:
    """Прочитанное за один вызов хука: каждый файл читается с диска один раз, а копии, sed и
    патчи вместе читают не больше READ_BUDGET. У защиты настроек и плагина свой бюджет ('guard'):
    большая копия в страницу не мешает ей найти выключение хуков."""

    def __init__(self):
        self.texts = {}
        self.charged = {'main': set(), 'guard': set()}
        self.left = {'main': READ_BUDGET, 'guard': READ_BUDGET}


_reads = None  # Reads на время run_hook; вне его файлы читаются без кеша и бюджета


def read_text(path, limit=MAX_READ):
    """Текст обычного файла (не FIFO, не устройство), не больше limit; иначе пустая строка."""
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return ''
    key = (real, limit)
    if _reads is not None and key in _reads.texts:
        return _reads.texts[key]
    try:
        if os.path.isfile(real):
            with open(real, encoding='utf-8', errors='replace') as fh:
                text = fh.read(limit)
        else:
            text = ''
    except (OSError, ValueError):
        text = ''
    if _reads is not None:
        _reads.texts[key] = text
    return text


def read_budgeted(path, pool='main'):
    """read_text в счёт бюджета чтения pool: больше READ_BUDGET за вызов — TooLarge (ask)."""
    text = read_text(path)
    if _reads is not None:
        real = os.path.realpath(path)
        if real not in _reads.charged[pool]:
            _reads.charged[pool].add(real)
            _reads.left[pool] -= len(text)
            if _reads.left[pool] < 0:
                raise TooLarge(READ_BUDGET - _reads.left[pool])
    return text


def readable(path):
    """Обычный файл, который можно прочитать: иначе read_text вернёт '' и проверка ничего не увидит."""
    try:
        real = os.path.realpath(path)
        return os.path.isfile(real) and os.access(real, os.R_OK)
    except (OSError, ValueError):
        return False


def within(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


def ancestors(path):
    """path и все каталоги над ним до корня файловой системы."""
    while True:
        yield path
        parent = os.path.dirname(path)
        if parent == path:
            return
        path = parent


def project_root(start, cwd):
    """Корень конфига и «своих» манифестов.

    Один проход вверх от start: первый каталог, где есть .claude/third-party-guard.json или .git.
    Конфиг выше корня git не действует: ~/.claude или каталог над репозиториями не открывают
    исключений репозиторию без своего файла. Ни того ни другого — CLAUDE_PROJECT_DIR, иначе cwd.
    """
    for directory in ancestors(os.path.realpath(start or cwd)):
        if os.path.isfile(os.path.join(directory, CONFIG_PATH)) \
                or os.path.exists(os.path.join(directory, '.git')):
            return directory
    return os.path.realpath(os.environ.get('CLAUDE_PROJECT_DIR') or cwd)


def read_config(root):
    """Исключения проекта из .claude/third-party-guard.json; общий файл обоих хуков.

    BOM в начале файла (так сохраняют некоторые редакторы) не делает конфиг битым.
    """
    try:
        data = json.loads(read_text(os.path.join(root, CONFIG_PATH)).lstrip('\ufeff') or '{}')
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


def heredoc_spans(command):
    """Тела heredoc: [(начало <<, перевод строки перед телом, конец тела, конец строки-метки, метка в
    кавычках ли)]. Правило простое, не bash: метка — слово из букв, цифр и _ (в кавычках — любое слово
    без пробелов), тело — до первой строки, равной метке (у <<- — с табами впереди). Тело не находится
    (см. unparsed_heredoc), если метка не кончилась, строка с << кончается на \\ или в теле под меткой
    без кавычек есть \\ в
    конце строки: там bash склеивает строки, и тело у него другое. Концы ищутся по заранее собранным
    строкам-меткам: без регулярки с [\\s\\S]*? на каждое <<, которая на тысячах незакрытых heredoc
    перебирает команду квадратично."""
    exact, tabbed = {}, {}
    for match in HEREDOC_END.finditer(command):
        tabbed.setdefault(match.group(2), []).append(match.start())
        if not match.group(1):
            exact.setdefault(match.group(2), []).append(match.start())
    joins = [match.start() for match in re.finditer(r'\\\n', command)]
    spans, position = [], 0
    for start in HEREDOC_START.finditer(command):
        if start.start() < position:
            continue  # << внутри уже убранного тела
        newline = command.find('\n', start.end())
        if not HEREDOC_LABEL_END.match(command, start.end()) or newline < 0 or command[newline - 1] == '\\':
            continue
        quoted = start.group(4) is None
        label = start.group(4) if not quoted else start.group(2) or start.group(3)
        candidates = (tabbed if start.group(1) else exact).get(label, [])
        index = bisect.bisect_left(candidates, newline + 1)
        if index == len(candidates):
            continue
        if not quoted and bisect.bisect_left(joins, candidates[index]) > bisect.bisect_left(joins, newline + 1):
            continue
        position = HEREDOC_END.match(command, candidates[index]).end()
        spans.append((start.start(), newline, candidates[index], position, quoted))
    return spans


def strip_heredocs(command):
    """Команда без тел heredoc: остаётся строка с <<МЕТКА, тело и строка с меткой убираются."""
    parts, position = [], 0
    for _, newline, _, end, _ in heredoc_spans(command):
        parts.append(command[position:newline])
        position = end
    parts.append(command[position:])
    return ''.join(parts)


def heredoc_bodies(command):
    """Тексты тел heredoc по порядку."""
    return [command[newline + 1:body_end] for _, newline, body_end, _, _ in heredoc_spans(command)]


LINE_JOIN = '\\\n'
ANSI_C_STRING = re.compile(r"\$'(?:[^'\\]|\\.)*'", re.S)
JOIN_UNCLEAR = re.compile(r'[$`#]')  # с ними кавычки команды простым правилом однозначно не разобрать
# То же для разбора команды (# там разбирается сам, comment_joins): подстановки, $[…] и кавычки $'…', $"…"
# меняют правила кавычек; $имя, $1, $?, $# — нет. Ищется в тексте без склеек: $\⏎' — тоже $'.
PARSE_UNCLEAR = re.compile(r'`|\$[({\[\'"]')
WORD_BREAKS = frozenset(' \t\n;&|()<>')  # неэкранированный метасимвол bash: дальше начинается слово
JOINED_LINE = re.compile(r'(?<!\\)((?:\\\\)*)\\\n')  # нечётное число \ перед переводом строки — склейка


def without_joins(text):
    """Текст без склеек строк (нечётное число \\ перед переводом строки) без учёта кавычек: так строки склеит
    bash, если \\ не в одинарных кавычках."""
    return JOINED_LINE.sub(r'\1', text) if LINE_JOIN in text else text


def join_positions(part):
    """Позиции \\ перед переводом строки, которые склеит bash, в тексте без тел heredoc: вне кавычек и в
    двойных, но не в одинарных; и закрыты ли кавычки к концу текста."""
    positions, quote, index = [], None, 0
    while index < len(part):
        char = part[index]
        if quote == "'":
            quote = None if char == "'" else quote
        elif char == '\\':
            if part.startswith('\n', index + 1):
                positions.append(index)
            index += 2
            continue
        elif char == '"':
            quote = None if quote == '"' else '"'
        elif char == "'" and quote is None:
            quote = "'"
        index += 1
    return positions, quote is None


def loose_joins(part):
    """Позиции \\ перед переводом строки без учёта кавычек: нечётное число \\ подряд (\\\\ — буквальная
    косая черта)."""
    return [match.end() - 2 for match in re.finditer(r'\\+\n', part) if (match.end() - match.start() - 1) % 2]


def comment_joins(part, hashes=True):
    """Склейки для разбора команды: (позиции \\ склеек, вырезы комментариев [(начало, конец)], закрыты ли
    кавычки). # в начале слова вне кавычек — комментарий до конца строки, кавычки в нём не в счёт; \\ в его
    конце — не склейка. Начало слова — начало текста или место после неэкранированного метасимвола
    (WORD_BREAKS); склейка признак не меняет (a \\⏎#b — комментарий, a\\⏎#b — нет), \\x — середина слова.
    Вырезается весь текст комментария (перевод строки остаётся): его апострофы до лексера не доходят.
    hashes=False — второе прочтение: # не начинает комментарий, это обычный символ слова."""
    positions, cuts, quote, start, index, size = [], [], None, True, 0, len(part)
    while index < size:
        char = part[index]
        if quote == "'":
            quote = None if char == "'" else quote
        elif char == '\\':
            if part.startswith('\n', index + 1):
                positions.append(index)
            else:
                start = False
            index += 2
            continue
        elif quote == '"':
            quote = None if char == '"' else quote
        elif char == '#' and start and hashes:
            end = part.find('\n', index)
            cuts.append((index, size if end < 0 else end))
            if end < 0:
                break
            index = end
            continue
        elif char in '\'"':
            quote, start = char, False
        else:
            start = char in WORD_BREAKS
        index += 1
    return positions, cuts, quote is None


def join_parts(command, spans):
    """Границы частей команды вне тел найденных heredoc: [(начало, конец части, конец тела после неё)]."""
    bounds, position = [], 0
    for _, newline, _, end, _ in spans:
        bounds.append((position, newline + 1, end))
        position = end
    bounds.append((position, len(command), len(command)))
    return bounds


def exact_joins(parts, unparsed):
    """comment_joins частей, если команду можно разобрать точно; None — разбор грубый, без кавычек: в тексте
    без склеек `, $(, ${, $[, $' или $" (PARSE_UNCLEAR), нераспознанный heredoc или незакрытая кавычка."""
    if unparsed or any(PARSE_UNCLEAR.search(without_joins(part)) for part in parts):
        return None
    found = [comment_joins(part) for part in parts]
    return found if all(closed for *_, closed in found) else None


def coarse_parse(parts, unparsed):
    """Разбор команды идёт грубо (см. exact_joins)."""
    return exact_joins(parts, unparsed) is None


def parse_joins(parts, unparsed, hashes=True):
    """(позиции склеек, вырезы комментариев) частей для разбора команды в прочтении hashes (см. comment_joins).
    Точный разбор — склейки вне одинарных кавычек; грубый — любой \\ перед переводом строки (loose_joins),
    кроме \\ в вырезанных комментариях: их ищет то же правило, что в точном разборе."""
    exact = exact_joins(parts, unparsed)
    if exact is not None:
        return [found[:2] for found in (exact if hashes else (comment_joins(part, False) for part in parts))]
    result = []
    for part in parts:
        cuts = comment_joins(part)[1] if hashes else []
        starts = [start for start, _ in cuts]
        result.append(([p for p in loose_joins(part) if not in_cut(p, cuts, starts)], cuts))
    return result


def in_cut(position, cuts, starts):
    """position внутри одного из вырезов cuts (по порядку, не пересекаются; starts — их начала)."""
    index = bisect.bisect_right(starts, position) - 1
    return index >= 0 and position < cuts[index][1]


def unjoined(command, spans=None, unparsed=None, comments=False, hashes=True):
    """(команда без \\ и перевода строки, которые склеивает bash, сколько их было). Тела найденных heredoc
    (spans) не трогаются. Одинарные кавычки исключаются, только если команду можно разобрать однозначно:
    без $, `, #, нераспознанного heredoc (unparsed — если известно заранее) и незакрытых кавычек; иначе
    склейкой считается любой \\ в конце строки (лишний отказ, а не пропуск). comments — для разбора команды:
    комментарии разбираются (parse_joins), # и $имя грубого режима не требуют (coarse_parse), текст
    комментариев вырезается; hashes=False — второе прочтение, где # комментария не начинает."""
    return unjoined_cuts(command, spans, unparsed, comments, hashes)[:2]


def unjoined_cuts(command, spans=None, unparsed=None, comments=False, hashes=True):
    """unjoined и третьим — вырезан ли текст комментария."""
    if LINE_JOIN not in command and not (comments and hashes and '#' in command):
        return command, 0, False
    spans = heredoc_spans(command) if spans is None else spans
    bounds = join_parts(command, spans)
    parts = [command[start:stop] for start, stop, _ in bounds]
    unparsed = unparsed_heredoc(command, spans) if unparsed is None else unparsed
    if comments:
        found = parse_joins(parts, unparsed, hashes)
    else:
        found = [(positions, [], closed) for positions, closed in map(join_positions, parts)]
        if any(JOIN_UNCLEAR.search(part) for part in parts) or not all(closed for *_, closed in found) or unparsed:
            found = [(loose_joins(part), [], True) for part in parts]
        found = [(positions, cuts) for positions, cuts, _ in found]
    out, count = [], 0
    for (start, stop, end), (positions, cuts) in zip(bounds, found):
        previous = start
        for at, after in sorted([(p, p + 2) for p in positions] + cuts):
            out.append(command[previous:start + at])
            previous = start + after
        out.append(command[previous:end])
        count += len(positions)
    return ''.join(out), count, any(cuts for _, cuts in found)


def comment_join_unclear(command, spans=None, unparsed=None):
    """Разбор команды идёт грубо (coarse_parse), а на строке, которая кончается склейкой, раньше стоит #:
    хук не знает, комментарий ли это или # в кавычках, и склеит ли bash строки (rm -rf "$(pwd) #" \\⏎ .claude)."""
    if LINE_JOIN not in command or '#' not in command:
        return False
    spans = heredoc_spans(command) if spans is None else spans
    parts = [command[start:stop] for start, stop, _ in join_parts(command, spans)]
    unparsed = unparsed_heredoc(command, spans) if unparsed is None else unparsed
    if not coarse_parse(parts, unparsed):
        return False
    for part in parts:
        for line in part.split('\n')[:-1]:
            text = line.rstrip('\\')
            if (len(line) - len(text)) % 2 and '#' in text:
                return True
    return False


def hidden_exec(command, spans=None):
    """В команде есть код, который bash выполнит внутри слова, а parse_commands отдельной командой не
    разбирает: `…` вне одинарных кавычек, <(…) и >(…) вне кавычек, $(…) или `…` в теле heredoc под меткой
    без кавычек (unparsed_heredoc). Тела найденных heredoc и комментарии (# в начале слова) не в счёт."""
    spans = heredoc_spans(command) if spans is None else spans
    if unparsed_heredoc(command, spans):
        return True
    parts, position = [], 0
    for _, newline, _, end, _ in spans:
        parts.append(command[position:newline + 1])
        position = end
    parts.append(command[position:])
    for part in parts:
        quote, index = None, 0
        while index < len(part):
            char = part[index]
            if quote == "'":
                quote = None if char == "'" else quote
            elif char == '\\':
                index += 1
            elif char == '`':
                return True
            elif char == '"':
                quote = None if quote == '"' else '"'
            elif quote is None and part.startswith("$'", index):
                ansi = ANSI_C_STRING.match(part, index)
                index = ansi.end() if ansi else len(part)  # $'…': \' кавычку не закрывает
                continue
            elif quote is None and char == "'":
                quote = "'"
            elif quote is None and char in '<>' and part.startswith('(', index + 1):
                return True
            elif quote is None and char == '#' and (index == 0 or part[index - 1] in ' \t\n;&|('):
                newline = part.find('\n', index)
                index = len(part) if newline < 0 else newline
                continue
            index += 1
    return False


def unparsed_heredoc(command, spans=None):
    """Есть << (не <<<), для которого heredoc_spans не нашёл тела: метку не разобрать (<<\\EOF, <<E'O'P,
    <<"E P", ${x:-<<EOF}) или строки-метки нет до конца команды; или тело под меткой без кавычек с $(…)
    или `…`: их bash выполнит, а хук не разбирает. << внутри найденных тел не в счёт."""
    spans = heredoc_spans(command) if spans is None else spans
    if any(not quoted and BODY_SUBSTITUTION.search(command, newline + 1, body_end)
           for _, newline, body_end, _, quoted in spans):
        return True
    starts = {span[0] for span in spans}
    newlines = [span[1] for span in spans]
    for operator in HEREDOC_OPERATOR.finditer(command):
        position = operator.start()
        if position in starts:
            continue
        index = bisect.bisect_left(newlines, position) - 1
        if index < 0 or position >= spans[index][3]:
            return True
    return False


# ---------- вход инструментов ----------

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
    первое. Нет файла, он больше MAX_READ или old_string не нашёлся — None: тогда сравниваются
    только old_string и new_string.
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
        if not os.path.isfile(real) or os.path.getsize(real) > MAX_READ:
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


# ---------- apply_patch Codex ----------
# Разбор и наложение патча повторяют crate apply-patch Codex 0.180 (parser.rs, streaming_parser.rs,
# file_update.rs, seek_sequence.rs): хук судит те файлы и тот текст, которые получит Codex.

PATCH_BEGIN, PATCH_END = '*** Begin Patch', '*** End Patch'
PATCH_HEADERS = (('add', '*** Add File: '), ('delete', '*** Delete File: '), ('update', '*** Update File: '))
PATCH_MOVE = '*** Move to: '
PATCH_END_OF_FILE = '*** End of File'
PATCH_ENVIRONMENT = '*** Environment ID:'
PATCH_HEREDOCS = ('<<EOF', "<<'EOF'", '<<"EOF"')  # обёртку heredoc Codex снимает с патча сам
# Больше не разбираем: каждый файл патча накладывается и проверяется целиком, а всё должно уложиться
# в таймаут хука. Больше — отказ с советом разбить патч.
MAX_PATCH = MAX_SCAN
MAX_PATCH_FILES = 256
# Последняя попытка поиска строк в Codex: типографские тире, кавычки и пробелы считаются ASCII.
PATCH_PUNCTUATION = str.maketrans({
    **dict.fromkeys('‐‑‒–—―−', '-'),
    **dict.fromkeys('‘’‚‛', "'"),
    **dict.fromkeys('“”„‟', '"'),
    **dict.fromkeys('            　', ' '),
})
# Как Codex сравнивает строки куска со строками файла: точно, без пробелов в конце, без пробелов по
# краям, с типографскими знаками как ASCII — по очереди, пока не найдётся.
LINE_VIEWS = (None, str.rstrip, str.strip, lambda line: line.strip().translate(PATCH_PUNCTUATION))


class PatchError(ValueError):
    """Патч apply_patch не разобран, не накладывается на файл или больше пределов (args[0] — что): хук не
    знает, что с ним сделает Codex, поэтому такой патч не проходит."""


class PatchChunk:
    """Кусок Update File: якорь (строка после @@), строки «было» и «стало», пары индексов строк
    контекста в них, привязан ли кусок к концу файла (*** End of File)."""

    def __init__(self, anchor=None):
        self.anchor, self.old, self.new, self.context, self.end = anchor, [], [], [], False

    def empty(self):
        return not self.old and not self.new


class PatchHunk:
    """Файл патча: вид (add, delete, update), путь, новый путь (Move to), текст Add File, куски Update File."""

    def __init__(self, kind, path):
        self.kind, self.path, self.move, self.contents, self.chunks = kind, path, None, '', []


class PatchParser:
    """Построчный разбор патча, как StreamingPatchParser Codex: заголовки и маркеры — без пробелов
    вокруг (в Update File — без пробелов в конце), чего Codex не примет — PatchError."""

    def __init__(self):
        self.mode, self.hunks, self.environment = 'begin', [], None

    def line(self, line):
        trimmed = line.strip()
        if self.mode == 'begin':
            if trimmed != PATCH_BEGIN:
                raise PatchError('первая строка — не *** Begin Patch')
            self.mode = 'files'
        elif self.mode == 'ended':
            if trimmed:
                raise PatchError('текст после *** End Patch')
        elif self.mode == 'update':
            self.update_line(line)
        elif not self.header(trimmed):
            if self.mode != 'add' or not line.startswith('+'):
                raise PatchError(f'строка {trimmed[:80]!r} — не заголовок *** Add/Update/Delete File')
            self.hunks[-1].contents += line[1:] + '\n'

    def finish(self):
        """Последняя строка — *** End Patch (её проверил parse_patch)."""
        self.check_update()
        self.mode = 'ended'

    def header(self, text):
        """*** Environment ID, *** End Patch или заголовок файла: True — строка разобрана."""
        if self.mode == 'files' and text.startswith(PATCH_ENVIRONMENT):
            value = text[len(PATCH_ENVIRONMENT):].strip()
            if self.environment is not None or not value:
                raise PatchError('неверный *** Environment ID')
            self.environment = value
            return True
        if text == PATCH_END:
            self.check_update()
            self.mode = 'ended'
            return True
        for kind, marker in PATCH_HEADERS:
            if text.startswith(marker):
                self.check_update()
                self.hunks.append(PatchHunk(kind, text[len(marker):]))
                self.mode = kind
                return True
        return False

    def check_update(self):
        """Update File перед новым заголовком не пуст и его последний кусок не пуст."""
        hunk = self.hunks[-1] if self.hunks else None
        if hunk is None or hunk.kind != 'update':
            return
        if not hunk.chunks and self.mode == 'update':
            raise PatchError(f'пустой *** Update File: {hunk.path}')
        if hunk.chunks and hunk.chunks[-1].empty():
            raise PatchError(f'кусок без строк в *** Update File: {hunk.path}')

    def update_line(self, line):
        text = line.rstrip()
        if self.header(text):
            return
        hunk = self.hunks[-1]
        chunks = hunk.chunks
        marker = text == '@@' or text.startswith('@@ ')
        if chunks and chunks[-1].end:
            if not text:
                return
            if not marker:
                raise PatchError(f'после *** End of File нет @@ в *** Update File: {hunk.path}')
        if not chunks and hunk.move is None and text.startswith(PATCH_MOVE):
            hunk.move = text[len(PATCH_MOVE):]
        elif marker:
            if chunks and chunks[-1].empty():
                raise PatchError(f'кусок без строк в *** Update File: {hunk.path}')
            chunks.append(PatchChunk(None if text == '@@' else text[3:]))
        elif text == PATCH_END_OF_FILE:
            if chunks and chunks[-1].empty():
                raise PatchError(f'кусок без строк в *** Update File: {hunk.path}')
            if chunks:
                chunks[-1].end = True
        elif line[:1] in ('', ' ', '+', '-'):
            if not chunks:
                chunks.append(PatchChunk())
            chunk, sign, rest = chunks[-1], line[:1], line[1:]
            if sign in ('', ' '):
                chunk.context.append((len(chunk.old), len(chunk.new)))
            if sign != '+':
                chunk.old.append(rest)
            if sign != '-':
                chunk.new.append(rest)
        else:
            raise PatchError(f'строка без пробела, - или + в *** Update File: {hunk.path}')


def parse_patch(patch):
    """Файлы патча (PatchHunk) так, как их разбирает Codex: с обёрткой heredoc (<<'EOF' … EOF) и
    пробелами вокруг маркеров; чего Codex не примет — PatchError."""
    lines = [line[:-1] if line.endswith('\r') else line for line in patch.strip().split('\n')]
    if lines[0].strip() != PATCH_BEGIN or lines[-1].strip() != PATCH_END:
        inner = lines[1:-1]
        if len(lines) < 4 or lines[0] not in PATCH_HEREDOCS or not lines[-1].endswith('EOF') \
                or inner[0].strip() != PATCH_BEGIN or inner[-1].strip() != PATCH_END:
            raise PatchError('нет строк *** Begin Patch и *** End Patch')
        lines = inner
    parser = PatchParser()
    for line in lines[:-1]:
        parser.line(line)
    parser.finish()
    return parser.hunks


class PatchLines:
    """Строки файла и их виды для сравнения (LINE_VIEWS), каждый считается один раз."""

    def __init__(self, lines):
        self.lines, self.views = lines, {}

    def view(self, index):
        if index not in self.views:
            convert = LINE_VIEWS[index]
            self.views[index] = self.lines if convert is None else [convert(line) for line in self.lines]
        return self.views[index]

    def seek(self, pattern, start, end_of_file):
        """Индекс, с которого в файле идут строки pattern (не раньше start; у конца файла, если
        end_of_file), как seek_sequence Codex; None — не нашлись."""
        if not pattern:
            return start
        size, last = len(pattern), len(self.lines) - len(pattern)
        if last < 0:
            return None
        first = max(last, start) if end_of_file else start
        for index, convert in enumerate(LINE_VIEWS):
            lines = self.view(index)
            wanted = pattern if convert is None else [convert(line) for line in pattern]
            position = first
            while position <= last:
                try:
                    position = lines.index(wanted[0], position, last + 1)
                except ValueError:
                    break
                if lines[position:position + size] == wanted:
                    return position
                position += 1
        return None


def patched_text(text, chunks, path):
    """Текст файла после кусков Update File, как его наложит Codex: якорь @@ двигает курсор, строки «было»
    ищутся от курсора целыми строками, кусок без «было» дописывается в конец, контекст остаётся как в
    файле. Кусок не нашёлся — PatchError."""
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    source, replacements, cursor = PatchLines(lines), [], 0
    for chunk in chunks:
        if chunk.anchor is not None:
            found = source.seek([chunk.anchor], cursor, False)
            if found is None:
                raise PatchError(f'в {path} нет строки @@ {chunk.anchor[:80]}')
            cursor = found + 1
        if not chunk.old:
            replacements.append((len(lines), 0, chunk.new))
            continue
        pattern, new = chunk.old, chunk.new
        found = source.seek(pattern, cursor, chunk.end)
        if found is None and pattern[-1] == '':  # пустая последняя строка — перевод строки в конце файла
            pattern, new = pattern[:-1], new[:-1] if new and new[-1] == '' else new
            found = source.seek(pattern, cursor, chunk.end)
        if found is None:
            raise PatchError(f'строки куска не нашлись в {path}')
        old_start = new_start = 0
        for old_context, new_context in chunk.context:
            if old_context >= len(pattern) or new_context >= len(new):
                break
            if (old_start, new_start) != (old_context, new_context):
                replacements.append((found + old_start, old_context - old_start, new[new_start:new_context]))
            old_start, new_start = old_context + 1, new_context + 1
        if (old_start, new_start) != (len(pattern), len(new)):
            replacements.append((found + old_start, len(pattern) - old_start, new[new_start:]))
        cursor = found + len(pattern)
    result, position = [], 0
    for start, length, new in sorted(replacements, key=lambda item: item[0]):
        if start < position:
            raise PatchError(f'куски патча перекрываются в {path}')
        result += lines[position:start] + new
        position = start + length
    result += lines[position:]
    return ''.join(line + '\n' for line in result)


def patch_path(name, cwd):
    """Путь файла патча, как его берёт Codex: от cwd, лексически, без раскрытия ~ (~/x — это ./~/x)."""
    return os.path.abspath(os.path.join(cwd, name))


def patch_source(path):
    """Текст файла под Update File; нет файла, он больше MAX_READ или не читается — PatchError."""
    try:
        real = os.path.realpath(path)
        size = os.path.getsize(real) if os.path.isfile(real) and os.access(real, os.R_OK) else None
    except (OSError, ValueError):
        size = None
    if size is None:
        raise PatchError(f'нет файла, который правит *** Update File: {path}')
    if size > MAX_READ:
        raise PatchError(f'файл больше {MAX_READ // (1024 * 1024)} МБ: {path}')
    try:
        return read_budgeted(path)
    except TooLarge:
        raise PatchError(f'файлы патча вместе больше {READ_BUDGET // (1024 * 1024)} МБ') from None


def codex_patch_calls(patch, cwd):
    """Вызовы, равные патчу apply_patch Codex: [(инструмент, вход)] по каждому состоянию каждого файла.

    Файлы накладываются по порядку, как в Codex. Судится каждое состояние, а не только итоговое: Codex
    останавливается на первом файле, который не смог записать или удалить, и сделанное до него
    остаётся. Write — текст файла, который патч создал (Add File, Move to; у нового пути Move to —
    moved_from, откуда файл пришёл) или который был пуст; Edit — Update File существующего файла
    целиком (old_string — файл до патча, new_string — после); Delete — файл удалён (Delete File,
    старый путь Move to): его судит только защита настроек. Патч больше
    MAX_PATCH, в нём больше MAX_PATCH_FILES файлов, он не разобран или не накладывается — PatchError.
    """
    if len(patch) > MAX_PATCH:
        raise PatchError(f'патч больше {MAX_PATCH // 1024} КБ, разбей его на части')
    hunks = parse_patch(patch)
    if len(hunks) > MAX_PATCH_FILES:
        raise PatchError(f'в патче больше {MAX_PATCH_FILES} файлов, разбей его на части')
    texts, original, created, spelled, states, moved = {}, {}, set(), {}, [], {}

    def place(name):
        path = patch_path(name, cwd)
        real = os.path.realpath(path)  # ссылка и её файл — один файл: второй кусок видит первый
        spelled.setdefault(real, path)
        return path, real

    def put(real, text, fresh=False):
        texts[real] = text
        if fresh:
            created.add(real)
        states.append((real, text, real in created or not original.get(real)))

    for hunk in hunks:
        path, real = place(hunk.path)
        if hunk.kind == 'add':
            put(real, hunk.contents, fresh=True)
        elif hunk.kind == 'delete':
            put(real, None)
        else:
            if real not in texts:
                texts[real] = original[real] = patch_source(path)
            if texts[real] is None:
                raise PatchError(f'*** Update File после удаления файла: {path}')
            after = patched_text(texts[real], hunk.chunks, path)
            if hunk.move is None:
                put(real, after)
            else:  # Codex пишет новый путь, затем удаляет старый: Move to на тот же путь удаляет файл
                _, target = place(hunk.move)
                moved[target] = moved.get(real, path)  # откуда файл пришёл: копия из node_modules судится
                put(target, after, fresh=True)
                put(real, None)
    calls = []
    for real, text, fresh in dict.fromkeys(states):
        path = spelled[real]
        if text is None:
            calls.append(('Delete', {'file_path': path}))
        elif fresh:
            origin = {'moved_from': moved[real]} if real in moved else {}
            calls.append(('Write', {'file_path': path, 'content': text, **origin}))
        else:
            calls.append(('Edit', {'file_path': path, 'old_string': original[real], 'new_string': text}))
    return calls


PATCH_REFUSAL = (
    'хук {hook} не разобрал патч apply_patch ({why}), поэтому отклонил его: патч, который хук не разобрал '
    'или не смог наложить на файлы так, как это сделает Codex, не проходит. Проверь формат (*** Begin Patch, '
    '*** Add File: / *** Update File: / *** Delete File:, строки с «+», «-» или пробелом, *** End Patch) и '
    'что якорь после @@ и строки «было» совпадают со строками файла; большой патч разбей на части.'
)


def combined(results):
    """Первый отказ из results (дальше не считаются) или все пометки «не уверен» одной; None — нечего
    сказать."""
    asks = []
    for result in results:
        if result and result[0] == 'deny':
            return result
        if result:
            asks.append(result)
    if not asks:
        return None
    reason = '\n\n'.join(dict.fromkeys(result[1] for result in asks))
    warning = next((result[2] for result in asks if len(result) > 2 and result[2]), None)
    return ('ask', reason, warning) if warning else ('ask', reason)


def patch_verdict(hook_name, phases, patch, cwd):
    """Решение по тексту патча apply_patch: каждая проверка phases по очереди судит все файлы патча
    (codex_patch_calls), сначала первая. Первый отказ — отказ патчу; пометки «не уверен» складываются.
    Патч не разобран, больше пределов или разбор не уложился в бюджет времени — отказ."""
    with deny_on_timeout(PATCH_REFUSAL.format(hook=hook_name, why=f'не уложился в {BUDGET_SECONDS:g} с')):
        try:
            calls = codex_patch_calls(patch, cwd)
        except PatchError as error:
            return deny_on_timeout.settle(('deny', PATCH_REFUSAL.format(hook=hook_name, why=error.args[0])))
        except Exception as error:  # noqa: BLE001 — сбой разбора — тоже отказ: патч не разобран
            what = f'упал: {type(error).__name__}'
            return deny_on_timeout.settle(('deny', PATCH_REFUSAL.format(hook=hook_name, why=what),
                                           failure_warning(hook_name, what, 'действие отклонено')))
    return combined(deny_on_timeout.settle(phase(tool_name, call_input, cwd))
                    for phase in phases for tool_name, call_input in calls)


def decide_patch(hook_name, phases, tool_input, cwd):
    """Решение по инструменту apply_patch Codex (см. patch_verdict)."""
    return patch_verdict(hook_name, phases, text_of(tool_input.get('command')), cwd)


# ---------- каркас хука ----------

def is_disabled(*switches):
    return any(os.environ.get(name, '').lower() == 'off' for name in switches)


# Начало причины ask: additionalContext агент получает вместе с результатом, то есть после действия.
UNCHECKED_PREFIX = 'Действие выполнено без проверки хука: '
UNCHECKED_ADVICE = (
    'Проверь результат: если действие подключило к страницам ресурс со стороннего сервера или '
    'положило в репозиторий сторонний код в обход npm/composer, убери это через Edit. Дальше такие '
    'правки делай через Write или Edit — их хук проверяет целиком.'
)


def client():
    """Кто запустил хук: 'codex' — по флагу --client codex из hooks/codex-hooks.json, иначе 'claude'."""
    args = sys.argv[1:]
    pairs = zip(args, args[1:])
    return 'codex' if '--client=codex' in args or ('--client', 'codex') in pairs else 'claude'


# Совет агенту в причинах написан в инструментах Claude Code; в Codex правка файла — apply_patch.
CODEX_WORDING = (
    (re.compile(r'\bWrite(?: или |/)Edit\b'), 'apply_patch'),
    (re.compile(r'\bчерез (?:Edit|Write)\b'), 'через apply_patch'),
    (re.compile(r'\bWrite вместо\b'), 'apply_patch вместо'),
    (re.compile(r'\bвместо Write\b'), 'вместо apply_patch'),
    (re.compile(r'\bчерез Bash\b'), 'через shell'),
)


def for_client(text):
    if client() != 'codex':
        return text
    for pattern, replacement in CODEX_WORDING:
        text = pattern.sub(replacement, text)
    return text


def failure_warning(hook_name, what, outcome='действие выполнено без проверки'):
    """systemMessage пользователю, когда хук не сработал: иначе стабильно падающий хук молча
    перестаёт защищать. outcome — что стало с действием."""
    return f'review-kit: хук {hook_name} не сработал ({what}), {outcome}'


def hook_output(decision, reason, warning=None):
    """Ответ Claude Code и Codex (формат у них общий). deny — отказ с причиной для агента. ask — «хук не уверен»: окна
    подтверждения нет, действие идёт обычным порядком разрешений, причина уходит агенту
    в контекст вместе с результатом. Человек ничего не подтверждает: сторонние ресурсы ловят ревью
    и CI. warning — systemMessage пользователю (только когда хук не сработал)."""
    reason = for_client(reason)
    if decision == 'ask':
        output = {'hookSpecificOutput': {'hookEventName': 'PreToolUse',
                                         'additionalContext': UNCHECKED_PREFIX + reason}}
    else:
        output = {'hookSpecificOutput': {
            'hookEventName': 'PreToolUse',
            'permissionDecision': decision,
            'permissionDecisionReason': reason,
        }}
    if warning:
        output['systemMessage'] = warning
    return output


def emit(decision, reason, warning=None):
    """Ответ в stdout. Только ASCII (\\uXXXX): вывод не падает на stdout не в UTF-8.

    Если записать не удалось, код выхода 2: Claude Code блокирует действие, а не пропускает его.
    """
    try:
        sys.stdout.write(json.dumps(hook_output(decision, reason, warning), ensure_ascii=True) + '\n')
        sys.stdout.flush()
    except Exception as error:  # noqa: BLE001
        try:
            sys.stderr.write(f'hook output failed ({type(error).__name__}); check the action manually\n')
        finally:
            sys.exit(2)


def read_payload():
    """JSON-объект из stdin: байты в UTF-8 строго, иначе исключение."""
    payload = json.loads(sys.stdin.buffer.read().decode('utf-8'))
    if not isinstance(payload, dict):
        raise TypeError('вход не объект JSON')
    return payload


class SlowRegex(OverBudget):
    """Замена sed не уложилась во внутренний бюджет или заведомо не уложится (args[0] — почему).
    Её ловит тот, кто моделирует sed, и отвечает ask; общий бюджет — OverBudget."""


def alarm_usable():
    """Таймер SIGALRM есть (Linux, macOS) и проверка идёт в главном потоке: только там Python его
    обрабатывает."""
    return hasattr(signal, 'setitimer') and threading.current_thread() is threading.main_thread()


class time_budget:
    """Бюджет времени: через seconds проверка получает исключение error (OverBudget).

    На SIGALRM: сигнал прерывает и долгий перебор регулярки — модуль re проверяет сигналы во время
    поиска. Бюджеты вкладываются: внутренний (замена sed) не продлевает внешний, а по выходе из
    него внешний взводится заново на остаток. Каждый бюджет поднимает исключение один раз: уже
    сработавший заново не взводится, иначе второй OverBudget настигает обработчик первого.
    Без SIGALRM (Windows, не главный поток) внешний бюджет держит запасной сторож — поток
    threading.Timer: в срок он вызывает on_timeout (вывести ask и завершить процесс); вложенные
    бюджеты тогда не действуют.
    """
    active = []  # взведённые бюджеты, внешний первым

    def __init__(self, seconds, why=None, error=OverBudget, on_timeout=None):
        self.seconds, self.why, self.error, self.on_timeout = seconds, why, error, on_timeout
        self.deadline, self.previous, self.armed, self.timer = None, None, False, None
        self.fired = False

    def __enter__(self):
        now = time.monotonic()
        outer = time_budget.active[-1] if time_budget.active else None
        self.deadline = now + self.seconds if outer is None else min(now + self.seconds, outer.deadline)
        if alarm_usable():
            if outer is None or not outer.armed:
                self.previous = signal.signal(signal.SIGALRM, time_budget.fire)
            self.armed = True
            signal.setitimer(signal.ITIMER_REAL, max(self.deadline - now, 0.001))
        elif outer is None and self.on_timeout is not None:
            self.timer = threading.Timer(self.seconds, self.on_timeout)
            self.timer.start()
        time_budget.active.append(self)
        return self

    @staticmethod
    def fire(*_):
        """Сигнал: исключение того бюджета, срок которого вышел (внешний важнее внутреннего); уже
        сработавший второй раз его не поднимает."""
        waiting = [b for b in time_budget.active if not b.fired]
        if not waiting:
            return
        now = time.monotonic()
        budget = next((b for b in waiting if b.deadline <= now + 0.001), waiting[-1])
        budget.fired = True
        raise budget.error(*([budget.why] if budget.why else []))

    def __exit__(self, *_):
        if self in time_budget.active:
            time_budget.active.remove(self)
        if self.timer is not None:
            self.timer.cancel()
        if self.armed:
            outer = time_budget.active[-1] if time_budget.active else None
            if outer is not None and outer.armed:
                waiting = next((b for b in reversed(time_budget.active) if not b.fired), None)
                left = max(waiting.deadline - time.monotonic(), 0.001) if waiting else 0
                signal.setitimer(signal.ITIMER_REAL, left)
            else:
                signal.setitimer(signal.ITIMER_REAL, 0)
                # None — прежний обработчик ставил не Python: возвращаем обработчик по умолчанию.
                signal.signal(signal.SIGALRM, signal.SIG_DFL if self.previous is None else self.previous)
        return False


class Output:
    """Решение пишется в stdout один раз: его могут вывести и проверка, и запасной сторож бюджета."""

    def __init__(self):
        self.lock, self.sent = threading.Lock(), False

    def send(self, decision, reason, warning=None):
        """emit, если решения ещё не было; True — вывели мы."""
        with self.lock:
            if self.sent:
                return False
            self.sent = True
            emit(decision, reason, warning)
        return True


class deny_on_timeout:
    """Ответ на таймаут вместо ask: verdict отдают и OverBudget, дошедший до run_hook, и запасной
    сторож без SIGALRM.

    Пока проверка внутри блока — отказ reason; если блок прерван исключением, отказ остаётся и после
    него. settle() закрепляет вычисленный отказ: поздний таймаут его уже не заменит. Обычный выход без
    закреплённого отказа возвращает прежнее значение.
    """
    verdict = None

    def __init__(self, reason):
        self.pending, self.previous = ('deny', reason), None

    def __enter__(self):
        self.previous = deny_on_timeout.verdict
        deny_on_timeout.verdict = self.pending
        return self

    def __exit__(self, error_type, *_):
        if error_type is None and deny_on_timeout.verdict is self.pending:
            deny_on_timeout.verdict = self.previous
        return False

    @staticmethod
    def settle(result):
        """result как есть; отказ (deny) становится ответом на любой поздний таймаут."""
        if result and result[0] == 'deny':
            deny_on_timeout.verdict = result
        return result


def run_hook(hook_name, decide, switches, phases=None):
    """Каркас PreToolUse: decide(tool_name, tool_input, cwd) -> (решение, причина) или None.

    apply_patch Codex судят phases (по умолчанию — decide), см. patch_verdict. Битый вход, ошибка
    проверки или проверка дольше BUDGET_SECONDS — ask с причиной для агента и systemMessage
    пользователю (окна нет, hook_output). Без SIGALRM то же в срок выводит запасной сторож и
    завершает процесс. Таймаут внутри deny_on_timeout или после вычисленного отказа — отказ.
    """
    global _reads
    if is_disabled(*switches):
        return
    _reads, output = Reads(), Output()
    deny_on_timeout.verdict = None
    late = (f'хук {hook_name} не уложился в {BUDGET_SECONDS:g} с. {UNCHECKED_ADVICE}',
            failure_warning(hook_name, f'не уложился в {BUDGET_SECONDS:g} с'))

    def watchdog():
        verdict = deny_on_timeout.verdict
        try:
            if output.send(*(verdict or ('ask', *late))):
                os._exit(0)
        except SystemExit:  # вывод не удался: код 2, Claude Code блокирует действие
            os._exit(2)

    try:
        with time_budget(BUDGET_SECONDS, on_timeout=watchdog):
            result = evaluate(hook_name, decide, phases or (decide,))
    except OverBudget as error:
        why = f' ({error.args[0]})' if error.args else ''
        result = deny_on_timeout.verdict or (
            ('ask', f'хук {hook_name}: {error.args[0]}. {UNCHECKED_ADVICE}') if isinstance(error, TooComplex)
            else ('ask', f'хук {hook_name} не уложился в {BUDGET_SECONDS:g} с{why}. {UNCHECKED_ADVICE}', late[1]))
    finally:
        _reads = None
        time_budget.active.clear()
        deny_on_timeout.verdict = None
    if result:
        output.send(*result)


def evaluate(hook_name, decide, phases):
    """Решение по входу из stdin; ошибка входа или проверки — ask с предупреждением пользователю."""
    try:
        payload = read_payload()
    except Exception as error:  # noqa: BLE001 — не-UTF-8, битый JSON, не объект
        what = type(error).__name__
        result = ('ask', f'хук {hook_name} не смог разобрать вход: {what}. {UNCHECKED_ADVICE}',
                  failure_warning(hook_name, f'вход не разобран: {what}'))
    else:
        try:
            tool_input = payload.get('tool_input') or {}
            if not isinstance(tool_input, dict):
                raise TypeError('tool_input не объект')
            tool_name, cwd = text_of(payload.get('tool_name')), text_of(payload.get('cwd')) or os.getcwd()
            if tool_name == 'apply_patch':
                result = decide_patch(hook_name, phases, tool_input, cwd)
            else:
                result = deny_on_timeout.settle(decide(tool_name, tool_input, cwd))
        except Exception as error:  # noqa: BLE001 — любая ошибка проверки — ask
            what = type(error).__name__
            result = ('ask', f'хук {hook_name} упал: {what}. {UNCHECKED_ADVICE}',
                      failure_warning(hook_name, f'упал: {what}'))
    return result


# ---------- опции команд ----------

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
    'tac': ('s', '--separator'), 'truncate': ('sr', '--size --reference'),
    'shred': ('ns', '--iterations --size --random-source'),
    'command': ('', ''), 'builtin': ('', ''), 'nohup': ('', ''), 'exec': ('a', ''),
    'time': ('fo', '--format --output'), 'env': ('uCS', '--unset --chdir --split-string'),
    'nice': ('n', '--adjustment'),
    'sudo': ('ugCDhprtUT', '''--user --group --close-from --chdir --host --prompt --role --type --other-user
        --command-timeout'''),
    'doas': ('uC', ''), 'timeout': ('sk', '--signal --kill-after'),
    'xargs': ('adEILnPs', '--arg-file --delimiter --max-args --max-procs --max-chars --process-slot-var'),
    'stdbuf': ('ioe', '--input --output --error'),
    'setsid': ('', ''), 'ionice': ('cnpPu', '--class --classdata --pid --pgid --uid'),
    'chrt': ('TPD', '--sched-runtime --sched-period --sched-deadline'), 'taskset': ('', ''),
    'unshare': ('SGRw', '--setuid --setgid --root --wd --map-user --map-group --map-users --map-groups --propagation'),
    'flock': ('wEc', '--wait --timeout --conflict-exit-code --command'),
    'script': ('cEOIBTm', '--command --echo --log-out --log-in --log-io --log-timing --logging-format'),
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


def split_operators(token, operators):
    """';(' и подобные слипшиеся знаки — по отдельным операторам (длинные — первыми)."""
    result = []
    while token:
        operator = next((o for o in operators if token.startswith(o)), token[0])
        result.append(operator)
        token = token[len(operator):]
    return result


# ---------- разбор Bash для third_party_guard и защиты настроек ----------
# У package_manager_guard свой лексер (он отслеживает каталог и конвейер): их не объединяем.

SHELL_PUNCTUATION = '();<>|&\n'
SHELL_OPERATORS = sorted({';', '&&', '||', '|', '&', '|&', ';;', '(', ')', '\n', '>', '>>', '>|', '&>', '&>>',
                          '<>', '>&', '<', '<<', '<<<', '<&'}, key=len, reverse=True)
COMMAND_SEPARATORS = {';', '&&', '||', '|', '&', '|&', ';;', '(', ')', '\n'}
FILE_REDIRECTS = {'>', '>>', '>|', '&>', '&>>', '<>', '>&'}


SHELLS = {'bash', 'sh', 'zsh', 'dash', 'ksh'}
# Простая команда: слова без перенаправлений; куда пишут > и т. п.; что читают через <; куда
# идёт не stdout (2> файл); куда дописывают (>>); после | ли; есть ли heredoc; строки <<<;
# скобки подоболочки перед ней; у перенаправления без своей видимой команды — команды блока (redirect_group).
Simple = collections.namedtuple('Simple', 'words outputs inputs streams appends piped heredoc herestrings parens group',
                                defaults=(None,))
# Ключевые слова, которые открывают и закрывают блок: вывод всего блока уходит в перенаправление после
# закрывающего слова (if …; fi > f, { …; } >> f, while …; done > f).
BLOCK_OPENERS = {'{', 'if', 'while', 'until', 'for', 'select', 'case'}
BLOCK_CLOSERS = {'}', 'fi', 'done', 'esac'}


PROCESS_FILE = '/dev/fd/63'  # так bash называет <(…) и >(…) в слове команды


def hide_substitutions(command):
    """Текст, где каждая $(…) — одно слово $__SUB, <(…) и >(…) вне кавычек — PROCESS_FILE, и тексты
    подстановок по порядку.

    Без этого лексер режет $(ls) на «$ ( ls )», и cp $(ls) public/x.html теряет цель. Команды
    внутри подстановки не пропадают: parse_commands разбирает их отдельно. Незакрытая $( (в том
    числе после «#»: хук комментарии не разбирает) забирает весь хвост целиком — он проверяется как
    команда, а не теряет последний символ.
    """
    out, inner, i, size, quote = [], [], 0, len(command), None
    while i < size:
        char = command[i]
        if quote == "'":
            out.append(char)
            quote = None if char == "'" else quote
        elif char == '\\' and i + 1 < size:
            out.append(command[i:i + 2])
            i += 1
        elif command.startswith(('$(', '<(', '>('), i) and (char == '$' or quote is None):
            end = substitution_end(command, i + 2)
            # $(…): значение неизвестно; одно имя на все — одинаковые копии схлопываются. <(…) и >(…) bash
            # заменяет путём к каналу: содержимое такого файла не видно (см. stream_source).
            out.append('$__SUB' if char == '$' else PROCESS_FILE)
            inner.append(command[i + 2:end - 1] if end is not None else command[i + 2:])
            i = size if end is None else end
            continue
        else:
            if char == "'" and not quote:
                quote = "'"
            elif char == '"':
                quote = None if quote == '"' else '"'
            out.append(char)
        i += 1
    return ''.join(out), inner


def substitution_end(command, position):
    """Позиция после «)», закрывающей $( (с учётом кавычек и вложенных скобок); нет такой — None."""
    depth, quote, size = 1, None, len(command)
    while position < size:
        char = command[position]
        if quote:
            if char == quote:
                quote = None
            elif char == '\\' and quote == '"':
                position += 1
        elif char == '\\':
            position += 1
        elif char in '"\'':
            quote = char
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if not depth:
                return position + 1
        position += 1
    return None


PLAIN_WORDS = re.compile(r'[();<>|&\n]+|[^\s();<>|&]+')

# ---------- раскрытие фигурных скобок ----------
# bash раскрывает {a,b} и {1..3} вне кавычек до остальных подстановок: mv x.json{,.bak} — это
# mv x.json x.json.bak. Хук делает то же до разбора слов, иначе операнд с «{» выглядит маской.

BRACE_LIMIT = 256  # слов из одного слова; больше — слово остаётся как есть (как маска)
BRACE_DEPTH = 32  # групп в одном слове (раскрываются рекурсивно); больше — слово как есть
# Поиск групп квадратичен ({a,{a,… — каждая «{» ищет свою «}» до конца слова), работа — примерно
# число «{» на длину слова. Слово, где больше BRACE_OPENINGS «{» или работа больше BRACE_WORK,
# остаётся как есть; работа по всей команде больше BRACE_WORK_TOTAL или текст после раскрытия больше
# BRACE_OUTPUT — TooComplex (ask): иначе 94 КБ команды раздуваются в мегабайты.
BRACE_OPENINGS = 64
BRACE_WORK = 64 * 1024
BRACE_WORK_TOTAL = 1024 * 1024
BRACE_OUTPUT = 256 * 1024
BRACE_HINT = re.compile(r'\{[^{}]*(?:,|\.\.)')
BRACE_SEQUENCE = re.compile(r'(-?\d{1,9}|[A-Za-z])\.\.(-?\d{1,9}|[A-Za-z])(?:\.\.(-?\d{1,9}))?')
WORD_BREAK = ' \t\r\n;&|<>()'


def _skip_quoted(text, position):
    """Позиция после кавычки, экранирования, $(…), ${…} или `…`, начатых в position; None — там их нет."""
    char = text[position]
    if char == '\\':
        return position + 2
    if char == "'":
        end = text.find("'", position + 1)
        return len(text) if end < 0 else end + 1
    if char in '"`':
        position += 1
        while position < len(text) and text[position] != char:
            position += 2 if text[position] == '\\' else 1
        return position + 1
    if char == '$' and text.startswith(('$(', '${'), position):
        opening = text[position + 1]
        closing, depth, position = ')' if opening == '(' else '}', 1, position + 2
        while position < len(text) and depth:
            skipped = _skip_quoted(text, position) if text[position] in '\'"`\\$' else None
            if skipped is not None:
                position = skipped
                continue
            depth += text[position] == opening
            depth -= text[position] == closing
            position += 1
        return position
    return None


def _brace_group(word, start):
    """{…} с позиции start: (позиция «}», альтернативы) или None — это не раскрываемая группа."""
    position, depth, commas = start + 1, 0, [start]
    while position < len(word):
        skipped = _skip_quoted(word, position)
        if skipped is not None:
            position = skipped
            continue
        char = word[position]
        if char == '{':
            depth += 1
        elif char == '}':
            if not depth:
                break
            depth -= 1
        elif char == ',' and not depth:
            commas.append(position)
        position += 1
    else:
        return None
    if len(commas) > 1:
        bounds = commas + [position]
        return position, [word[a + 1:b] for a, b in zip(bounds, bounds[1:])]
    sequence = BRACE_SEQUENCE.fullmatch(word[start + 1:position])
    if not sequence:
        return None
    letters = sequence.group(1).isalpha()
    if letters != sequence.group(2).isalpha():
        return None  # {1..z} bash не раскрывает
    first, last = (ord(g) if letters else int(g) for g in sequence.group(1, 2))
    step = abs(int(sequence.group(3) or 1)) or 1
    if abs(last - first) // step >= BRACE_LIMIT:
        return position, None
    values = range(first, last + 1, step) if last >= first else range(first, last - 1, -step)
    return position, [chr(n) if letters else str(n) for n in values]


def brace_words(word, limit=BRACE_LIMIT, depth=0):
    """Слова после раскрытия фигурных скобок в слове (кавычки сохраняются); None — слов больше limit
    или групп больше BRACE_DEPTH (тогда слово остаётся как есть)."""
    if depth > BRACE_DEPTH:
        return None
    position = 0
    while position < len(word):
        skipped = _skip_quoted(word, position)
        if skipped is not None:
            position = skipped
            continue
        if word[position] == '{':
            group = _brace_group(word, position)
            if group is not None:
                close, alternatives = group
                if alternatives is None:
                    return None
                result = []
                for alternative in alternatives:
                    more = brace_words(word[:position] + alternative + word[close + 1:], limit, depth + 1)
                    if more is None or len(result) + len(more) > limit:
                        return None
                    result += more
                return result
        position += 1
    return [word]


def expand_braces(command):
    """Текст команды, где слова с {a,b} и {1..3} вне кавычек раскрыты; ${…}, {} и { … } не трогаются.
    Слово, которое дало бы больше BRACE_LIMIT слов, слово с больше BRACE_OPENINGS «{» или работой больше
    BRACE_WORK и присваивание (X={a,b}) остаются как есть; больше BRACE_WORK_TOTAL работы или
    BRACE_OUTPUT результата — TooComplex."""
    if '{' not in command or not BRACE_HINT.search(command):
        return command
    out, position, size, total, work = [], 0, len(command), 0, 0
    while position < size:
        if command[position] in WORD_BREAK:
            out.append(command[position])
            position += 1
            continue
        start = position
        while position < size and command[position] not in WORD_BREAK:
            skipped = _skip_quoted(command, position)
            position = skipped if skipped is not None else position + 1
        word = command[start:position]
        openings = word.count('{')
        words = None
        if openings and openings <= BRACE_OPENINGS and openings * len(word) <= BRACE_WORK \
                and not ASSIGNMENT.match(word):
            work += openings * len(word)
            if work > BRACE_WORK_TOTAL:
                raise TooComplex('слишком много фигурных скобок для разбора')
            words = brace_words(word)
        out.append(' '.join(words) if words else word)
        total += len(out[-1])
        if total > BRACE_OUTPUT:
            raise TooComplex(f'раскрытие фигурных скобок больше {BRACE_OUTPUT // 1024} КБ')
    return ''.join(out)


# Метасимвол в кавычках или после \\ (find … \\;, ';', echo '>') — часть слова, а не оператор: до лексера он
# заменяется своим знаком из частной области Unicode, parse_simple возвращает его в слова.
LITERAL_PUNCTUATION = {ord(char): 0xF8F0 + index for index, char in enumerate(SHELL_PUNCTUATION)}
RESTORED_PUNCTUATION = {value: key for key, value in LITERAL_PUNCTUATION.items()}
LITERAL_SPANS = re.compile(r''''[^']*'?|"(?:[^"\\]|\\.)*"?|\\.''', re.S)  # кавычки и \\ — по правилам shlex
# Номер дескриптора вплотную перед < или > (3<<'EOF', 0<файл, 2>/dev/null, 3>&1) — не слово команды:
# cp /dev/fd/3 ~/.bashrc 3<<'EOF' и cp x ~/.bashrc 2>/dev/null копируют в ~/.bashrc, а не в каталог 3 или 2.
# Внутри слова (echo a3<x) это часть слова. Номер перед >, кроме 1, становится знаком STREAM_FD: туда пишет
# не stdout команды (parse_simple).
DESCRIPTOR = re.compile(r'(?<![^\s;&|()])(\d+)(?=([<>]))')
STREAM_FD = '\uF8EF'


def without_descriptors(text):
    """Текст без номеров дескрипторов перед < и > (DESCRIPTOR)."""
    return DESCRIPTOR.sub(lambda match: STREAM_FD if match.group(2) == '>' and int(match.group(1)) != 1 else '',
                          text)


def literal_punctuation(text):
    """Текст, где метасимволы в кавычках и после \\ заменены знаками LITERAL_PUNCTUATION."""
    return LITERAL_SPANS.sub(lambda match: match.group(0).translate(LITERAL_PUNCTUATION), text)


def shell_words(command, failures=None):
    """Слова и операторы оболочки; кавычки сняты, метасимволы из кавычек и после \\ в словах — знаками
    LITERAL_PUNCTUATION (их возвращает parse_simple). Лексер не разобрал текст (незакрытая кавычка, \\ в самом
    конце, $'…' с \\') — грубое деление, из слов сняты кавычки и \\ ('.claude' — .claude), а текст
    добавляется в failures (неразобранный текст: защита настроек судит по нему, см. BashText.unparsed_words).

    Без кавычек и обратной косой черты shlex не нужен: те же слова даёт регулярка, а shlex на
    длинной команде медленный (~5 мкс на символ).
    """
    if not re.search(r'["\'\\]', command):
        raw = PLAIN_WORDS.findall(without_descriptors(command))
    else:
        lexer = shlex.shlex(without_descriptors(literal_punctuation(command)), posix=True,
                            punctuation_chars=SHELL_PUNCTUATION)
        lexer.whitespace = ' \t\r'
        lexer.whitespace_split = True
        lexer.commenters = ''
        try:
            raw = list(lexer)
        except ValueError:
            raw = [word for word in (re.sub(r'''['"\\]''', '', token)
                                   for token in PLAIN_WORDS.findall(without_descriptors(command)))
                   if word]
            if failures is not None:
                failures.append(command)
    result = []
    for token in raw:
        if token and set(token) <= set(SHELL_PUNCTUATION):
            result += split_operators(token, SHELL_OPERATORS)
        else:
            result.append(token)
    return result


def parse_commands(command, failures=None):
    """Простые команды (Simple) по порядку; команды из подстановок $(…) — после внешних.

    > /dev/null, 2>&1 и >&2 — не запись в файл. 2> файл — тоже запись (для защиты .claude), но
    не текст команды. Фигурные скобки ({a,b}, {1..3}) раскрываются до разбора слов. failures — см.
    shell_words.
    """
    commands, text = [], command
    while text:  # уровень вложенности за проход: лексер запускается по разу на уровень
        text, inner = hide_substitutions(text)
        commands += parse_simple(shell_words(expand_braces(text), failures))
        text = '\n'.join(inner)
    return commands


def block_words(words):
    """Ведущие слова команды, которые открывают или закрывают блок (BLOCK_OPENERS, BLOCK_CLOSERS), по порядку."""
    found = []
    for word in words:
        if word in BLOCK_OPENERS or word in BLOCK_CLOSERS:
            found.append(word)
            if word in ('for', 'select', 'case'):
                break  # дальше — имя переменной или слово, а не ключевые слова
        elif word not in SHELL_KEYWORDS:
            break
    return found


class BlockTracker:
    """Блоки команды для parse_simple и package_manager_guard: скобки ( … ) и блоки ключевых слов ({ … },
    if … fi, while … done, case … esac). У каждого открытого блока — список его команд (у package_manager_guard —
    их потоков); блок без своего перенаправления входит в объемлющий вложенным списком: его вывод идёт туда же."""

    def __init__(self):
        self.frames = [('', [])]  # (вид, команды): '(' — скобки, 'kw' — ключевые слова
        self.closed = None  # команды только что закрытых скобок: чьё перенаправление идёт следом, ещё не ясно

    def settle(self):
        if self.closed is not None:
            self.frames[-1][1].append(self.closed)
            self.closed = None

    def open_paren(self, glued):
        """( — новый блок; glued — сразу за словами (@(…) extglob, f()): команда перед ( входит в блок."""
        self.settle()
        members = [self.frames[-1][1].pop()] if glued and self.frames[-1][1] else []
        self.frames.append(('(', members))

    def close_paren(self):
        self.settle()
        self.closed = self.frames.pop()[1] if len(self.frames) > 1 and self.frames[-1][0] == '(' else []

    def add(self, words, outputs, separator):
        """Блок, вывод которого пишут перенаправления команды (outputs), или None; саму команду потом добавляет
        add_member. Пустой список — вывод не виден: ) без парной (, лишнее закрывающее слово, команда на # после
        разделителя separator, а не в начале строки (во втором прочтении — [[ x =~ x|#y ]] > f)."""
        group = None
        if self.closed is not None:  # команда сразу после )
            if outputs and not words:
                group, self.closed = self.closed, None
            else:
                self.settle()
        last = None
        for word in block_words(words):
            if last is not None:
                self.frames[-1][1].append(last)
                last = None
            if word in BLOCK_CLOSERS:
                last = self.frames.pop()[1] if len(self.frames) > 1 and self.frames[-1][0] == 'kw' else []
            else:
                self.frames.append(('kw', []))
        if last is not None:
            if outputs and words[0] in BLOCK_CLOSERS:
                group = last
            else:
                self.frames[-1][1].append(last)
        if group is None and outputs and words and words[0].startswith('#') and separator not in (None, '\n'):
            group = []
        return group

    def add_member(self, member):
        self.frames[-1][1].append(member)

    def drop_last(self):
        """Вывод последней команды блока (или только что закрытых скобок) ушёл в конвейер, а не в
        перенаправление блока."""
        if self.closed is not None:
            self.closed = None
        elif self.frames[-1][1]:
            self.frames[-1][1][-1] = None


def parse_simple(tokens):
    """Простые команды из слов shell_words. Номер дескриптора перед > (STREAM_FD) отправляет запись в streams;
    перенаправление без своей видимой команды получает блок, чей вывод оно пишет (BlockTracker)."""
    commands, parens, piped, blocks, separator = [], '', False, BlockTracker(), None
    words, outputs, inputs, streams, appends, herestrings, heredoc = [], [], [], [], [], [], False
    i = 0
    while i <= len(tokens):
        token = tokens[i] if i < len(tokens) else ';'
        following = tokens[i + 1] if i + 1 < len(tokens) else ''
        if token in COMMAND_SEPARATORS:
            pending = bool(words or outputs or inputs)
            if pending:
                group = blocks.add(words, outputs, separator)
                commands.append(Simple(words, outputs, inputs, streams, appends, piped, heredoc, herestrings, parens,
                                       group))
                blocks.add_member(commands[-1])
                parens = ''
            if pending or token in '()':
                piped = token in ('|', '|&')
            if token == '(':
                blocks.open_paren(bool(words))
            elif token == ')':
                blocks.close_paren()
            if token in '()':
                parens += token
            separator = token
            words, outputs, inputs, streams, appends, herestrings, heredoc = [], [], [], [], [], [], False
        elif token == STREAM_FD:
            pass  # 2> файл: см. ниже
        elif i + 1 >= len(tokens) and (token in FILE_REDIRECTS or token in ('<', '<<', '<<<', '<&')):
            pass  # перенаправление без цели в конце: команда перед ним закрывается, как у ;
        elif token in FILE_REDIRECTS:
            following = following.translate(RESTORED_PUNCTUATION)
            if not (token == '>&' and (following.isdigit() or following == '-')) and following != '/dev/null':
                outputs.append(following)
                if token in ('>>', '&>>'):
                    appends.append(following)
                if i and tokens[i - 1] == STREAM_FD:
                    streams.append(following)  # 2> файл: туда пишет не команда, а её ошибки
            i += 1
        elif token in ('<', '<<', '<<<', '<&'):
            following = following.translate(RESTORED_PUNCTUATION)
            if token == '<':
                inputs.append(following)
            heredoc = heredoc or token == '<<'
            if token == '<<<':
                herestrings.append(following)
            i += 1
        else:
            words.append(token.translate(RESTORED_PUNCTUATION))
        i += 1
    return commands


def redirect_group(simple):
    """Команды, чей вывод пишут перенаправления простой команды без своей видимой команды (после ), }, fi, done,
    esac; пустая во втором прочтении команда на #): список, вложенные списки — блоки внутри (group_members);
    пустой — вывод не виден. Обычная команда — None."""
    if simple.group is None or not simple.outputs or (simple.words and simple.words[0] not in BLOCK_CLOSERS):
        return None
    return simple.group


def group_members(group):
    """Команды блока по порядку, вложенные блоки — развёрнуто."""
    stack = [iter(group)]
    while stack:
        for item in stack[-1]:
            if isinstance(item, list):
                stack.append(iter(item))
                break
            yield item
        else:
            stack.pop()


# Обёртки перед настоящей командой: сколько позиционных аргументов пропустить (timeout 60 …, chrt 10 …,
# taskset 0x3 …, flock файл …).
WRAPPERS = {**dict.fromkeys(COMMAND_WRAPPERS, 0), 'timeout': 1, 'xargs': 0, 'chrt': 1, 'taskset': 1, 'flock': 1}


def split_string(text):
    """Слова строки env -S: как их делит env (кавычки, экранирование)."""
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def unwrap(words):
    """(обёртки, слова настоящей команды): без присваиваний, слов оболочки (if, do…) и обёрток
    (sudo -u root, timeout -s KILL 10, nice -n 5, env -u X, xargs -n1, setsid, ionice, chrt, taskset,
    unshare, flock файл…) с их опциями. env -S 'строка' — слова строки и дальше; flock … -c 'код' и
    script -c 'код' — как sh -c 'код'."""
    wrappers, args = [], list(words)
    while args:
        if ASSIGNMENT.match(args[0]):
            args = args[1:]
            continue
        name = os.path.basename(args[0])
        if name in SHELL_KEYWORDS:
            args = args[1:]
            continue
        if name not in WRAPPERS and name != 'script':
            break
        options, _, index = parse_options(args, *VALUE_OPTIONS[name], stop_at_positional=True)
        rest = args[index + WRAPPERS.get(name, 0):]
        if name == 'flock' and rest[:1] in (['-c'], ['--command']):
            options, rest = options + [('-c', rest[1] if len(rest) > 1 else '')], []
        code = option_values(options, '-c', '--command') if name in ('flock', 'script') else []
        if name == 'script' and not code:
            break  # script без -c запускает интерактивную оболочку: это сама команда
        wrappers.append(name)
        if code:
            args = ['sh', '-c', code[-1]]
        elif name == 'env':
            args = [word for value in option_values(options, '-S', '--split-string')
                    for word in split_string(value)] + rest
        else:
            args = rest
    return wrappers, args


def strip_wrappers(args):
    """Настоящая команда без присваиваний, ключевых слов оболочки и обёрток (sudo, timeout…)."""
    return unwrap(args)[1]


def script_logs(words):
    """Файлы, куда пишет журнал script (первый позиционный аргумент, иначе typescript), — и когда script
    обёртка (script -qc 'код' файл), и когда это сама команда."""
    logs = []
    for index, word in enumerate(words):
        if os.path.basename(word) != 'script' or unwrap(words[:index])[1]:
            continue
        positional = parse_options(words[index:], *VALUE_OPTIONS['script'])[1]
        logs.append(positional[0] if positional else 'typescript')
    return logs


def command_name(words):
    """(имя настоящей команды, её аргументы) — без обёрток, см. unwrap."""
    args = strip_wrappers(words)
    return (os.path.basename(args[0]), args[1:]) if args else ('', [])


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


FIND_EXEC = ('-exec', '-execdir', '-ok', '-okdir')


# Слово, которое может раскрыться в ; и закончить -exec раньше: любое слово с $ или ` ($s, "${s:-;}",
# "${s//x/;}", ';'"$e", $'\x3b', $(…), `…`).
MAYBE_EXEC_END = re.compile(r'[$`]')


def exec_end(args, index):
    """Конец аргументов действия find в args[index] (-exec…): (позиция терминатора или len(args), виден ли он).
    Терминатор — слово ; (из \\;, ';' или ";") или + сразу после {}. Не виден — его нет или раньше стоит
    слово, которое может раскрыться в ; (MAYBE_EXEC_END)."""
    clear, end = True, index + 1
    while end < len(args):
        word = args[end]
        if word == ';' or (word == '+' and end > index + 1 and args[end - 1] == '{}'):
            return end, clear
        clear = clear and not MAYBE_EXEC_END.search(word)
        end += 1
    return end, False


def find_actions(args):
    """[(команда, виден ли конец её аргументов)] действий find: … -exec|-execdir|-ok|-okdir команда … ; | {} +."""
    result, index = [], 0
    while index < len(args):
        if args[index] in FIND_EXEC:
            end, clear = exec_end(args, index)
            result.append((args[index + 1:end], clear))
            index = end
        index += 1
    return result


def find_exec(args):
    """Команды, которые запускает find (find_actions)."""
    return [command for command, _ in find_actions(args)]


def nested_script(words):
    """Текст команд, которые запускает простая команда сама: bash -c '…', sh -c, eval …; иначе None."""
    name, args = command_name(words)
    if name in SHELLS:
        return shell_script([name] + args)
    return ' '.join(args) if name == 'eval' else None


# Подстановки, значение которых хук знает сам: каталог команды ($(pwd), $(realpath .)), прежний
# каталог, корень git ($(git [-C .] rev-parse --show-toplevel [2>/dev/null])), домашний и
# временный каталог. Остальные переменные и $(…) не раскрываются: окружение хука — не окружение
# команды. Известные подстановки заменяются метками MARK+буква+MARK до разбора; значение метки
# зависит от каталога, где выполняется простая команда (после cd).
MARK = '\0'
_SPACE = r'[ \t]{0,40}'
_QUIET = r'(?:[ \t]{1,40}2>[ \t]{0,40}(?:/dev/null|&1))?'  # $(git rev-parse --show-toplevel 2>/dev/null)
_TOPLEVEL = (r'git(?:[ \t]{1,40}-C[ \t]{1,40}\.)?[ \t]{1,40}rev-parse[ \t]{1,40}--show-toplevel(?:[ \t]{1,40}--)?'
             + _QUIET)
_CURRENT = (r'(?:pwd(?:[ \t]{1,40}-[LP])?|realpath(?:[ \t]{1,40}-[eLPs])?[ \t]{1,40}\.'
            r'|readlink[ \t]{1,40}-[efm][ \t]{1,40}\.)' + _QUIET)
KNOWN_EXPANSION = re.compile(
    r'(?P<G>\$\(' + _SPACE + _TOPLEVEL + _SPACE + r'\)|`' + _SPACE + _TOPLEVEL + _SPACE + '`)'
    r'|(?P<P>\$\(' + _SPACE + _CURRENT + _SPACE + r'\)|`' + _SPACE + _CURRENT + _SPACE + r'`|\$\{PWD\}|\$PWD(?!\w))'
    r'|(?P<O>\$\{OLDPWD\}|\$OLDPWD(?!\w))|(?P<H>\$\{HOME\}|\$HOME(?!\w))|(?P<T>\$\{TMPDIR\}|\$TMPDIR(?!\w))')
# $(cd public && pwd) — каталог public от текущего (как и $(cd public; pwd)).
CD_THEN_PWD = re.compile(r'\$\(' + _SPACE + r'cd[ \t]{1,40}(?:--[ \t]{1,40})?([^\s;&|()$`\'"\\]{1,1000})' + _SPACE
                         + r'(?:&&|;)' + _SPACE + _CURRENT + _SPACE + r'\)')


def mark_known_expansions(command):
    """$(pwd), $PWD, $(git rev-parse --show-toplevel), $(cd dir && pwd), $HOME… -> метки."""
    command = CD_THEN_PWD.sub(lambda match: match.group(1) if match.group(1).startswith(('/', '~'))
                              else MARK + 'P' + MARK + '/' + match.group(1), command.replace(MARK, ''))
    return KNOWN_EXPANSION.sub(lambda match: MARK + match.lastgroup + MARK, command)


def git_toplevel(cwd):
    return next((d for d in ancestors(cwd) if os.path.exists(os.path.join(d, '.git'))), None) if cwd else None


def expand_known(word, cwd, oldpwd=None):
    """Слово с раскрытыми метками известных подстановок; None — значение неизвестно (каталог
    команды неизвестен, $OLDPWD без прежнего каталога, вне git)."""
    if MARK not in word:
        return word
    values = {'P': lambda: cwd, 'O': lambda: oldpwd, 'H': lambda: os.path.expanduser('~'),
              'T': lambda: os.environ.get('TMPDIR') or tempfile.gettempdir(), 'G': lambda: git_toplevel(cwd)}
    parts = word.split(MARK)
    for index in range(1, len(parts), 2):
        value = values[parts[index]]() if parts[index] in values else None
        if value is None:
            return None
        parts[index] = value
    return ''.join(parts)


def expand_home(word):
    """~, $HOME, ${HOME}, $CLAUDE_CONFIG_DIR и $CODEX_HOME из окружения хука (тот же пользователь, что у
    команды); не заданная или пустая переменная остаётся как есть — путь неизвестен."""
    def value(match):
        name = match.group(1) or match.group(2)
        return os.path.expanduser('~') if name == 'HOME' else os.environ.get(name) or match.group(0)
    word = re.sub(r'\$\{(HOME|CLAUDE_CONFIG_DIR|CODEX_HOME)\}|\$(HOME|CLAUDE_CONFIG_DIR|CODEX_HOME)(?!\w)',
                  value, word)
    return os.path.expanduser(word)


def resolve_in(word, cwd):
    """Абсолютный путь слова из команды в каталоге cwd; None — путь неизвестен (подстановка,
    относительный путь в неизвестном каталоге)."""
    word = expand_known(word, cwd)
    if word is None:
        return None
    word = expand_home(word)
    if '$' in word or '`' in word or len(word) > MAX_PATH:
        return None
    if os.path.isabs(word):
        return os.path.normpath(word)
    path = os.path.normpath(os.path.join(cwd, word)) if cwd else None
    return path if path and len(path) <= MAX_PATH else None


def walk(commands, cwd):
    """(простая команда, каталог, в котором она выполняется) по порядку.

    cd, pushd/popd и подоболочка ( … ) меняют каталог. Каталог None — неизвестен: cd "$X",
    cd - без известного прежнего.
    """
    oldpwd, stack, saved = None, [], []
    for simple in commands:
        for paren in simple.parens:
            if paren == '(':
                saved.append((cwd, oldpwd, list(stack)))
            elif saved:
                cwd, oldpwd, stack = saved.pop()
        yield simple, cwd
        name, args = command_name(simple.words)
        operands = [a for a in args if a == '-' or not a.startswith(('-', '+'))]
        if name == 'cd':
            target = operands[0] if operands else '~'
            oldpwd, cwd = cwd, oldpwd if target == '-' else resolve_in(target, cwd)
        elif name == 'pushd' and operands:
            stack.append(cwd)
            oldpwd, cwd = cwd, resolve_in(operands[0], cwd)
        elif name == 'popd' and stack:
            oldpwd, cwd = cwd, stack.pop()


MAX_NESTING = 4  # bash -c 'bash -c "…"': глубже не разворачиваем


def with_nested(commands, parse, depth=0):
    """Команды и сразу после каждой bash -c '…', sh -c, eval … — команды, которые она запускает (parse —
    разбор текста в простые команды). Вложенные идут в своей подоболочке: cd внутри не меняет каталог
    снаружи."""
    result, closing = [], ''
    for simple in commands:
        if closing:
            simple, closing = simple._replace(parens=closing + simple.parens), ''
        result.append(simple)
        script = nested_script(simple.words) if depth < MAX_NESTING else None
        inner = with_nested(parse(script, known=False), parse, depth + 1) if script else []
        if inner:
            inner[0] = inner[0]._replace(parens='(' + inner[0].parens)
            result += inner
            closing = ')' * max(1, sum(c.parens.count('(') - c.parens.count(')') for c in inner))
    return result


class BashText:
    """Текст Bash-команды одного вызова: тела heredoc убираются и команда разбирается один раз
    для всех проверок.

    Два прочтения: comments=True — # в начале слова начинает комментарий, его текст вырезается
    (comment_joins); comments=False (plain) — # обычный символ слова. Где # для bash не комментарий
    ([[ x =~ (#) ]], (( 1 #)), $[ 1 #], @(#)), хук без разбора всей грамматики bash не знает, поэтому проверки
    судят команду в обоих прочтениях и берут строжайший вердикт (readings)."""

    def __init__(self, command, comments=True):
        self.command = command
        self.comments = comments
        self.failures = []  # тексты, которые лексер не разобрал (shell_words)
        self.commented = False  # прочтение с комментариями вырезало текст комментария

    def parse(self, text, spans=None, unparsed=None, known=True):
        """Простые команды текста в своём прочтении; known — с метками известных подстановок. Во втором
        прочтении команда со словом на # первым словом пуста: bash её не выполнит (это комментарий или
        несуществующая команда). В начале строки её перенаправления — текст комментария; не в начале строки
        ([[ x =~ x|#y ]] > f) — запись, содержимое которой не видно (BlockTracker.add)."""
        joined, _, cut = unjoined_cuts(text, spans, unparsed, comments=True, hashes=self.comments)
        self.commented = self.commented or cut
        commands = parse_commands(mark_known_expansions(joined) if known else joined, self.failures)
        if not self.comments:
            commands = [c if not c.words or not c.words[0].startswith('#')
                        else Simple([], [], [], [], [], c.piped, False, [], c.parens) if c.group is None
                        else Simple([], c.outputs, [], c.streams, c.appends, c.piped, False, [], c.parens, c.group)
                        for c in commands]
        return commands

    @functools.cached_property
    def spans(self):
        return heredoc_spans(self.command)

    @functools.cached_property
    def stripped(self):
        return strip_heredocs(self.command)

    @functools.cached_property
    def commands(self):
        """Простые команды текста без тел heredoc: известные подстановки ($(pwd), $HOME…) — метками
        (см. expand_known), после bash -c '…' и eval — команды, которые они запускают."""
        return with_nested(self.parse(self.stripped, [], self.unparsed_heredoc), self.parse)

    @functools.cached_property
    def bodies(self):
        return heredoc_bodies(self.command)

    @functools.cached_property
    def heredocs(self):
        """(метка в кавычках ли, тело) по порядку: тело под меткой без кавычек оболочка раскрывает."""
        return [(quoted, self.command[newline + 1:body_end]) for _, newline, body_end, _, quoted in self.spans]

    @functools.cached_property
    def unparsed_heredoc(self):
        """Есть <<, тело которого хук не нашёл (см. unparsed_heredoc)."""
        return unparsed_heredoc(self.command, self.spans)

    @functools.cached_property
    def comment_join_unclear(self):
        """Склеит ли bash строку после #, который хук принял за комментарий (comment_join_unclear): в тексте
        команды без тел heredoc, в текстах bash -c и eval и в телах, которые читает оболочка."""
        if comment_join_unclear(self.stripped, [], self.unparsed_heredoc):
            return True
        scripts = [script for script in map(nested_script, (c.words for c in self.with_shell_bodies)) if script]
        bodies = self.bodies if self.with_shell_bodies is not self.commands else []
        return any(comment_join_unclear(text) for text in scripts + bodies)

    @functools.cached_property
    def with_shell_bodies(self):
        """Команды и, если в команде есть оболочка (bash <<EOF), — команды из тел heredoc."""
        if not any(command_name(c.words)[0] in SHELLS for c in self.commands):
            return self.commands
        return self.commands + [c for body in self.bodies for c in with_nested(self.parse(body), self.parse)]

    @functools.cached_property
    def plain(self):
        """Второе прочтение (# — не комментарий) или None, если прочтение с комментариями ничего не вырезало:
        тогда оба прочтения одинаковы."""
        self.with_shell_bodies  # noqa: B018 — разбор всех текстов узнаёт, были ли комментарии
        if not self.comments or not self.commented:
            return None
        other = BashText(self.command, comments=False)
        for name in ('spans', 'stripped', 'bodies', 'heredocs', 'unparsed_heredoc', 'comment_join_unclear'):
            if name in self.__dict__:  # уже вычислено: от прочтения не зависит
                other.__dict__[name] = self.__dict__[name]
        return other

    @functools.cached_property
    def readings(self):
        """Прочтения команды, которые судят проверки: с комментариями и, если они есть, без них."""
        return [self] + ([self.plain] if self.plain else [])

    @functools.cached_property
    def unparsed_words(self):
        """Лексер не разобрал часть команды, текста bash -c, eval или тела, которое читает оболочка
        (незакрытая кавычка, \\ в самом конце, $'…' с \\'): слова там — грубым делением (shell_words)."""
        self.with_shell_bodies  # noqa: B018 — разбор всех текстов заполняет failures
        return bool(self.failures)


# ---------- apply_patch из Bash ----------

APPLY_PATCH_COMMANDS = ('apply_patch', 'applypatch')
APPLY_PATCH_FLAG = '--codex-run-as-apply-patch'
APPLY_PATCH_HINT = re.compile(r'apply[-_]?patch', re.I)
UNSEEN_TEXT = re.compile('[$`' + MARK + ']')  # подстановка: текста не видно
SHELL_PATCH_UNSEEN = (
    'Команда запускает apply_patch Codex, а текст патча хук не видит (подстановка или $ в тексте, '
    'переменная, конвейер, файл, stdin) или не знает каталог, где он применится (в том числе когда '
    'heredoc читают вызовы apply_patch в разных каталогах), поэтому отклоняет её: патч, который хук не '
    'разобрал, не проходит. Передай патч инструментом apply_patch.'
)
SHELL_PATCH_UNMATCHED = (
    'В команде есть текст патча apply_patch (*** Begin Patch), который хук не сопоставил с вызовом '
    'apply_patch, который он разбирает: запуск через другую программу (strace, busybox, git alias, awk, '
    "make…), имя команды из переменной или маски, heredoc с меткой, которую хук не разбирает (<<\\EOF, "
    "<<E'O'P), или текст патча, собранный из кавычек и экранирования. Поэтому команда отклонена: патч, "
    'который хук не судил, не проходит. Передай патч инструментом apply_patch; если это пример патча в '
    'тексте, а не патч, запиши файл через Write или Edit.'
)


def apply_patch_args(words):
    """Аргументы apply_patch Codex в простой команде или None: apply_patch, applypatch, codex
    --codex-run-as-apply-patch, exec -a apply_patch …, в том числе за обёртками (sudo, env, timeout…)."""
    args = strip_wrappers(words)
    if not args:
        return None
    name = os.path.basename(args[0])
    if name in APPLY_PATCH_COMMANDS:
        return args[1:]
    if name in ('codex', 'codex.exe') and APPLY_PATCH_FLAG in args:
        return args[args.index(APPLY_PATCH_FLAG) + 1:]
    if any(os.path.basename(a) == 'exec' and b == '-a' and c in APPLY_PATCH_COMMANDS
           for a, b, c in zip(words, words[1:], words[2:])):
        return args[1:]
    return None


def joins_lines(bash):
    """В команде есть \\ в конце строки, которую склеит bash (unjoined), или любой \\ в конце строки в тексте,
    который выполнит вложенная оболочка (bash -c '…', eval, тело bash <<'EOF'): там склейку делает она."""
    if unjoined(bash.command, bash.spans)[1]:
        return True
    scripts = [script for script in map(nested_script, (c.words for c in bash.with_shell_bodies)) if script]
    bodies = bash.bodies if bash.with_shell_bodies is not bash.commands else []
    return any(LINE_JOIN in text for text in scripts + bodies)


def shell_patches(bash, cwd):
    """Патчи apply_patch, которые запускает Bash-команда: [(текст или None — не виден, каталог или None)].

    Текст — единственный аргумент или строка <<< без подстановок и $, либо тела heredoc с *** Begin Patch
    (под меткой без кавычек — тоже без $: его раскрывает оболочка). Тела не привязываются к своей команде:
    каждое судится один раз в каталоге команд apply_patch, читающих heredoc; каталогов больше одного —
    каталог неизвестен. stdin из конвейера, файла или терминала и запуск из find -exec не видны. Больше
    одного аргумента apply_patch не принимает, поэтому вызов с несколькими словами (`cat p` разбирается в
    два, а с IFS= даёт один аргумент) — текст не виден, как и аргумент или <<<, когда в команде есть \\
    в конце строки, которую склеивает bash (см. unjoined): хук видит одну строку, apply_patch — другую.
    """
    if not patch_marks(bash.command) and not apply_patch_named(bash.command):
        return []
    found, fed = [], set()
    joined = functools.lru_cache(maxsize=None)(lambda: joins_lines(bash))
    for simple, directory in walk(bash.with_shell_bodies, cwd):
        name, rest = command_name(simple.words)
        if name == 'find' and any(apply_patch_args(words) is not None for words in find_exec(rest)):
            found.append((None, directory))
            continue
        args = apply_patch_args(simple.words)
        if args is None:
            continue
        if len(args) > 1:
            texts = [None]
        elif args:
            texts = args
        elif simple.herestrings:
            texts = simple.herestrings[-1:]
        elif simple.heredoc and not simple.inputs and not simple.piped:
            fed.add(directory)
            continue
        else:
            texts = [None]
        found += [(None if text is None or UNSEEN_TEXT.search(text) or joined() else text, directory)
                  for text in texts]
    if fed:
        directory = next(iter(fed)) if len(fed) == 1 else None
        bodies = [body if quoted or not UNSEEN_TEXT.search(body) else None
                  for quoted, body in bash.heredocs if PATCH_BEGIN in body]
        found += [(body, directory) for body in bodies or [None]]
    return found


def unmatched_patch(bash, found, reads_only):
    """В команде (кавычки и \\ не в счёт: '*** Begin '"Patch" — тоже маркер) больше *** Begin Patch, чем в
    судимых текстах found, которые есть в ней дословно: часть патча хук не сопоставил с вызовом
    apply_patch (другой запускатель, нераспознанный heredoc, текст из кавычек и экранирования). Не в счёт
    команда, где все простые команды только читают или несут текст (reads_only: grep, git log,
    git commit -m…) без записи в файл и ни одна не вызывает apply_patch (apply_patch_args: в том числе за
    xargs). Слово apply_patch в тексте или имени файла (grep … src/apply_patch.py) исключению не мешает:
    читающие команды своих слов не запускают; мешает, только если в команде есть то, что bash выполнит
    внутри слова и хук отдельно не разбирает (hidden_exec: echo `apply_patch …`, cat <(apply_patch …))."""
    total = patch_marks(bash.command)
    if not total:
        return False
    if all(reads_only(c.words) and not c.outputs and apply_patch_args(c.words) is None
           for c in bash.with_shell_bodies) \
            and not (apply_patch_named(bash.command) and hidden_exec(bash.command, bash.spans)):
        return False
    texts = [text for text, _ in found if text and PATCH_BEGIN in text]
    if len(texts) > total:
        return True
    return sum(text.count(PATCH_BEGIN) for text in texts if text in bash.command) < total


def patch_marks(text):
    """Сколько *** Begin Patch в тексте без кавычек, \\ и $ перед кавычкой ($'…'); \\ с переводом
    строки, которые склеивает bash ("*** Begin \\⏎Patch"), сняты до подсчёта (см. unjoined)."""
    def marks(value):
        return re.sub(r'''['"\\]|\$(?=['"])''', '', value).count(PATCH_BEGIN)
    count = marks(text)
    if LINE_JOIN in text and marks(text.replace(LINE_JOIN, '')) > count:
        count = marks(unjoined(text)[0])  # снятие всех склеек — верхняя граница: разбор, только если она больше
    return count


def apply_patch_named(text):
    """В тексте есть apply_patch в любом написании (apply-patch, applypatch, a'p'ply_patch) или
    --codex-run-as-apply-patch."""
    return bool(APPLY_PATCH_HINT.search(re.sub(r'''['"\\]''', '', text))) or APPLY_PATCH_FLAG in text


def shell_patch_verdict(hook_name, phases, bash, cwd):
    """Решение по вызовам apply_patch в Bash-команде: видимый патч — как инструмент apply_patch
    (patch_verdict); невидимый, в неизвестном каталоге или патч, не сопоставленный с вызовом
    (unmatched_patch), — отказ, как и не уложившаяся в бюджет проверка команды с *** Begin Patch или
    apply_patch; None — вызовов нет или все проходят. Запуск apply_patch через другую программу без
    видимого маркера не охраняется (см. README)."""
    def verdicts():
        found = shell_patches(bash, cwd)
        if any(text is None or directory is None for text, directory in found):
            return [('deny', SHELL_PATCH_UNSEEN)]
        from _settings_guard import reads_only  # _settings_guard сам импортирует _common
        if unmatched_patch(bash, found, reads_only):
            return [('deny', SHELL_PATCH_UNMATCHED)]
        return (patch_verdict(hook_name, phases, text, directory) for text, directory in found)
    if not patch_marks(bash.command) and not apply_patch_named(bash.command):
        return None  # ни патча, ни apply_patch
    with deny_on_timeout(SHELL_PATCH_UNMATCHED):
        return deny_on_timeout.settle(combined(verdicts()))
