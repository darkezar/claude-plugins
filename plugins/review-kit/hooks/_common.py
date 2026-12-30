"""Общая основа хуков review-kit third_party_guard и package_manager_guard.

Каркас PreToolUse (вход, решение, вывод, бюджет времени), корень проекта и файл исключений,
чтение файлов, применение Edit/MultiEdit, разбор адресов, таблица опций команд и их разбор (curl,
wget, cp, tar, unzip, git), обёртки (sudo, timeout, xargs…), bash -c и eval, известные подстановки
($(pwd), $PWD, $HOME…), лексер Bash для third_party_guard и защиты настроек, отказ обоих хуков для
подстановки, которую bash выполнит из индекса массива или арифметики (hidden_substitution).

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
# Начало heredoc; конец ищется отдельно, по строкам (см. strip_heredocs).
HEREDOC_OPEN = re.compile(r'(?<!<)<<(-?)[ \t]*')  # <<< — строка, не heredoc; метку читает heredoc_delimiter
ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*=')
# Слова оболочки и обёртки перед настоящей командой (sudo -u x curl …, if curl …).
SHELL_KEYWORDS = {'do', 'then', 'else', 'elif', '!', '{', 'if', 'while', 'until'}
# Составные команды: начало (первым словом, после SHELL_KEYWORDS), конец — первым словом.
BLOCK_OPENERS = frozenset({'{', 'if', 'for', 'while', 'until', 'case', 'select'})
BLOCK_CLOSERS = frozenset({'}', 'fi', 'done', 'esac'})
COMMAND_WRAPPERS = {'sudo', 'doas', 'command', 'builtin', 'nohup', 'exec', 'time', 'env', 'nice', 'stdbuf'}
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
    BRACE_OUTPUT, вложенность $( … ) глубже MAX_LEVELS. Хук отвечает ask; в защите настроек и в проверках «не
    разобрал» package_manager_guard (deny_on_timeout) — отказ."""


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


def index_after(items, opened):
    """Есть ли в ожидающих heredoc строки (начало <<, …) ещё один после того, что начат в opened."""
    return any(item[0] > opened for item in items)


def joins_word(command, position):
    """Склеивает ли \\⏎ в позиции position слово (буква с буквой: ca\\⏎se) или $, < и > со скобкой и кавычкой
    ($\\⏎(, <\\⏎(): bash склеивает строки до разбора слов, а проход хука видит две части."""
    before, after = command[position - 1:position], command[position + 2:position + 3]
    if not before or not after:
        return False
    if before in '$<>' and after in '({[\'"':
        return True
    return before not in WORD_BOUNDARY and after not in WORD_BOUNDARY


def first_line(lines, after):
    """Первая из строк-меток [(начало, конец)] после позиции after или None."""
    found = bisect.bisect_left(lines, (after + 1,))
    return lines[found] if found < len(lines) else None


def heredoc_spans(command):
    """Тела heredoc: [(перевод строки перед телом, начало строки-метки, конец строки-метки, метка в кавычках ли)]
    (см. heredoc_scan)."""
    return [span[1:] for span in heredoc_scan(command)[0]] if '<<' in command else []


def strip_heredocs(command):
    """Команда без тел heredoc: остаётся строка с <<МЕТКА, тело и строка с меткой убираются."""
    parts, position = [], 0
    for newline, _, end, _ in heredoc_spans(command):
        parts.append(command[position:newline])
        position = end
    parts.append(command[position:])
    return ''.join(parts)


def heredoc_bodies(command):
    """Тексты тел heredoc по порядку."""
    return [command[newline + 1:body_end] for newline, body_end, _, _ in heredoc_spans(command)]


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


def failure_warning(hook_name, what, outcome='действие выполнено без проверки'):
    """systemMessage пользователю, когда хук не сработал: иначе стабильно падающий хук молча
    перестаёт защищать. outcome — что стало с действием."""
    return f'review-kit: хук {hook_name} не сработал ({what}), {outcome}'


def hook_output(decision, reason, warning=None):
    """Ответ Claude Code. deny — отказ с причиной для агента. ask — «хук не уверен»: окна
    подтверждения нет, действие идёт обычным порядком разрешений, причина уходит агенту
    в контекст вместе с результатом. Человек ничего не подтверждает: сторонние ресурсы ловят ревью
    и CI. warning — systemMessage пользователю (только когда хук не сработал)."""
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


def run_hook(hook_name, decide, switches):
    """Каркас PreToolUse: decide(tool_name, tool_input, cwd) -> (решение, причина) или None.

    Битый вход, ошибка проверки или проверка дольше BUDGET_SECONDS — ask с причиной для агента и
    systemMessage пользователю (окна нет, hook_output). Без SIGALRM то же в срок выводит запасной
    сторож и завершает процесс. Таймаут внутри deny_on_timeout или после вычисленного отказа — отказ.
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
            result = evaluate(hook_name, decide)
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


def evaluate(hook_name, decide):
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
            result = deny_on_timeout.settle(decide(text_of(payload.get('tool_name')), tool_input,
                                                   text_of(payload.get('cwd')) or os.getcwd()))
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
OPERATOR_CHARS = frozenset(SHELL_PUNCTUATION)
# Перед знаком оператора в кавычках или после \\ в начале слова (';', \\;): слово, а не оператор (см. lexer_text).
OPERATOR_MARK = '\x04'


SHELLS = {'bash', 'sh', 'zsh', 'dash', 'ksh'}
# Простая команда: слова без перенаправлений; куда пишут > и т. п.; что читают через < (на любой
# дескриптор); куда идёт не stdout (2> файл); куда дописывают (>>); после | ли; сколько в ней heredoc
# (<<, на любой дескриптор); строки <<<; скобки подоболочки перед ней; sources — все перенаправления ввода
# любого дескриптора по порядку: (номер или None, оператор, слово) для <, <<, <<<, <&, <> и для записи
# в дескриптор 0 (0>x). Какой из них окажется на stdin, хук не выбирает (см. ClaudeGuard.stdin).
Simple = collections.namedtuple('Simple', 'words outputs inputs streams appends piped heredoc herestrings parens '
                                          'sources')
# Номер дескриптора перед < или > (2>x, 3<&0): отдельное слово FD_MARK+номер (см. mark_descriptors).
FD_MARK = '\x01'
DESCRIPTOR_HINT = re.compile(r'\d[<>]')
CONTINUATION = '\\\n'
# Перенаправление после составной команды ( … ) > f пишет её вывод: слово вместо пустой команды,
# содержимое такой записи не видно.
COMPOUND_OUTPUT = ')'
# Метки в parens простой команды (см. parse_commands): начало текста, который разобран дважды, и начало второго
# разбора — каталог, прежний каталог и стек pushd возвращаются к началу текста.
UNIT_START, UNIT_RESTART = '\x02', '\x03'


def hide_substitutions(command):
    """Текст, где каждая $(…) — одно слово $__SUB, и тексты подстановок по порядку.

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
        elif char == '$' and command.startswith('$(', i):
            end = substitution_end(command, i + 2)
            out.append('$__SUB')  # значение неизвестно; одно имя на все — одинаковые копии схлопываются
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


def mark_descriptors(command):
    """Текст, где номер дескриптора перед < или > (2>/dev/null, 3>&1, 7>x.log) — слово FD_MARK+номер.

    Как в bash: только цифры вне кавычек вплотную перед < или >, в начале слова (в начале текста,
    после пробела или ;&|()) и не цель другого перенаправления. a2>x, '2'>x, \\2>x, x=2>y и 2 >x —
    слово команды. Склейку строк (\\ и перевод строки) вне одинарных кавычек bash убирает до разбора
    слов: убирается и здесь. В строке, где может начаться комментарий (# в начале слова), \\ остаётся
    без склейки: перевод строки сохраняется, и следующая строка — отдельная команда. Свои FD_MARK из
    текста убираются: подделать номер ими нельзя.
    """
    command = command.replace(FD_MARK, '')
    if not DESCRIPTOR_HINT.search(command) and CONTINUATION not in command:
        return command
    out, i, size, quote, comment = [], 0, len(command), None, False
    boundary, redirected = True, False  # начало слова; после < или > (и > &) без слова между
    while i < size:
        char = command[i]
        if quote != "'" and command.startswith(CONTINUATION, i):
            if comment and not quote:
                out.append('\n')
                comment, boundary, redirected = False, True, False
            i += 2
            continue
        if not quote:
            comment = (comment or (char == '#' and boundary)) and char != '\n'
        if quote:
            quote = None if char == quote else quote
            if char == '\\' and quote == '"' and i + 1 < size:
                out.append(char)
                i += 1
                char = command[i]
        elif char == '\\' and i + 1 < size:
            out.append(command[i:i + 2])
            i, boundary, redirected = i + 2, False, False
            continue
        elif char in '\'"':
            quote, boundary, redirected = char, False, False
        elif char.isdigit() and boundary and not redirected:
            end = i
            while end < size and command[end].isdigit():
                end += 1
            if end < size and command[end] in '<>':
                out.append(FD_MARK + command[i:end] + ' ')
                i, boundary = end, False
                continue
            boundary = False
        elif char in ' \t\r\n;|()':
            boundary, redirected = True, redirected and char in ' \t\r'
        elif char in '<>':
            boundary, redirected = True, True
        elif char == '&':
            boundary, redirected = True, out[-1:] in (['<'], ['>'])
        else:
            boundary, redirected = False, False
        out.append(char)
        i += 1
    return ''.join(out)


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


def shlex_words(command):
    """Слова shlex с кавычками, как у bash; незакрытая кавычка — None."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars=SHELL_PUNCTUATION)
    lexer.whitespace = ' \t\r'
    lexer.whitespace_split = True
    lexer.commenters = ''
    try:
        return list(lexer)
    except ValueError:
        return None


def coarse_quoted_substitution(command):
    """Есть ли на каком-то уровне подстановок $( или ` в кавычках там, где лексер делит слова грубо (незакрытая
    кавычка, в том числе после #: x 'a[$(cmd)]' #'). Слово с ними тогда режется, и hidden_substitution его не
    видит: не разобрал — отказ."""
    text = command
    while text:
        text, inner = hide_substitutions(text)
        if LITERAL_SUBSTITUTION.search(text) and shlex_words(text) is None:
            return True
        text = '\n'.join(inner)
    return False


def shell_words(command):
    """Слова и операторы оболочки; кавычки сняты. Незакрытая кавычка — грубое деление.

    Без кавычек и обратной косой черты shlex не нужен: те же слова даёт регулярка, а shlex на
    длинной команде медленный (~5 мкс на символ).
    """
    raw = None if not re.search(r'["\'\\]', command) else shlex_words(command)
    raw = PLAIN_WORDS.findall(command) if raw is None else raw
    result = []
    for token in raw:
        if token and set(token) <= set(SHELL_PUNCTUATION):
            result += split_operators(token, SHELL_OPERATORS)
        else:
            result.append(token)
    return result


def parse_commands(command):
    """Простые команды (Simple) по порядку; команды из подстановок $(…) — после внешних.

    > /dev/null, 2>&1 и >&2 — не запись в файл. 2> файл — тоже запись (для защиты .claude), но
    не текст команды; номер дескриптора перед < или > — не слово команды (mark_descriptors).
    Перенаправление после ( … ) — запись вывода подоболочки: её команда — слово COMPOUND_OUTPUT.
    Фигурные скобки ({a,b}, {1..3}) раскрываются до разбора слов.

    Лексер не знает комментариев: их слова — лишние слова команды, и разбор с ними и без них различается (cp a b
    # restore — копия в каталог «#», echo ok # "⏎cp …⏎# ", printf x # > f). Если в команде есть комментарий,
    команды разбираются ещё раз по тексту без комментариев (without_comments) и идут после первых: хук видит оба
    прочтения. Второе начинается с того же состояния, что и первое (каталог, стек pushd, что записано
    раньше): метки UNIT_START и UNIT_RESTART в parens (см. walk).
    """
    command = lexer_text(command)
    commands = parse_levels(command)
    uncommented = without_comments(command)
    extra = parse_levels(uncommented) if uncommented is not None else []
    if commands and extra:
        commands[0] = commands[0]._replace(parens=UNIT_START + commands[0].parens)
        extra[0] = extra[0]._replace(parens=UNIT_RESTART + extra[0].parens)
    return commands + extra


MAX_LEVELS = 100  # уровней $( … ) в одной команде: каждый уровень разбирается проходом по вложенному тексту


def parse_levels(command):
    commands, text, levels = [], command, 0
    while text:  # уровень вложенности за проход: лексер запускается по разу на уровень
        levels += 1
        if levels > MAX_LEVELS:
            raise TooComplex(f'вложенность подстановок $( … ) глубже {MAX_LEVELS}')
        text, inner = hide_substitutions(text)
        commands += parse_simple(shell_words(expand_braces(mark_descriptors(text))))
        text = '\n'.join(inner)
    return commands


# Где в коде (вне кавычек, в том числе внутри $(…)) может начаться комментарий, кавычка или подстановка.
CODE_SPECIAL = re.compile(r'''[#'"\\`()]|\$[({']''')
QUOTED_SPECIAL = re.compile(r'''["\\`]|\$[({]''')  # внутри "…"
BRACE_SPECIAL = re.compile(r'''[}'"\\`]|\$[({']''')  # внутри ${…}
BACKTICK_SPECIAL = re.compile(r'[`\\]')
ANSI_SPECIAL = re.compile(r"['\\]")
WORD_START = frozenset(' \t\n;&|(<>')  # не «)» ($(echo)#x — одно слово) и не \r: так считает bash


def word_start(text, position):
    """Начинается ли в position слово: в начале текста или после пробела, ;&|()<> (не экранированных \\);
    склейка строк (\\ и перевод строки) перед ним не в счёт."""
    while position >= 2 and text.startswith(CONTINUATION, position - 2):
        position -= 2
    if not position:
        return True
    if text[position - 1] not in WORD_START:
        return False
    slashes = 0
    while position - 1 - slashes > 0 and text[position - 2 - slashes] == '\\':
        slashes += 1
    return slashes % 2 == 0


def quoted_end(text, position, special):
    """Позиция после закрывающего символа строки `…` или $'…' с началом перед position (\\ экранирует)."""
    while True:
        match = special.search(text, position)
        if not match:
            return len(text)
        if match.group() == '\\':
            position = match.end() + 1
            continue
        return match.end()


def without_comments(command):
    """Текст без комментариев, как их видит bash: # в начале слова вне кавычек и вне ${…} (и внутри $(…)) — до
    конца строки, кавычки и \\ в нём ничего не значат. None — комментариев нет. Слова любого комментария лексер
    счёл бы словами команды: cp a b # restore — копия в каталог «#». Проход линейный: от одного особого символа к
    следующему."""
    if '#' not in command:
        return None
    out, last, position, stack, found = [], 0, 0, [], False
    while True:
        context = stack[-1] if stack else ''
        special = QUOTED_SPECIAL if context == '"' else BRACE_SPECIAL if context == '{' else CODE_SPECIAL
        match = special.search(command, position)
        if not match:
            break
        token, start, position = match.group(), match.start(), match.end()
        if token == '\\':
            position += 1
        elif token == "'":
            end = command.find("'", position)
            position = len(command) if end < 0 else end + 1
        elif token == "$'":
            position = quoted_end(command, position, ANSI_SPECIAL)
        elif token == '`':
            position = quoted_end(command, position, BACKTICK_SPECIAL)
        elif token == '"':
            stack.pop() if context == '"' else stack.append('"')
        elif token in ('$(', '${'):
            stack.append(token[1])
        elif token == '}' or token == ')':
            if context in ('{', '('):
                stack.pop()
        elif token == '(':
            if context == '(':
                stack.append('(')
        elif token == '#' and word_start(command, start):
            end = command.find('\n', start)
            end = len(command) if end < 0 else end
            found = True
            out.append(command[last:start])
            last = position = end
    if not found:
        return None
    out.append(command[last:])
    return ''.join(out)


# Код: вне кавычек и внутри $(…); case — ключевое слово (рядом с heredoc внутри $( … ) — не разбираю).
HEREDOC_CODE_SPECIAL = re.compile(r'''[#'"\\`()\n]|\$[({'\[]|(?<![\w-])case(?=[ \t\n])''')
HEREDOC_QUOTED_SPECIAL = re.compile(r'''["\\`]|\$[({\[]''')  # внутри "…"
HEREDOC_BRACE_SPECIAL = re.compile(r'''[}'"\\`;&|<>()]|\$[({']''')  # внутри ${…}: и знаки операторов
WORD_BOUNDARY = frozenset(' \t\n;&|()<>')  # кончают слово для bash (см. joins_word)
ARITHMETIC_SPECIAL = re.compile(r'''['"\\`()\]]|\$[({'\[]''')  # внутри $(( … )), (( … )), $[ … ]: # — не комментарий
HEREDOC_REASON = (
    'В команде есть то, где хук не видит границ слов и команд: heredoc с меткой из подстановки (<<$(echo EOF)), '
    '$(( … ), закрытая одной скобкой (это $( ( … ) … ), а не арифметика), ${…} со знаками ;&|()<> внутри '
    "(${x:-;}) или heredoc рядом с case внутри $( … ). Где кончаются тело heredoc или слово и начинаются команды, не "
    "видно, поэтому команда отклонена. "
    "Запиши иначе: метку heredoc — обычным словом (<<'EOF'), значение с ; — в кавычках."
)


def heredoc_delimiter(command, position):
    """Метка heredoc с позиции position, как у bash — слово после снятия кавычек и \\: (метка, в кавычках ли, конец
    слова). Метка '' без кавычек — слова нет (<< без метки — не heredoc), <<'' — пустая метка (тело до пустой строки);
    None — в слове $(, ${, `, $' или $", которые хук в метке не разбирает; прочий $ — буква метки (<<"PRICE$")."""
    parts, quoted, size = [], False, len(command)
    while position < size and command[position] not in ' \t\n;&|()<>':
        char = command[position]
        if char == "'":
            end = command.find("'", position + 1)
            if end < 0:
                return None, True, size
            parts.append(command[position + 1:end])
            quoted, position = True, end + 1
        elif char == '"':
            end = position + 1
            while end < size and command[end] != '"':
                if command[end] == '`' or (command[end] == '$' and command[end + 1:end + 2] in ('(', '{')):
                    return None, True, size
                end += 2 if command[end] == '\\' else 1
            if end >= size:
                return None, True, size
            parts.append(re.sub(r'\\([$`"\\\n])', r'\1', command[position + 1:end]))
            quoted, position = True, end + 1
        elif char == '\\':
            if command[position + 1:position + 2] in ('', '\n'):
                return None, True, size
            parts.append(command[position + 1])
            quoted, position = True, position + 2
        elif char == '`' or (char == '$' and command[position + 1:position + 2] in ('(', '{', "'", '"')):
            return None, quoted, size
        else:
            parts.append(char)
            position += 1
    return ''.join(parts), quoted, position


def joined_end(command, position, delimiter, dash):
    """Строка-метка heredoc без кавычек у метки с позиции position, как у bash: \\ с переводом строки склеивает
    строки тела, и конец ищется по склеенной строке (one\\⏎EOF — не конец, EO\\⏎F — конец). (начало строки-метки,
    её конец) или None."""
    size, parts, first = len(command), [], position
    while position <= size:
        stop = command.find('\n', position)
        stop = size if stop < 0 else stop
        line = command[position:stop]
        if (len(line) - len(line.rstrip('\\'))) % 2:
            parts.append(line[:-1])
        else:
            joined = ''.join(parts) + line
            if (joined.lstrip('\t') if dash else joined) == delimiter:  # у <<- табы — в начале склеенной строки
                return first, stop
            parts, first = [], stop + 1
        position = stop + 1
    return None


def delimiter_lines(command, starts):
    """Строки-метки: (метка, <<- ли) -> [(начало строки, конец строки)] по порядку. У << строка равна метке, у <<-
    — после снятия табов в начале, как у bash (пробелы и хвостовые пробелы метку не дают). Второй словарь — строки,
    где метка вплотную к «)» (E), E )): внутри $( … ) bash кончает ими и тело, и подстановку; конец — после метки."""
    exact = {delimiter for _, _, delimiter, _, dash in starts if delimiter is not None and not dash}
    tabbed = {delimiter for _, _, delimiter, _, dash in starts if delimiter is not None and dash}
    ends, closers, line, size = {}, {}, 0, len(command)
    while line <= size:
        stop = command.find('\n', line)
        stop = size if stop < 0 else stop
        text = command[line:stop]
        if text in exact:
            ends.setdefault((text, False), []).append((line, stop))
        if tabbed and text.lstrip('\t') in tabbed:
            ends.setdefault((text.lstrip('\t'), True), []).append((line, stop))
        if ')' in text:
            head = text[:text.index(')')].rstrip(' \t')
            if head in exact:
                closers.setdefault((head, False), []).append((line, line + len(head)))
            if tabbed and head.lstrip('\t') in tabbed:
                closers.setdefault((head.lstrip('\t'), True), []).append((line, line + len(head)))
        line = stop + 1
    return ends, closers


@functools.lru_cache(maxsize=16)
def heredoc_scan(command):
    """Проход по коду, как его видит bash: кавычки, комментарии, ${…}, $(…), <(…), `…` и арифметика. Возвращает
    (heredoc — ((начало <<, перевод строки перед телом, начало строки-метки, конец строки-метки, метка в кавычках
    ли), …); есть ли то, где хук не видит границ: heredoc с меткой, которую он не разбирает, $(( … ), закрытая
    одной «)», ${…} со знаками операторов в коде; позиции \\' внутри $'…' в коде;
    позиции для OPERATOR_MARK — после открывающей кавычки строки из одних знаков операторов и перед \\ со знаком
    оператора в начале слова, в коде).

    Тело начинается, как у bash, после конца строки команды: перевод строки в кавычках, после \\ и внутри $( … ) или
    <( … ), открытых после метки, её не кончает (awk <<'E' '⏎{print}⏎', cat <<E; x=$(⏎…⏎)), а внутри ( … ) и { … }
    — кончает. Тела heredoc одной строки идут друг за другом. Метка — слово после снятия кавычек (<<E'X' — EX),
    строка-метка — равная ей (у <<- — без табов в начале). << в кавычках, комментарии, после \\, в ${…}, `…` и
    арифметике и << без строки-метки — не heredoc: строки ниже разбираются как команды. Проход линейный:
    строки-метки собраны заранее, особые символы ищутся только до следующего <<."""
    starts = []
    for match in HEREDOC_OPEN.finditer(command):
        delimiter, quoted, end = heredoc_delimiter(command, match.end())
        if delimiter != '' or quoted:
            starts.append((match.start(), end, delimiter, quoted, bool(match.group(1))))
    ends, closers = delimiter_lines(command, starts) if starts else ({}, {})
    heredocs, escapes, pending, hidden, position, stack, index = [], [], {}, False, 0, [], 0
    marks, substitutions = [], 0  # куда вставить OPERATOR_MARK; сколько открыто $( и <(; pending — по их числу
    braces, case_inside, size = [], False, len(command)  # начала ${ и в коде ли; case внутри $( … )
    while True:
        context = stack[-1] if stack else ''
        special = HEREDOC_QUOTED_SPECIAL if context == '"' else HEREDOC_BRACE_SPECIAL if context == '{' \
            else ARITHMETIC_SPECIAL if context in ('A', 'a', '[') else HEREDOC_CODE_SPECIAL
        match = special.search(command, position, starts[index][0] if index < len(starts) else len(command))
        if not match and index < len(starts):
            start, end, delimiter, quoted, dash = starts[index]
            index += 1
            if start >= position and context in ('', '(', '$'):
                if delimiter is None:
                    hidden = True  # метку не разобрал: где тело, не видно
                else:
                    pending.setdefault(substitutions, []).append((start, delimiter, quoted, dash))
                position = end
            else:  # в кавычках, комментарии, после \\ или в арифметике: не heredoc, строки ниже — команды
                position = max(position, start)
            continue
        if not match:
            hidden = hidden or (case_inside and bool(heredocs))
            return tuple(heredocs), hidden, tuple(escapes), tuple(marks)
        token, start, position = match.group(), match.start(), match.end()
        code = context in ('', '(', '$')
        if token == '\n':  # тела heredoc снаружи $( … ) — после конца внешней строки (pending другой глубины)
            line_end = start
            pending_now = pending.pop(substitutions, [])
            for opened, delimiter, quoted, dash in pending_now:
                span = first_line(ends.get((delimiter, dash), ()), line_end)
                closer = first_line(closers.get((delimiter, dash), ()), line_end) if substitutions else None
                if not quoted and command.find('\\\n', line_end + 1, span[0] if span else size) >= 0:
                    # Склейка строк тела: конец — по склеенным строкам; нет его — тело до конца команды, как у
                    # bash, и команд дальше нет (разбор кончается: без этого каждый heredoc искал бы до конца).
                    span = joined_end(command, line_end + 1, delimiter, dash) or (size, size)
                    hidden = hidden or bool(substitutions)  # склейка внутри $( … ): где конец, не разбираю
                if closer and (not span or closer[0] < span[0]):
                    heredocs.append((opened, line_end) + closer + (quoted,))
                    line_end = closer[1]
                    # E) кончает подстановку; тело следующего heredoc той же строки bash читает дальше — не разбираю
                    hidden = hidden or index_after(pending_now, opened)
                    break
                if span:
                    heredocs.append((opened, line_end) + span + (quoted,))
                    line_end = span[1]
            position = max(position, line_end)  # << внутри тел остаётся позади: не heredoc
        if code and token in ('\\', "'", '"') and word_start(command, start) and operator_word(command, start):
            marks.append(start)  # ';' \; ';'\| — слово, а не оператор
        if context == '{' and token in OPERATOR_CHARS and braces[-1]:
            hidden = True  # ${x:-;} в коде: лексер (shlex) режет слово по ; — где оно кончается, не разобрал
        if token == '\\':
            if command.startswith('\n', position) and joins_word(command, start):
                hidden = True  # $\⏎(, ca\⏎se: bash склеит слово до разбора, хук — нет
            position += 1
        elif token == "'":
            end = command.find("'", position)
            position = len(command) if end < 0 else end + 1
        elif token == "$'":
            position = ansi_end(command, position, escapes)
        elif token == '`':
            position = quoted_end(command, position, BACKTICK_SPECIAL)
        elif token == '"':
            stack.pop() if context == '"' else stack.append('"')
        elif token == '$(':
            if command.startswith('(', position):
                stack.append('A')  # $(( … ))
                position += 1
            else:
                stack.append('$')
                substitutions += 1
        elif token in ('${', '$['):
            stack.append(token[1])
            if token == '${':
                braces.append(code)
        elif token == '(':
            if context in ('A', 'a'):
                stack.append('a')
            elif command.startswith('(', position):
                stack.append('A')  # (( … )), for((, while((
                position += 1
            elif start and command[start - 1] in '<>':
                stack.append('$')  # <( … ), >( … ) — как $( … )
                substitutions += 1
            elif context in ('(', '$'):
                stack.append('(')
        elif token == ')':
            if context in ('(', '$', 'a', 'A'):
                stack.pop()
            if context == '$':
                # heredoc в $( … ), закрытой до перевода строки: тело bash читает после внешней строки и в своём
                # порядке — не разбираю
                hidden = hidden or bool(pending.pop(substitutions, None))
                substitutions -= 1
            if context == 'A':
                if command.startswith(')', position):
                    position += 1
                else:
                    hidden = True  # $(( закрыта одной «)»: это $( ( … ) … ), а не арифметика — не разобрал
        elif token == '}' or token == ']':
            if context == ('{' if token == '}' else '['):
                stack.pop()
                if token == '}':
                    braces.pop()
        elif token == 'case':
            case_inside = case_inside or bool(substitutions and word_start(command, start))
        elif token == '#' and word_start(command, start):
            end = command.find('\n', start)
            position = len(command) if end < 0 else end


def ansi_end(text, position, escapes):
    """Позиция после закрывающей кавычки $'…' с началом перед position; позиции \\' в ней — в escapes."""
    while True:
        match = ANSI_SPECIAL.search(text, position)
        if not match:
            return len(text)
        if match.group() == "'":
            return match.end()
        if text.startswith("'", match.end()):
            escapes.append(match.start())
        position = match.end() + 1


def hidden_heredoc(command):
    """Есть ли в команде то, где хук не видит границ слов и команд (см. heredoc_scan): heredoc с меткой из
    подстановки (<<$(…)), (( … ), закрытая одной скобкой, ${…} со знаками операторов в коде, heredoc рядом с case
    внутри $( … ) («)» шаблона проход принимает за конец подстановки и ищет тело не там), heredoc в $( … ),
    закрытой до перевода строки, склейка \\⏎ посреди слова ($\\⏎(, ca\\⏎se) — не разобрал, отказ."""
    if not any(mark in command for mark in ('<<', '((', '${', '\\\n')):
        return False
    return heredoc_scan(command)[1]


def operator_word(command, position):
    """Слово с позиции position — из одних знаков операторов в кавычках или после \\ (';', \\;, ';'\\|): лексер
    (shlex) после снятия кавычек принял бы его за оператор. Слово с другими знаками (';'x) — нет: его не трогаем."""
    size, seen = len(command), False
    while position < size and command[position] not in ' \t\n;&|()<>':
        char = command[position]
        if char == '\\':
            text, position = command[position + 1:position + 2], position + 2
            if text == '\n':
                continue  # склейка строк — слово продолжается
            if not text:
                return False
        elif char in '\'"':
            end = command.find(char, position + 1)
            text = command[position + 1:end]
            if end < 0 or (char == '"' and any(c in text for c in '\\$`')):
                return False
            position = end + 1
        else:
            return False
        if not set(text) <= OPERATOR_CHARS:
            return False
        seen = seen or bool(text)
    return seen


def lexer_text(command):
    """Команда для лексера хуков (shlex), для bash та же. \\' внутри $'…' — \\x27: лексер не знает $'…' и закрыл бы
    строку на \\' (echo $'\\''; cp …; echo \\' он читал как одну строку). Перед знаками операторов в кавычках и после
    \\ в начале слова — OPERATOR_MARK: cat f ';' > g и cat f \\; > g лексер читал как cat f; > g — запись пустой
    команды. Тела heredoc не меняются."""
    if "'" not in command and '"' not in command and '\\' not in command:
        return command
    _, _, escapes, marks = heredoc_scan(command)
    parts, last = [], 0
    for position, size, text in sorted([(p, 2, '\\x27') for p in escapes] + [(p, 0, OPERATOR_MARK) for p in marks]):
        parts += [command[last:position], text]
        last = position + size
    return ''.join(parts) + command[last:]


def parse_simple(tokens):
    commands, parens, piped, closed = [], '', False, False
    words, outputs, inputs, streams, appends, herestrings, heredoc = [], [], [], [], [], [], False
    descriptor, sources = None, []  # номер перед следующим < или > ('2' из 002>); перенаправления ввода
    i = 0
    while i <= len(tokens):
        token = tokens[i] if i < len(tokens) else ';'
        following = tokens[i + 1] if i + 1 < len(tokens) else ''
        if token[:1] == FD_MARK and token[1:].isdigit():
            descriptor = token[1:].lstrip('0') or '0'
            i += 1
            continue
        if token in COMMAND_SEPARATORS:
            if words or outputs or inputs:
                commands.append(Simple(words, outputs, inputs, streams, appends, piped, heredoc, herestrings, parens,
                                       sources))
                parens = ''
            if words or outputs or inputs or token in '()':
                piped = token in ('|', '|&')
            if token in '()':
                parens += token
            closed = token == ')'
            words, outputs, inputs, streams, appends, herestrings, heredoc = [], [], [], [], [], [], False
            sources = []
        elif token in FILE_REDIRECTS:
            if not (token == '>&' and (following.isdigit() or following == '-')) and following != '/dev/null':
                outputs.append(following)
                if token in ('>>', '&>>'):
                    appends.append(following)
                if descriptor not in (None, '1'):
                    streams.append(following)  # 2> файл: туда пишет не команда, а её ошибки
                if closed and not words:
                    words.append(COMPOUND_OUTPUT)
            if token == '<>' or descriptor == '0':
                sources.append((descriptor, token, following))  # <> читают и пишут; 0>x, 0>&1
            i += 1
        elif token in ('<', '<<', '<<<', '<&'):
            if token == '<':
                inputs.append(following)
            heredoc += token == '<<'
            if token == '<<<':
                herestrings.append(following)
            sources.append((descriptor, token, following))
            i += 1
        else:
            words.append(token)
        descriptor = None
        i += 1
    return commands


def block_words(words):
    """Слова оболочки в начале простой команды: SHELL_KEYWORDS и начало составной (BLOCK_OPENERS); после
    начала, которое не из SHELL_KEYWORDS (for, case), — конец. Префикс time [-p] [--] пропускается, как и «!»:
    time { …; } > f, ! time case …"""
    timed = False
    for word in words:
        if word == 'time' or (timed and word in ('-p', '--')):
            timed = True
            continue
        timed = False
        if word not in SHELL_KEYWORDS and word not in BLOCK_OPENERS:
            return
        yield word
        if word not in SHELL_KEYWORDS:
            return


def opens_case(words):
    """Слова простой команды начинают case (и после then, do, {, time…): шаблоны case хук не разбирает — их
    «)» и «(» лексер принимает за скобки подоболочки, поэтому разбор такой команды неясен."""
    return 'case' in block_words(words)


# Обёртки перед настоящей командой: сколько позиционных аргументов пропустить (timeout 60 …).
WRAPPERS = {**dict.fromkeys(COMMAND_WRAPPERS, 0), 'timeout': 1, 'xargs': 0}


def unwrap(words):
    """(обёртки, слова настоящей команды): без присваиваний, слов оболочки (if, do…) и обёрток
    (sudo -u root, timeout -s KILL 10, nice -n 5, env -u X, xargs -n1…) с их опциями."""
    wrappers, args = [], list(words)
    while args:
        if ASSIGNMENT.match(args[0]):
            args = args[1:]
            continue
        name = os.path.basename(args[0])
        if name in SHELL_KEYWORDS:
            args = args[1:]
            continue
        if name not in WRAPPERS:
            break
        _, _, index = parse_options(args, *VALUE_OPTIONS[name], stop_at_positional=True)
        wrappers.append(name)
        args = args[index + WRAPPERS[name]:]
    return wrappers, args


def strip_wrappers(args):
    """Настоящая команда без присваиваний, ключевых слов оболочки и обёрток (sudo, timeout…)."""
    return unwrap(args)[1]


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
FIND_ENDS = (';', '+', OPERATOR_MARK + ';')  # конец команды -exec: \; и ';' — слово с OPERATOR_MARK


def find_exec(args):
    """Команды, которые запускает find: … -exec|-execdir|-ok|-okdir команда … ; | +."""
    result, index = [], 0
    while index < len(args):
        if args[index] in FIND_EXEC:
            end = index + 1
            while end < len(args) and args[end] not in FIND_ENDS:
                end += 1
            result.append(args[index + 1:end])
            index = end
        index += 1
    return result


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
    """~, $HOME, ${HOME} и $CLAUDE_CONFIG_DIR из окружения хука (тот же пользователь, что у команды)."""
    def value(match):
        name = match.group(1) or match.group(2)
        return os.environ.get(name, match.group(0)) if name == 'CLAUDE_CONFIG_DIR' else os.path.expanduser('~')
    word = re.sub(r'\$\{(HOME|CLAUDE_CONFIG_DIR)\}|\$(HOME|CLAUDE_CONFIG_DIR)(?!\w)', value, word)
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
    cd - без известного прежнего. Конец составной команды ({ …; } > f, fi > f, done > f, esac > f)
    выполняется в каталоге её начала: файл перенаправления bash открывает до тела, а cd внутри
    { … } действует дальше. Второй разбор того же текста (UNIT_RESTART) — снова с каталога его начала.
    """
    oldpwd, stack, saved, blocks, units = None, [], [], [], []
    for simple in commands:
        for paren in simple.parens:
            if paren == UNIT_START:
                units.append((cwd, oldpwd, list(stack), list(saved), list(blocks)))
            elif paren == UNIT_RESTART:
                if units:
                    cwd, oldpwd, stack, saved, blocks = units.pop()
            elif paren == '(':
                saved.append((cwd, oldpwd, list(stack), len(blocks)))
            elif saved:
                cwd, oldpwd, stack, opened = saved.pop()
                del blocks[opened:]
        if simple.words[:1] and simple.words[0] in BLOCK_CLOSERS:
            yield simple, blocks.pop() if blocks else cwd
            continue
        blocks += [cwd for word in block_words(simple.words) if word in BLOCK_OPENERS]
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


def with_nested(commands, depth=0):
    """Команды и сразу после каждой bash -c '…', sh -c, eval … — команды, которые она запускает.
    Вложенные идут в своей подоболочке: cd внутри не меняет каталог снаружи."""
    result, closing = [], ''
    for simple in commands:
        if closing:
            simple, closing = simple._replace(parens=closing + simple.parens), ''
        result.append(simple)
        script = nested_script(simple.words) if depth < MAX_NESTING else None
        inner = with_nested(parse_commands(script), depth + 1) if script else []
        if inner:
            inner[0] = inner[0]._replace(parens='(' + inner[0].parens)
            result += inner
            closing = ')' * max(1, sum(c.parens.count('(') - c.parens.count(')') for c in inner))
    return result


class BashText:
    """Текст Bash-команды одного вызова: тела heredoc убираются и команда разбирается один раз
    для всех проверок."""

    def __init__(self, command):
        self.command = command

    @functools.cached_property
    def stripped(self):
        return strip_heredocs(self.command)

    @functools.cached_property
    def commands(self):
        """Простые команды текста без тел heredoc: известные подстановки ($(pwd), $HOME…) — метками
        (см. expand_known), после bash -c '…' и eval — команды, которые они запускают."""
        return with_nested(parse_commands(mark_known_expansions(self.stripped)))

    @functools.cached_property
    def bodies(self):
        return heredoc_bodies(self.command)

    @functools.cached_property
    def joined_bodies(self):
        """Тела heredoc одним текстом: склеиваются один раз на команду, а не на каждую простую команду."""
        return '\n'.join(self.bodies)

    @functools.cached_property
    def with_shell_bodies(self):
        """Команды и, если в команде есть оболочка (bash <<EOF), — команды из тел heredoc."""
        if not any(command_name(c.words)[0] in SHELLS for c in self.commands):
            return self.commands
        return self.commands + [c for body in self.bodies
                                for c in with_nested(parse_commands(mark_known_expansions(body)))]


# ---------- подстановка, которую bash выполнит из текста в кавычках ----------
# Индекс массива bash вычисляет арифметически и раскрывает в нём $(…) и `…` даже из текста в одинарных
# кавычках: [[ 'a[$(cmd)]' -eq 0 ]], test -v, printf -v, read, let, declare, unset, (( … )), a['$(cmd)']=1,
# ${a['$(cmd)']}. Так же он вычисляет значение переменной, попавшей в арифметику ([[ $x -eq 0 ]], $((x)),
# ${!x}), а ${x@P} раскрывает значение как приглашение. Лексер видит там строку, а не команду; разбирать
# это хук не берётся: такая команда — отказ (hidden_substitution).

# Команды, которые вычисляют индекс в своих словах (bash 5.2: [ и test — с -v, printf — с -v). export,
# readonly, mapfile, readarray и getopts на 5.2 индекс не вычисляют, но берут имя переменной — строже.
INDEX_COMMANDS = frozenset({'[[', '[', 'test', 'let', 'declare', 'typeset', 'local', 'readonly', 'export',
                            'unset', 'read', 'mapfile', 'readarray', 'wait', 'getopts'})
# Где bash вычисляет и значения переменных (см. hidden_substitution), в команде подозрителен любой текст с $(
# или ` — кроме слов самих [[, [ и test: [[ $x == '$(foo)' ]] — сравнение строк.
DECLARERS = frozenset({'declare', 'typeset', 'local'})  # с -i или -n значения дальше вычисляются
STDIN_READERS = frozenset({'read', 'mapfile', 'readarray'})  # тело heredoc — значение переменной
TEST_COMMANDS = frozenset({'[[', '[', 'test'})
TEST_ARITHMETIC = frozenset({'-eq', '-ne', '-lt', '-le', '-gt', '-ge', '-v'})  # [[ … ]] с ними — арифметика
# Тело ${…} с арифметикой или раскрытием значения: ${a[…]}, ${#a[…]}, ${!x}, ${s:offset}, ${x@P}
# (${x:-y}, ${x:=y}, ${x:+y}, ${x:?y} — не арифметика).
PARAMETER_ARITHMETIC = re.compile(r'!|[^:]*\[|#?\w+:(?![-=+?])|.*@P$', re.S)
UNESCAPED_BRACKET = re.compile(r'(?<!\\)\[')
# Опции со значением у команд, которые берут имя переменной: (буквы со значением, буквы, чьё значение — имя).
NAME_OPTIONS = {'read': ('adinNptu', 'a'), 'mapfile': ('dnOsuCc', ''), 'readarray': ('dnOsuCc', ''),
                'printf': ('v', 'v'), 'wait': ('p', 'p')}
# Присваивание массиву целиком: a=(…), a+=(…), declare -a a=(…) — слово перед «(».
ARRAY_ASSIGNMENT = re.compile(r'^[A-Za-z_]\w*\+?=$')
ELEMENT_INDEX = re.compile(r'\[.*?\](?=\+?=)', re.S)
# Присваивание элементу простой командой: a[k]=v, a[k]+=v — индекс (до последней «]» перед = или +=).
ELEMENT_ASSIGNMENT = re.compile(r'[A-Za-z_]\w*(\[.*\])\+?=', re.S)
LITERAL_SUBSTITUTION = re.compile(r'\$\(|`')
UNCLOSED_INDEX = re.compile(r'[A-Za-z_]\w*\[[^\]]*$')  # имя[ без «]» в том же слове
EXPANSION = re.compile(r'[$`]')
ANSI_ESCAPE = re.compile(r'\\(?:x([0-9a-fA-F]{1,2})|([0-7]{1,3})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8}))')
SUBSTITUTION_REASON = (
    'В команде есть $(…) или `…` в кавычках там, где bash вычисляет индекс массива или арифметику '
    "([[ 'a[$(…)]' -eq 0 ]], test -v, printf -v, read, let, declare, unset, (( … )), $(( … )), a['$(…)']=1, "
    '${a[…]}, переменная со значением a[$(…)] в арифметике, ${x@P}): bash выполнит подстановку в индексе '
    'массива, а хук её не судит, поэтому команда отклонена. Запиши действие явной командой, без подстановки '
    'внутри индекса или арифметики.'
)


def ansi_decoded(word):
    """Слово, где \\xHH, \\nnn, \\uHHHH и \\UHHHHHHHH раскрыты, как в $'…' (shlex их не раскрывает)."""
    def char(match):
        digits = next(group for group in match.groups() if group)
        value = int(digits, 8 if match.group(2) else 16)
        return chr(value) if value < 0x110000 else match.group(0)
    return ANSI_ESCAPE.sub(char, word)


def in_subscript(word, pattern):
    """Есть ли в слове после «[» (не \\[) совпадение pattern. Без регулярки с .*: на слове из тысяч «[»
    она перебирала бы его квадратично."""
    bracket = UNESCAPED_BRACKET.search(word)
    return bool(bracket and pattern.search(word, bracket.end()))


def subscript_substitution(word):
    """Индекс с $( или ` в слове: [[ 'a[$(cmd)]' -eq 0 ]]."""
    return in_subscript(word, LITERAL_SUBSTITUTION)


def subscript_expansion(word):
    """Индекс с $ или ` в слове: printf -v "a[$p" — значение p bash раскроет в индексе."""
    return in_subscript(word, EXPANSION)


def arithmetic_text(text):
    """Есть ли в тексте ((, $[ или ${…} с арифметикой (PARAMETER_ARITHMETIC), в том числе вложенное: ${x:-${!y}}.
    Ищется где угодно, и в кавычках: где кончаются кавычки внутри "$(…)", хук не разбирает (не разобрал —
    отказ). Тело каждого ${ кончается на ближайшей «}» или следующем ${, и каждая «}» ищется один раз:
    проход линейный."""
    if '((' in text or '$[' in text:
        return True
    starts = [match.start() for match in re.finditer(r'\$\{', text)]
    close = -1
    for index, start in enumerate(starts):
        if close < start:
            close = text.find('}', start)
            close = len(text) if close < 0 else close
        end = min(close, starts[index + 1]) if index + 1 < len(starts) else close
        if PARAMETER_ARITHMETIC.match(text, start + 2, end):
            return True
    return False


def evaluates(name, args):
    """Вычисляет ли команда индекс в своих словах: INDEX_COMMANDS, printf — только с -v."""
    if name == 'printf':
        return bool(args) and args[0].startswith('-v')
    return name in INDEX_COMMANDS


def variable_names(name, args):
    """Слова, которые команда берёт как имя переменной (в нём bash вычисляет индекс): операнды read,
    unset, declare…, значение printf -v, read -a, wait -p, слово после -v у test и [, имя getopts.
    У присваивания (declare x=1) — часть до «=»."""
    if name in ('test', '['):
        return [word for option, word in zip(args, args[1:]) if option == '-v']
    if name == 'getopts':
        return args[1:2]
    short, named = NAME_OPTIONS.get(name, ('', ''))
    # У printf и wait опции кончаются на первом операнде (формате): printf -v x '%s' -v — не вторая -v.
    options, positional, _ = parse_options([name] + args, short, stop_at_positional=name in ('printf', 'wait'))
    names = [value for option, value in options if value is not None and option[1:] in named]
    if name in ('printf', 'wait'):
        return names
    return names + [word.split('=', 1)[0] for word in positional]


def element_index(word):
    """Индекс элемента составного присваивания ([k]=v, [k]+=v) или ''."""
    match = ELEMENT_INDEX.match(word)
    return match.group(0) if match else ''


def unclear_element(word):
    """Элемент составного присваивания, который начинается с «[», но без «]=» в том же слове: индекс разбит
    пробелами или кавычками ([1 + '$(…)']=v), где он кончается, хук не разбирает."""
    return word.startswith('[') and not ELEMENT_INDEX.match(word)


def assignment_words(words):
    """Слова простой команды после time [-p] [--], coproc и ключевых слов (do, then, !…): там bash ещё
    принимает присваивание (time a[$1]=x, ! time -p a[…]=x)."""
    index = 0
    while index < len(words) and (words[index] in SHELL_KEYWORDS or words[index] in ('time', 'coproc')
                                  or (words[index] in ('-p', '--') and index and words[index - 1] in ('time', '-p'))):
        index += 1
    return words[index:]


def unclear_assignment(words):
    """Присваивание элементу в начале простой команды (после x=1, do, then, time…), где у «[» нет «]» в том же
    слове: индекс разбит пробелами или кавычками (a[1 + $1]=x, a[ '$(…)' ]=x), где он кончается, хук не разбирает."""
    for word in assignment_words(words):
        if UNCLOSED_INDEX.match(word):
            return True
        if not (ELEMENT_ASSIGNMENT.match(word) or ASSIGNMENT.match(word)):
            return False
    return False


def assigned_indexes(words):
    """Индексы присваиваний элементам в начале простой команды: a[$1]=x, после x=1, do, then, time…"""
    for word in assignment_words(words):
        match = ELEMENT_ASSIGNMENT.match(word)
        if match:
            yield match.group(1)
        elif not ASSIGNMENT.match(word):
            return


def hidden_substitution(bash):
    """Выполнит ли bash подстановку, которую хук не видит: $( или ` из текста в кавычках там, где bash
    вычисляет индекс массива или арифметику.

    Да, если слово с индексом, где $( или ` (после снятия кавычек и раскрытия $'…'), — присваивание или
    обёртка перед командой, имя команды, слово команды из INDEX_COMMANDS или внутри [[ … ]], индекс любого
    элемента a=(… [k]=v …). Если bash в команде вычисляет и значения переменных — arithmetic_text, let,
    declare/typeset/local с -i или -n, [[ … ]] с TEST_ARITHMETIC, индекс с $ в слове команды из
    INDEX_COMMANDS ("a[$p"), элемента массива или присваивания элементу (a[$1]=x), элемент a=(… [1 + …]=v …)
    и присваивание a[1 + …]=x с индексом, разбитым пробелами, имя переменной из подстановки (printf -v "$1",
    unset "$1", см. variable_names) — то и любое другое слово, строка <<< или тело heredoc read/mapfile с $( или `:
    текст может попасть в индекс через переменную или вывод подстановки. Текст из файлов и окружения хук не видит.
    Да и тогда, когда в тексте есть [ или арифметика, а $( или ` в кавычках лексер делит грубо
    (coarse_quoted_substitution): не разобрал — отказ.
    """
    commands = bash.with_shell_bodies
    decode = ansi_decoded if "$'" in bash.command else (lambda word: word)

    def has(check, words):
        return any(check(word) or check(decode(word)) for word in words)

    shell_bodies = bash.bodies if commands is not bash.commands else []
    texts = [bash.stripped] + shell_bodies + [s for s in (nested_script(c.words) for c in commands) if s]
    arithmetic = any(arithmetic_text(text) for text in texts)
    # Индекс ([) или арифметика при словах, которые лексер поделил грубо: не разобрал — отказ.
    if any(('[' in text or arithmetic) and coarse_quoted_substitution(text) for text in texts):
        return True
    others, inside_test, heredoc, previous, array = [], False, False, [], False
    for simple in commands:
        wrappers_and_name = len(simple.words) - len(strip_wrappers(simple.words)) + 1
        name, args = command_name(simple.words)
        test = inside_test or name == '[['
        inside_test = test and ']]' not in simple.words
        words = simple.words + simple.outputs + simple.inputs + simple.herestrings
        indexed = test or evaluates(name, args)
        if simple.parens:  # элементы a=(… [k]=v …) идут до «)», и по нескольким строкам
            array = simple.parens.endswith('(') and bool(previous) and bool(ARRAY_ASSIGNMENT.match(previous[-1]))
        previous = simple.words
        elements = [element_index(word) for word in simple.words] if array else []
        assigned = list(assigned_indexes(simple.words))
        if has(subscript_substitution, (words if indexed else simple.words[:wrappers_and_name]) + elements + assigned):
            return True
        # Имя из подстановки (printf -v "$1", unset "$1"): индекс в нём хук не видит.
        names = variable_names(name, args) if indexed and not test else []
        arithmetic = arithmetic or name == 'let' or (test and not TEST_ARITHMETIC.isdisjoint(simple.words)) \
            or (name in DECLARERS and any(a.startswith('-') and ('i' in a or 'n' in a) for a in args)) \
            or (indexed and has(subscript_expansion, words)) or has(subscript_expansion, elements + assigned) \
            or (array and has(unclear_element, simple.words)) or unclear_assignment(simple.words) \
            or has(EXPANSION.search, names)
        heredoc = heredoc or (simple.heredoc and name in STDIN_READERS)
        if array or not (test or name in TEST_COMMANDS):  # a=( [ '$(…)' ]=y ): «[» — начало элемента, не test
            others += words
    return arithmetic and has(LITERAL_SUBSTITUTION.search, others + (bash.bodies if heredoc else []))
