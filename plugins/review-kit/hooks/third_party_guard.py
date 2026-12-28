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
Bash проверяется, когда команда пишет в файл вёрстки, стилей или скриптов (пути — от каталога
после cd, фигурные скобки раскрыты; cat/head/tail файла в страницу — как копия; sed -i и простые
perl -pi -e 's/…/…/' моделируются, а скрипт из одних d/p/q ничего не добавляет). Если содержимое
не видно (копия из подстановки, curl -o, dd, patch без файла, sed или perl, который модель не
повторит, sed -i с чужим адресом по файлам из xargs или $(…)), решение — ask.

ask — «хук не уверен в содержимом»: окна подтверждения нет, действие идёт обычным порядком
разрешений Claude Code, а причина уходит агенту в контекст вместе с результатом
(_common.hook_output). Человек во время разработки ничего не подтверждает: такие подключения
ловят ревью и CI проекта. Текст больше MAX_SCAN проверяется по первым MAX_SCAN символам (у правки —
добавленных строк): найденное подключение — отказ, иначе ask.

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
как и выключение хуков в настройках Claude Code (settings*.json, в том числе любое значение,
кроме true, у review-kit в enabledPlugins и пропажу true у включённого), выключение или удаление
плагина review-kit, удаление ~/.claude и запись в каталог плагинов (кроме обновления git pull).
Команду, которую хук не разбирает, но операнд которой — защищённый файл или каталог над ним, git,
который откатит или удалит такой файл, код, собирающий путь к настройкам, и запись в настройки,
содержимое которой не видно, хук тоже отклоняет: неуверенность этой защиты — отказ, а не ask
(.claude и ~/.claude ревью не видит). Эта защита проверяется первой и со своим бюджетом чтения;
не уложилась в пределы или команда больше MAX_COMMAND — тоже отказ.

Общий код обоих хуков — в _common.py, защита файла исключений, .claude, настроек и плагина —
в _settings_guard.py, движок sed — в _sed.py (рядом в этом каталоге).
Если проверка упала, вход не разобрался или проверка подключений не уложилась в бюджет времени
(2,5 с; без SIGALRM его держит поток-сторож) — ask и предупреждение пользователю (systemMessage):
хук не сработал, действие выполнено без проверки.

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
import sys

HOOK_NAME = 'third_party_guard'
SWITCHES = ('THIRD_PARTY_GUARD',)


def _fallback(error):
    """Общие модули хуков не загрузились: пропустить с причиной для агента и предупреждением
    пользователю, как сбой в _common.run_hook. Если и записать не удалось — код 2: действие
    блокируется."""
    if any(os.environ.get(name, '').lower() == 'off' for name in SWITCHES):
        sys.exit(0)
    what = type(error).__name__
    output = {
        'hookSpecificOutput': {
            'hookEventName': 'PreToolUse',
            'additionalContext': f'Действие выполнено без проверки хука: хук {HOOK_NAME} упал: {what}. '
                                 'Проверь результат: если действие подключило к страницам ресурс со '
                                 'стороннего сервера или изменило настройки Claude Code, верни как было.',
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
        BUDGET_SECONDS, COPIERS, FILE_TOOLS, INTERPRETERS, MARK, MAX_READ, MAX_SCAN, REMOTE_TARGET, SCRIPT_EXTENSIONS,
        STYLE_EXTENSIONS, TAR_NAMES, WRITE_HINT, BashText, OverBudget, SlowRegex, TooLarge, applied_edit,
        changed_texts, combined, command_options, config_list, copy_parts, curl_outputs, deny_on_timeout, edit_pairs,
        expand_known, failure_warning, file_path_of, find_exec,
        git_subcommand, in_vendor_dir, option_values, project_root, read_budgeted, read_config, read_text, readable,
        run_hook, shell_patch_verdict, tar_extract, text_of, unwrap, unzip_extract, url_host, walk, wget_outputs,
        within,
    )
    from _sed import apply_sed, only_selects, perl_inplace, sed_commands, sed_script_and_files  # noqa: E402
    from _settings_guard import guard_claude  # noqa: E402
except Exception as _error:  # noqa: BLE001
    if __name__ != '__main__':
        raise
    _fallback(_error)

__all__ = ['findings', 'check', 'decide', 'main', 'MAX_SCAN']  # имена, которые зовут и подменяют тесты

MAX_FINDINGS = 5000  # столько подключений в одной правке не бывает; дальше — ask, а не перебор
MAX_COMMAND = 256 * 1024  # Bash без тел heredoc: shlex разбирает ~5 мкс на символ
MAX_COPY_FILES = 64  # файлов из маски или каталога, которые хук читает при копии; больше — ask

# Скачанные скрипты и стили ведёт package_manager_guard (у него свои ASSET_EXTENSIONS: ещё шрифты и .map).
PACKAGED_EXTENSIONS = SCRIPT_EXTENSIONS + STYLE_EXTENSIONS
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

# Адрес, собранный из частей: 'https://' + 'cdn…', '//' + host. Неуверенный признак — ask, и только
# там, где строка загружает ресурс: .src =, src: и src= в объекте или атрибуте, setAttribute('src'),
# import(), importScripts(), new Image()/new Audio(); href — у элемента из createElement('link').
# fetch, axios, переходы и серверные строки ('https://' + process.env.HOST) — не загрузка в страницу.
CONCAT_URL = re.compile(r'''(["'`])((?:https?:)?//[^"'`/\s]{0,200})\1\s{0,40}\+''', re.I)
CONCAT_LOAD = re.compile(
    r'''(?:\.src|(?<![\w-])(?:src|srcset|poster))\s*[=:]\s*["'{(]?\s*$'''
    r'''|setAttribute\(\s*["'`](?:src|srcset|data)["'`]\s*,\s*$'''
    r'''|\bimport\(\s*$|\bimportScripts\([^)]*$|new\s+(?:Image|Audio)\(\s*$''', re.I)
CONCAT_HREF = re.compile(r'''(?:\.href\s*=|(?<![\w-])href\s*:)\s*$''', re.I)
CREATE_LOADER = re.compile(r'''createElement\(\s*["'`](?:script|link|img|iframe)["'`]''', re.I)
# Начало комментария: <!--, /*, // (не «://» и не «'//cdn…» в строке или атрибуте).
COMMENT_START = re.compile(r'''<!--|/\*|(?<![:\w"'`=(\\/*])//''')

# Запись Bash в файл вёрстки, стилей или скриптов: >, >>, >|, 1>, &>, &>>, tee, sed/perl -i,
# heredoc в интерпретатор. 2> (stderr) и >&2 (дубль дескриптора) — не запись в файл.
_PATH = r'''[^\s"'`<>|;&()]{1,1000}'''
BASH_REDIRECT = re.compile(r'''(?<![0-9&>])(?:&>>?|1?>>?\|?)[ \t]*["']?(''' + _PATH + ')')
BASH_WORD = re.compile(_PATH)
# Экранирование в тексте команды: src=\"https:\/\/…\" — тот же адрес.
BASH_ESCAPE = re.compile(r'''\\(["'/`])''')
INPLACE_FLAG = re.compile(r'(?:^|\s)(?:-[^\s-]{0,20}i|--in-place)')
EVAL_FLAG = re.compile(r'^(?:-[A-Za-z]{0,5}[ceEr]|--eval|--print|-p)$')
INTERPRETER_HEREDOC = re.compile(r'\b(?:python3?|node|php|ruby|perl)\b[^|;&<]{0,2000}<<')
# Адрес чужого хоста в скрипте замены sed/perl, цели которой не видны: имя хоста с точкой.
FOREIGN_URL = re.compile(r'''(?:https?:)?//(?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,63}(?![\w.-])''', re.I)
READ_STREAM = ('cat', 'head', 'tail', 'tac')  # отдают в stdout свои файлы или то, что пришло на вход


# ---------- поиск подключений ----------

Finding = collections.namedtuple('Finding', 'kind url line commented level')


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
        if CONCAT_LOAD.search(text, window, match.start()) or (
                CONCAT_HREF.search(text, window, match.start())
                and CREATE_LOADER.search(text, max(0, match.start() - 500), match.start())):
            add('адрес собирается из частей', match.group(2), match.start(2), level='ask')
    return found


def introduced(old, new, allow_hosts=()):
    """Действующие находки нового текста, которых не было в старом.

    Закомментированное подключение не действует: закомментировать существующее можно. Сравниваются
    вид и адрес действующих подключений с учётом числа повторов: дубль существующего подключения —
    новое подключение, а раскомментированное — новое действующее. Текст больше MAX_SCAN — см.
    introduced_in_large.
    """
    old, new = old or '', new or ''
    if len(old) > MAX_SCAN or len(new) > MAX_SCAN:
        return introduced_in_large(old, new, allow_hosts)
    before = collections.Counter((f.kind, f.url) for f in findings(old or '', allow_hosts) if not f.commented)
    result = []
    for finding in findings(new or '', allow_hosts):
        key = (finding.kind, finding.url)
        if finding.commented:
            continue
        if before[key]:
            before[key] -= 1
        else:
            result.append(finding)
    return result


def introduced_in_large(old, new, allow_hosts=()):
    """Текст больше MAX_SCAN целиком в бюджет времени не проверить: подключения ищутся в строках,
    которых не было в старом тексте (см. head_findings), без контекста вокруг них.

    Добавленная или убранная строка с границей многострочного комментария (<!--, -->, /*, */) может
    открыть подключение в строке, которая не менялась: тогда без найденного отказа — TooLarge (ask).
    """
    old_lines, new_lines = old.split('\n'), new.split('\n')
    kept, fresh = set(old_lines), set(new_lines)
    added = '\n'.join(line for line in new_lines if line not in kept)
    found = head_findings(added, allow_hosts, size=max(len(old), len(new)))
    if not any(f.level == 'deny' for f in found):
        removed = '\n'.join(line for line in old_lines if line not in fresh)
        if COMMENT_BOUNDARY.search(added) or COMMENT_BOUNDARY.search(removed):
            raise TooLarge(max(len(old), len(new)))
    return found


COMMENT_BOUNDARY = re.compile(r'<!--|-->|/\*|\*/')


def head_findings(text, allow_hosts=(), size=None):
    """Действующие подключения текста. Текст не больше MAX_SCAN проверяется целиком; больший — по
    первым MAX_SCAN символам целыми строками: подключение там — находки (отказ), иначе остальное не
    проверено — TooLarge (ask) с размером size (по умолчанию — размер текста)."""
    if len(text) <= MAX_SCAN:
        return [f for f in findings(text, allow_hosts) if not f.commented]
    head = text[:MAX_SCAN]
    if '\n' in head:
        head = head[:head.rfind('\n')]
    found = [f for f in findings(head, allow_hosts) if f.level == 'deny' and not f.commented]
    if found:
        return found
    raise TooLarge(size or len(text))


# ---------- разбор Bash ----------

GLOB = re.compile(r'[*?\[]')
# Подкоманды git, которые меняют рабочие файлы: без путей — любые файлы.
GIT_WRITERS = {'checkout', 'restore', 'reset', 'stash', 'apply', 'switch', 'pull', 'merge', 'rebase',
               'cherry-pick', 'revert', 'am', 'clean'}


def is_web_file(word):
    return word.lower().endswith(WEB_EXTENSIONS)


def absolute(word, cwd):
    """Абсолютный путь слова из команды; подстановку и адрес другого хоста оставляем словом.
    Известные подстановки ($(pwd), $PWD, $(realpath .), $HOME…) раскрываются от каталога команды."""
    expanded = expand_known(word, cwd)
    if expanded is None:
        return word.replace(MARK, '$')
    if re.search(r'[$`]', expanded) or REMOTE_TARGET.match(expanded):
        return expanded
    return os.path.abspath(os.path.join(cwd, os.path.expanduser(expanded)))


def is_unknown(path):
    """Путь из подстановки, «{}» find -exec или адрес другого хоста: что за файл, не видно."""
    return bool(re.search(r'[$`]|\{\}', path))


def copy_pairs(name, args, cwd):
    """(слово источника, источник, цель, каталог ли) для cp/mv/install/rsync/ln по copy_parts;
    цель-каталог — с именем источника. Пути — абсолютные от каталога команды; относительная цель
    ln -s — от каталога ссылки. Цель на другой машине не проверяется."""
    sources, target, recursive, into_dir = copy_parts(name, [name] + args)
    if not target or not sources or REMOTE_TARGET.match(target):
        return []
    symbolic = name == 'ln' and {'-s', '--symbolic'} & {o for o, _ in command_options('ln', ['ln'] + args)[0]}
    single = not into_dir and len(sources) == 1 and is_web_file(target)
    into_dir = into_dir or target.endswith('/') or os.path.isdir(absolute(target, cwd))
    base = (absolute(target, cwd) if into_dir else os.path.dirname(absolute(target, cwd))) if symbolic else cwd
    if single:
        return [(sources[0], absolute(sources[0], base), absolute(target, cwd), False)]
    pairs = []
    for source in sources:
        dest = os.path.join(target, os.path.basename(source.rstrip('/'))) \
            if into_dir and not source.endswith('/') else target
        if is_web_file(source.rstrip('/')) and into_dir:
            pairs.append((source, absolute(source, base), absolute(dest, cwd), False))
        elif recursive or source.endswith('/') or re.search(r'[*?\[$`]', source) or REMOTE_TARGET.match(source) \
                or os.path.isdir(absolute(source, base)):
            pairs.append((source, absolute(source, base), absolute(dest, cwd), True))  # каталог, glob или другой хост
    return pairs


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


SedTarget = collections.namedtuple('SedTarget', 'paths commands extended touched unmodeled quiet records')


class BashPlan:
    """Что Bash-команда пишет в файлы вёрстки, стилей и скриптов. Пути — абсолютные от каталога,
    в котором выполняется каждая простая команда (cd, pushd/popd, подоболочка); если каталог
    неизвестен (cd "$X"), — от рабочего каталога, как без cd."""

    def __init__(self, bash, cwd):
        self.command, self.cwd, self.bodies = bash.command, cwd, bash.bodies
        self.whole = []       # цели, содержимое которых — в тексте команды
        self.sed = []         # SedTarget по порядку
        self.seds = set()     # уже записанные SedTarget
        self.copies = []      # (источник, цель, каталог ли, создан ли этой же командой)
        self.unseen = []      # (вид, цель): содержимое не видно
        self.unseen_dirs = []  # (вид, каталог): распаковка в каталог того, что не видно
        self.blind = []       # (вид, текст скрипта): sed/perl -i, файлы которых не видны
        self.downloads = []   # (вид, цель): curl/wget в страницу; вне проекта цели не проверяется
        self.patches = []     # (текст патча или None, reverse, каталог)
        self.touched = set()  # что команды до текущей уже записали (файлы и каталоги)
        self.all_touched = False  # git checkout без путей, patch: записано что угодно
        if len(bash.stripped) > MAX_COMMAND:
            raise TooLarge(len(bash.command))
        self.whole += [absolute(m.group(1), cwd) for m in BASH_REDIRECT.finditer(bash.stripped)
                       if is_web_file(m.group(1))]
        stream = []  # источники того, что предыдущая команда отдала в конвейер: cat файл | tee …
        for simple, here in walk(bash.commands, cwd):
            here = here or cwd
            outputs = [absolute(o, here) for o in simple.outputs]
            written = [o for o, word in zip(outputs, simple.outputs)
                       if word not in simple.streams and is_web_file(word)]
            self.whole += written
            stream = self.add(simple.words, here, simple, stream if simple.piped else [])
            for target in written:
                self.copy_stream(stream, target)
            self.touched.update(outputs)
        heredoc = INTERPRETER_HEREDOC.search(bash.command)
        if heredoc:
            self.whole += [absolute(w, cwd) for w in BASH_WORD.findall(bash.command, heredoc.end())
                           if is_web_file(w)]

    def written_before(self, path):
        """Путь уже записан раньше в этой же команде (сам или каталог над ним)."""
        return self.all_touched or any(within(path, t) for t in self.touched)

    def copy_stream(self, sources, target):
        """cat/head/tail/tac файла в веб-файл (> или tee) — как копия этого файла."""
        self.copies += [(path, target, False, self.written_before(path) or self.command.count(word) > 1)
                        for word, path in sources]

    def add(self, words, here, simple=None, stream=(), blind=False):
        """Одна простая команда; возвращает источники её stdout [(слово, путь)] для конвейера."""
        wrappers, real = unwrap(words)
        if not real:
            return []
        name, args = os.path.basename(real[0]), real[1:]
        blind = blind or 'xargs' in wrappers  # xargs допишет файлы, которых в команде не видно
        inputs = list(simple.inputs) if simple else []
        if name in READ_STREAM:
            files = [f for f in command_options(name, [name] + args)[1] if f != '-']
            return [(f, absolute(f, here)) for f in files or inputs] if files or inputs else list(stream)
        if name in ('tee', 'sponge'):
            targets = [absolute(a, here) for a in command_options('tee', ['tee'] + args)[1]]
            sources = [(f, absolute(f, here)) for f in inputs] or list(stream)
            self.whole += [t for t in targets if is_web_file(t)]
            for target in targets:
                if is_web_file(target):
                    self.copy_stream(sources, target)
            self.touched.update(targets)
            return sources
        if name in ('sed', 'perl') and any(INPLACE_FLAG.match(a) for a in args):
            self.inplace(name, args, here, blind)
        elif name in INTERPRETERS and (any(EVAL_FLAG.match(a) for a in args)
                                       or (simple and (simple.heredoc or simple.herestrings))):
            # Код — в аргументах и в теле heredoc или строке <<<: пути веб-файлов в нём — цели.
            code = ' '.join(args + (simple.herestrings + (self.bodies if simple.heredoc else []) if simple else []))
            targets = [absolute(w, here) for w in BASH_WORD.findall(code) if is_web_file(w)]
            self.whole += targets
            if WRITE_HINT.search(code):
                self.unseen += [(f'{name} пишет в файл кодом', t) for t in targets]
                self.touched.update(targets)
        elif name in COPIERS:
            # Источник создаёт эта же команда: записан раньше или его имя встречается в ней ещё раз.
            pairs = copy_pairs(name, args, here)
            self.copies += [(s, t, tree, self.written_before(s) or self.command.count(word) > 1)
                            for word, s, t, tree in pairs]
            self.touched.update(t for _, _, t, _ in pairs)
            target = copy_parts(name, [name] + args)[1]
            if target and not REMOTE_TARGET.match(target):
                self.touched.add(absolute(target, here))
        elif name == 'find':
            for inner in find_exec(args):
                self.add(inner, here, blind=True)  # {} — файлы, которых в команде не видно
        elif name == 'dd':
            targets = [absolute(a[3:], here) for a in args if a.startswith('of=')]
            self.unseen += [('dd of=', t) for t in targets if is_web_file(t)]
            self.touched.update(targets)
        elif name in ('curl', 'wget'):
            # .js/.css и подобные скачанные файлы ведёт package_manager_guard: отказ, если путь не в
            # allow_vendored_paths файла исключений; здесь — страницы и шаблоны, в которых может быть подключение.
            outputs = [absolute(o, here) for o in
                       (curl_outputs if name == 'curl' else wget_outputs)([name] + args)[0]]
            self.downloads += [(f'{name} пишет в файл', o) for o in outputs
                               if is_web_file(o) and not o.lower().endswith(PACKAGED_EXTENSIONS)]
            self.touched.update(outputs)
        elif name in TAR_NAMES or name == 'unzip':
            parts = unzip_extract([name] + args) if name == 'unzip' else tar_extract([name] + args)
            if parts:
                destination = absolute(parts[1], here)
                self.touched.add(destination)
                if name != 'unzip' and parts[0] in (None, '-') and simple and (simple.piped or simple.inputs):
                    self.unseen_dirs.append(('tar распаковывает поток из конвейера', destination))
        elif name == 'patch':
            reverse = bool({'-R', '--reverse'} & set(args))
            self.patches.append((patch_text(name, args, inputs, self.command, here), reverse, here))
            self.all_touched = True
        elif name == 'git':
            self.git(args, inputs, here)
        return []

    def git(self, args, inputs, here):
        sub = git_subcommand(['git'] + args)[1]
        if sub[:1] == ['apply']:
            reverse = bool({'-R', '--reverse'} & set(sub))
            self.patches.append((patch_text('git', sub[1:], inputs, self.command, here), reverse, here))
        if sub[:1] == ['clone']:
            positional = [a for a in sub[1:] if not a.startswith('-')]
            if positional:
                name = positional[1] if len(positional) > 1 else \
                    re.sub(r'\.git$', '', positional[0].rstrip('/').rsplit('/', 1)[-1].rsplit(':', 1)[-1])
                self.touched.add(absolute(name, here))
        elif sub[:1] and sub[0] in GIT_WRITERS:
            if sub[0] == 'restore' and {'--staged', '-S'} & set(sub) and not {'--worktree', '-W'} & set(sub):
                return  # только индекс
            paths = [a for a in sub[1:] if not a.startswith('-')]
            if sub[0] in ('checkout', 'restore') and paths:
                self.touched.update(absolute(p, here) for p in paths)  # ветка в checkout — лишний путь, не беда
            else:
                self.all_touched = True

    def inplace(self, name, args, here, blind=False):
        call, commands = inplace_program(name, args)
        if commands is None:
            # sed -f, sed с r/w/e/y, perl не только с s///: текст команды проверяем, но что выйдет в
            # файле — не видно.
            targets = [absolute(a, here) for a in args if is_web_file(a)]
            self.whole += targets
            self.unseen += [(f'{name} -i: результат хук не моделирует', t) for t in targets]
            self.touched.update(targets)
            if blind or not targets or any(is_unknown(absolute(a, here)) for a in args if not a.startswith('-')):
                self.blind.append((f'{name} -i', ' '.join(args)))
            return
        commands = tuple(commands)
        if blind or not call.files or any(is_unknown(absolute(word, here)) for word in call.files):
            # Файлы — из xargs, find -exec, $(…), "$f" цикла: модель на файлах невозможна.
            self.blind.append((f'{name} -i', '\n'.join(c[2] if c[0] == 's' else c[1] for c in commands
                                                       if c[0] in ('s', 'text'))))
        paths, too_many = [], []
        for word in call.files:
            if GLOB.search(word):
                matches = sorted(glob.glob(absolute(word, here)))
                if len(matches) > MAX_COPY_FILES:
                    too_many.append(absolute(word, here))
                paths += matches[:MAX_COPY_FILES]
            else:
                paths.append(absolute(word, here))
        paths = [p for p in paths if is_web_file(p)]
        touched = frozenset(p for p in paths if self.written_before(p))
        self.unseen += [(f'sed -i по маске: больше {MAX_COPY_FILES} файлов', p) for p in too_many]
        target = SedTarget(tuple(paths), commands, call.extended, touched, call.unmodeled, call.quiet, call.records)
        if target not in self.seds:  # одинаковые sed в одной команде проверяются один раз
            self.seds.add(target)
            self.sed.append(target)


def inplace_program(name, args):
    """(SedCall, команды sed) для sed -i и простых perl -pi -e 's/…/…/'; (вызов или None, None) — не
    моделируется."""
    if name == 'perl':
        return perl_inplace(args) or (None, None)
    call = sed_script_and_files(args)
    scripts = [sed_commands(script) for script in call.scripts] if call else [None]
    if any(commands is None for commands in scripts):
        return call, None
    return call, [command for commands in scripts for command in commands]


class BashCheck:
    """Находки Bash-команды с учётом корня, ignore_paths и allow_hosts каждой цели."""

    def __init__(self, cwd, bash):
        self.cwd, self.bash = cwd, bash
        self.configs, self.roots = {}, {}
        self.sources = {}  # (путь, хосты) -> находки источника копии
        self.checks = {}  # путь -> проверяется ли он (путь или None)
        self.scans = {}  # (текст, хосты) -> находки: одинаковые вставки sed ищутся один раз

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
        if path not in self.checks:
            root, (_, ignore_paths) = self.config(path)
            self.checks[path] = path if is_checked_file(path, root, ignore_paths) else None
        return self.checks[path]

    def in_project(self, path):
        """Путь внутри корня проекта, найденного от него самого (вне — /tmp, ~/notes)."""
        return within(os.path.realpath(path), self.config(path)[0])

    def hosts(self, paths):
        """Хосты, разрешённые для всех целей: конфиг ищется от каждой цели, как для Write."""
        result = None
        for path in paths:
            root_hosts = self.config(path)[1][0]
            result = root_hosts if result is None else result & root_hosts
        return result or set()

    def run(self):
        plan = BashPlan(self.bash, self.cwd)
        found = []
        whole = [p for p in map(self.checked, plan.whole) if p]
        if whole:
            text = BASH_ESCAPE.sub(r'\1', self.bash.command)
            try:
                found += (findings if len(text) <= MAX_SCAN else head_findings)(text, self.hosts(whole))
            except TooLarge as error:  # копии, sed и патчи ниже проверяются и так
                found.append(Finding('текст команды проверен не целиком (больше предела или слишком много '
                                     'адресов)', '', f'{error.args[0]} символов', False, 'ask'))
        texts = {}  # путь -> текст после предыдущих sed этой же команды
        for target in plan.sed:
            found += self.sed_findings(target, texts)
        for source, target, tree, created in dict.fromkeys(plan.copies):
            found += self.copy_findings(source, target, tree, created)
        for kind, target in plan.unseen:
            if self.checked(target):
                found.append(Finding(kind, '', f'{target}: содержимое хук не видит', False, 'ask'))
        for kind, target in plan.downloads:
            if self.checked(target) and self.in_project(target):
                found.append(Finding(kind, '', f'{target}: содержимое хук не видит', False, 'ask'))
        for kind, directory in plan.unseen_dirs:
            probe = os.path.join(directory, 'index.html')
            if self.checked(probe) and self.in_project(probe):
                found.append(Finding(kind, '', f'{directory}: содержимое хук не видит', False, 'ask'))
        for text, reverse, here in plan.patches:
            found += self.patch_findings(text, reverse, here)
        hosts = self.hosts([self.path('index.html')])
        for kind, script in plan.blind:
            foreign = self.foreign_hosts(script, hosts)
            if foreign:
                found.append(Finding(f'{kind}: замена вставляет подключение со стороннего хоста, а файлы не видны',
                                     foreign[0], script[:160], False, 'ask'))
        return found

    @staticmethod
    def foreign_hosts(text, hosts):
        """Адреса чужих хостов в тексте скрипта замены: не свои (localhost) и не из allow_hosts."""
        result = []
        for match in FOREIGN_URL.finditer(text):
            host = url_host(match.group(0))
            if host and host != 'localhost' and not host.endswith('.localhost') and not host_allowed(host, hosts):
                result.append(match.group(0))
        return result

    def sed_findings(self, target, texts):
        """Вставки a/i/c — как текст; замены s — моделируются на файле (после sed, что шли раньше).
        Не вышло, файл записан раньше другой командой или в замене есть адрес, а модель ничего не
        ввела, — ask. Скрипт, который только отбирает строки (d, p, q), ничего в файл не добавляет:
        его модель нужна, лишь когда она возможна (удалённая строка <!-- открывает подключение под
        ней), иначе он проходит."""
        paths = [p for p in map(self.checked, target.paths) if p]
        if not paths:
            return []
        hosts = self.hosts(paths)
        found = list(self.scan('\n'.join(c[1] for c in target.commands if c[0] == 'text'), hosts))
        replaced = [f for c in target.commands if c[0] == 's' for f in self.scan(c[2], hosts)]
        selecting = only_selects(target.commands)
        for path in paths:
            if selecting and (target.unmodeled or path in target.touched):
                continue  # дальше в команде текст файла — как до отбора строк: в нём все строки после него
            if target.unmodeled or path in target.touched:
                # Что окажется в файле к моменту sed, не видно: замена не судится по нынешнему файлу,
                # а находки в ней — повод для ask, а не отказ.
                why = f'sed {target.unmodeled}' if target.unmodeled else 'sed по файлу, который команда записала раньше'
                found.append(Finding(f'{why}: результат хук не моделирует', '', path, False, 'ask'))
                continue
            before = texts[path] if path in texts else read_budgeted(path)
            try:
                after = apply_sed(before, target.commands, target.extended, target.quiet, target.records) \
                    if path in texts or os.path.isfile(path) else None
            except SlowRegex as error:
                if selecting:
                    continue
                why = error.args[0] if error.args else 'замена sed'
                found += replaced + [Finding(f'{why}: хук не уложился бы в бюджет времени, результат не проверен',
                                             '', path, False, 'ask')]
                continue
            if after is None:
                if selecting:
                    continue
                found += replaced + [Finding('sed: результат хук не моделирует', '', path, False, 'ask')]
                continue
            texts[path] = after
            new = introduced(before, after, hosts) if after != before else []
            found += new
            if replaced and not new:
                found.append(Finding('sed: в замене чужой адрес, а в файле он сейчас не появляется', '',
                                     path, False, 'ask'))
        return found

    def scan(self, text, hosts):
        """findings с памятью на время проверки (тексты замен и вставок sed повторяются)."""
        key = (text, frozenset(hosts))
        if key not in self.scans:
            self.scans[key] = findings(text, hosts)
        return self.scans[key]

    def copy_findings(self, source, target, tree, created):
        """Копия в веб-файл или каталог проекта: читаем источник (маску и каталог — их веб-файлы, до
        MAX_COPY_FILES) и проверяем как Write. Цель вне своего проекта (/tmp, ~/notes) не проверяем.
        Веб-файл внутри корня цели не читаем: он проверяется при записи или исключён. Источника нет —
        команда упадёт, если только его не создаёт эта же команда: тогда, как и для другого хоста или
        подстановки, — ask."""
        target_path = self.path(target)
        root = self.config(target_path)[0]
        if not within(os.path.realpath(target_path), root):
            return []  # цель вне своего проекта
        if not self.checked(os.path.join(target, 'index.html') if tree else target):
            return []  # в исключённом каталоге или не веб-файл
        unseen = [Finding('копия из места, которое хук не видит', '', f'{source} -> {target}', False, 'ask')]
        if os.path.realpath(source) == '/dev/null':
            return []
        sources = self.copy_sources(source, tree, root)
        if sources is None:
            return unseen
        paths, files = sources
        if not paths:
            return unseen if created else []
        if len(files) > MAX_COPY_FILES:
            return unseen
        single = not tree and len(paths) == 1 and not os.path.isdir(paths[0])
        hosts = self.hosts([target_path]) if not tree else self.config(target_path)[1][0]
        if not all(map(readable, files)):
            return unseen
        for path in files:
            read_budgeted(path)  # сначала весь объём в счёт бюджета: больше него — ask без поиска
        found = []
        for path in files:
            if single:
                found += introduced(read_budgeted(target_path), read_budgeted(path), hosts)
            else:
                found += self.source_findings(path, hosts)
        return found

    def source_findings(self, path, hosts):
        key = (os.path.realpath(path), frozenset(hosts))
        if key not in self.sources:
            self.sources[key] = introduced('', read_budgeted(path), hosts)
        return self.sources[key]

    def copy_sources(self, source, tree, root):
        """(пути источника, файлы для чтения): маска раскрывается, каталог при рекурсивной копии —
        его веб-файлы; веб-файлы внутри корня цели не читаются. None — источник не виден: другой
        хост или подстановка."""
        if REMOTE_TARGET.match(source) or re.search(r'[$`]', source):
            return None
        source_path = self.path(source)
        masked = bool(GLOB.search(source))
        paths = sorted(glob.glob(source_path)) if masked else [source_path] if os.path.lexists(source_path) else []
        files = []
        for path in paths:
            outside = not within(os.path.realpath(path), root)
            if os.path.isdir(path):
                if tree and outside:
                    files += self.web_files(path)
            elif (outside or not is_web_file(path)) and (is_web_file(path) or not masked):
                files.append(path)
            if len(files) > MAX_COPY_FILES:
                break
        return paths, files

    @staticmethod
    def web_files(directory):
        """Веб-файлы каталога; не больше MAX_COPY_FILES + 1, чтобы не обходить огромное дерево."""
        result = []
        for base, _, names in os.walk(directory):
            result += [os.path.join(base, n) for n in names if is_web_file(n)]
            if len(result) > MAX_COPY_FILES:
                break
        return result

    def patch_findings(self, text, reverse, here):
        if text is None:
            return [Finding('патч, который хук не видит', '', 'patch / git apply', False, 'ask')]
        targets, removed, added = patch_changes(text, reverse)
        if text.strip() and not targets:
            return [Finding('патч без заголовков +++, хук его не разобрал', '', 'patch / git apply', False, 'ask')]
        paths = [p for p in (self.checked(os.path.join(here, t)) for t in targets if t != '/dev/null') if p]
        return introduced(removed, added, self.hosts(paths)) if paths else []


# ---------- решение ----------

def is_checked_file(path, root, ignore_paths):
    if not path.lower().endswith(WEB_EXTENSIONS):
        return False
    relative = os.path.relpath(path, root)
    inside = not relative.startswith('..')
    probe = '/' + (relative if inside else path.lstrip('/')).replace(os.sep, '/')
    if any(fnmatch.fnmatch(probe, p) for p in IGNORED_PATHS) or in_vendor_dir(os.path.realpath(path), root):
        return False
    return not any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(path, p) for p in ignore_paths)


def check(tool_name, tool_input, cwd, bash=None):
    """Находки, которые принесёт вызов инструмента; пустой список — пропустить."""
    if tool_name == 'Bash':
        found = []
        for reading in (bash or BashText(text_of(tool_input.get('command')))).readings:  # # — комментарий и нет
            found += [finding for finding in BashCheck(cwd, reading).run() if finding not in found]
        return found
    if tool_name not in FILE_TOOLS:
        return []
    path = file_path_of(tool_input, cwd)
    if not path:
        return []
    root = project_root(os.path.dirname(path), cwd)
    config = read_config(root)
    if not is_checked_file(path, root, config_list(config, 'ignore_paths')):
        return []
    allow_hosts = allow_entries(config_list(config, 'allow_hosts'))
    if over_scan(path):
        if tool_name == 'Write':
            return written_over_large(path, text_of(tool_input.get('content')), allow_hosts)
        return edited_over_large(tool_name, tool_input, path, allow_hosts)
    result = []
    for old, new in changed_texts(tool_name, tool_input, path):
        result += introduced(old, new, allow_hosts)
    return result


def over_scan(path):
    try:
        return os.path.isfile(path) and os.path.getsize(path) > MAX_SCAN
    except OSError:
        return False


def written_over_large(path, content, allow_hosts):
    """Write поверх файла больше MAX_SCAN: весь старый текст в таймаут не проверить, поэтому
    проверяются только строки, которых в нём не было. Файл больше MAX_READ целиком не прочитать — ask."""
    if os.path.getsize(path) > MAX_READ:
        raise TooLarge(os.path.getsize(path))
    old = set(read_text(path).split('\n'))
    return introduced('', '\n'.join(line for line in content.split('\n') if line not in old), allow_hosts)


def edited_over_large(tool_name, tool_input, path, allow_hosts):
    """Edit и MultiEdit файла больше MAX_SCAN: new_string сравниваются с old_string (так виден дубль
    существующего подключения), а правка, применённая к файлу, — по добавленным строкам
    (introduced_in_large): так видно и подключение, с которого сняли комментарий. Файл больше MAX_READ
    целиком не прочитать — ask."""
    found = [f for old, new in edit_pairs(tool_name, tool_input, path) for f in introduced(old, new, allow_hosts)]
    if any(f.level == 'deny' for f in found):
        return found
    if os.path.getsize(path) > MAX_READ:
        raise TooLarge(os.path.getsize(path))
    whole = applied_edit(tool_name, tool_input, path)
    return found + (introduced(*whole, allow_hosts) if whole else [])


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


ADVICE = (
    'Проверь результат: если правка подключила к страницам ресурс со стороннего сервера (шрифт, '
    'скрипт, стиль, картинку с чужого хоста), убери его через Edit. Дальше такие правки делай через '
    'Write или Edit — их хук проверяет целиком.'
)
COMMAND_TOO_LARGE_REASON = (
    'Команда слишком большая для проверки хуком third_party_guard ({} символов без тел heredoc, '
    'предел — {} КБ): хук не может проверить, не выключает ли она хуки и не подключает ли ресурсы со '
    'сторонних серверов, поэтому отклоняет её. Разбей её на части или запиши файл через Write/Edit.'
)
GUARD_UNCHECKED_REASON = (
    'Хук third_party_guard не успел или не смог проверить, не меняет ли действие настройки Claude Code, '
    'файл исключений .claude/third-party-guard.json или установленный review-kit ({}), поэтому '
    'отклоняет его. Разбей действие на части, сделай правку через Write или Edit или назови файлы '
    'явно; если это нужно сделать именно так, скажи пользователю, какую команду выполнить.'
)


def ask_reason(found):
    return 'third_party_guard не смог уверенно проверить правку:\n' + listed(found) + '\n\n' + ADVICE


def guard(tool_name, tool_input, cwd, bash=None):
    """Защита файла исключений, настроек и плагина (свой бюджет чтения): любой её вердикт — отказ, в том
    числе когда она не уложилась в пределы и упала. Вычисленный отказ закрепляется
    (deny_on_timeout.settle): поздний таймаут его не заменит."""
    verdict = None
    try:
        with deny_on_timeout(GUARD_UNCHECKED_REASON.format(f'не уложился в {BUDGET_SECONDS:g} с')):
            verdict = deny_on_timeout.settle(guard_claude(tool_name, tool_input, cwd, bash))
    except (TooLarge, OverBudget) as error:
        return verdict or deny_on_timeout.settle(('deny', GUARD_UNCHECKED_REASON.format(guard_limit(error))))
    except Exception as error:  # noqa: BLE001 — сбой защиты настроек — отказ с предупреждением, не пропуск
        what = f'упал: {type(error).__name__}'
        return verdict or deny_on_timeout.settle(('deny', GUARD_UNCHECKED_REASON.format(what),
                                                  failure_warning(HOOK_NAME, what, 'действие отклонено')))
    return verdict


def content(tool_name, tool_input, cwd, bash=None):
    """Подключения со сторонних серверов: найденное — отказ, неуверенность — ask."""
    try:
        found = check(tool_name, tool_input, cwd, bash)
    except TooLarge as error:
        return 'ask', too_large_reason(error)
    denied = [f for f in found if f.level == 'deny']
    if denied:
        return 'deny', reason(tool_name, denied)
    if found:
        return 'ask', ask_reason(found)
    return None


# apply_patch Codex: сначала защита по всем файлам патча, потом подключения — большой патч не прячет
# правку настроек в конце от защиты, которая не успела до него дойти.
PHASES = (guard, content)


def decide(tool_name, tool_input, cwd):
    """Защита настроек (guard), затем вызовы apply_patch в Bash (как инструмент apply_patch), затем
    подключения (content). Команда больше MAX_COMMAND — отказ: такую не разобрать в бюджет."""
    bash = BashText(text_of(tool_input.get('command'))) if tool_name == 'Bash' else None
    if bash and len(bash.stripped) > MAX_COMMAND:
        return 'deny', COMMAND_TOO_LARGE_REASON.format(len(bash.stripped), MAX_COMMAND // 1024)

    def patches(*_):
        return shell_patch_verdict(HOOK_NAME, PHASES, bash, cwd) if bash else None
    return combined(step(tool_name, tool_input, cwd, bash) for step in (guard, patches, content))


def guard_limit(error):
    """Какой предел защиты настроек превышен — для причины отказа."""
    if isinstance(error, TooLarge):
        return f'прочитать нужно больше предела: {error.args[0]} символов'
    if error.args:
        return error.args[0]
    return f'не уложился в {BUDGET_SECONDS:g} с'


def too_large_reason(error):
    return (f'правка слишком большая для хука third_party_guard ({error.args[0]} символов) или в ней '
            'слишком много адресов. Проверь результат: если правка подключила к страницам ресурс со '
            'стороннего сервера, убери его через Edit. Дальше большие правки разбивай на части.')


def main():
    run_hook(HOOK_NAME, decide, SWITCHES, PHASES)


if __name__ == '__main__':
    main()
