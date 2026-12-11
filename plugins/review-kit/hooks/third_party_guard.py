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
Файл ищется вверх от правимого файла (для Bash — от рабочего каталога), иначе берётся
корень git, CLAUDE_PROJECT_DIR или рабочий каталог. Исключения вносит человек, а не агент:
правку этого файла хук отдаёт на подтверждение.

Модуль общий с package_manager_guard: корень проекта, конфиг, чтение файлов, каркас хука.
Если проверка упала, хук не пропускает действие молча, а просит человека проверить его.

Переменные окружения:
  THIRD_PARTY_GUARD=off   выключить проверку
"""
import fnmatch
import json
import os
import re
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

_URL = r'''\{?\s*["'`]?((?:https?:)?//[^\s"'`)>}]+)'''
_QUOTED_URL = r'''["'`]((?:https?:)?//[^"'`\s]+)'''
# <link>, который ничего не загружает: ссылка на страницу, а не ресурс.
NAVIGATION_RELS = {'canonical', 'alternate', 'author', 'license', 'me', 'next', 'prev', 'search',
                   'help', 'bookmark', 'external', 'nofollow', 'noopener', 'noreferrer', 'tag'}
LINK_TAG = re.compile(r'<link\b[^>]*>', re.I)
LINK_HREF = re.compile(r'\shref=' + _URL, re.I)
LINK_REL = re.compile(r'''\srel=\{?\s*["'`]?([^"'`}>]+)''', re.I)
IMPORT_MAP = re.compile(r'''<script\b[^>]*\stype=["']?importmap\b[^>]*>([\s\S]*?)(?:</script|$)''', re.I)
ANY_URL = re.compile(r'''(?:https?:)?//[^\s"'`)>}]+''')
PATTERNS = [
    ('Google Fonts', re.compile(r'((?:https?:)?//fonts\.(?:googleapis|gstatic)\.com[^\s"\'`)>]*)', re.I)),
    ('@import стилей', re.compile(r'@import\s+(?:url\(\s*)?' + _URL, re.I)),
    ('<script>', re.compile(r'<script\b[^>]*\ssrc=' + _URL, re.I)),
    ('атрибут src', re.compile(r'^\s*src=' + _URL, re.I | re.M)),
    ('картинка, фрейм или медиа', re.compile(
        r'<(?:img|iframe|video|audio|source|embed|object|track)\b[^>]*\s(?:src|data|poster|srcset)=' + _URL,
        re.I)),
    # Без re.I: url() в стилях пишут строчными, а new URL() в коде — не загрузка ресурса.
    ('url() в стилях', re.compile(r'(?:^|[^A-Za-z0-9_$.])url\(\s*' + _URL, re.M)),
    ('registerCssFile/registerJsFile', re.compile(r'register(?:Css|Js)File\(\s*' + _URL, re.I)),
    ('адрес стиля или скрипта в массиве ассетов', re.compile(
        r'''^\s*["']((?:https?:)?//[^"']+\.(?:css|js)(?:\?[^"']*)?)["']\s*,?\s*$''', re.I | re.M)),
    ('src из кода', re.compile(r'\.src\s*=\s*' + _URL, re.I)),
    ('setAttribute() с чужим адресом', re.compile(
        r'''setAttribute\(\s*["'`](?:src|href)["'`]\s*,\s*''' + _QUOTED_URL, re.I)),
    # import(/* webpackIgnore: true */ 'https://…') — комментарии перед адресом пропускаем.
    ('import() с чужого адреса', re.compile(r'import\(\s*(?:/\*[\s\S]*?\*/\s*)*' + _URL, re.I)),
    # Статический ES-модуль: import … from 'https://…', import 'https://…', export … from 'https://…'.
    # Между ключевым словом и from — имена и скобки: без кавычек, точки с запятой и «/», чтобы
    # не перескочить через комментарий; перенос строк можно.
    ('ES-импорт с чужого адреса', re.compile(
        r'''(?:^|[^\w$.])(?:import|export)\b(?:[^;"'`/]*?\bfrom)?\s*''' + _QUOTED_URL, re.M)),
    # Service worker: importScripts('/local.js', 'https://…') — чужим может быть любой аргумент.
    ('importScripts()', re.compile(r'''importScripts\([^)]*?''' + _QUOTED_URL)),
    ('new Image()/new Audio()', re.compile(r'new\s+(?:Image|Audio)\(\s*' + _URL, re.I)),
]

_WEB_FILE = r'\S+(?:' + '|'.join(re.escape(e) for e in WEB_EXTENSIONS) + r')\b'
BASH_WRITES = re.compile(
    r'(?:^|[^0-9&>])>>?\s*["\']?' + _WEB_FILE
    + r'|\btee\b(?:\s+-\S+)*\s+["\']?' + _WEB_FILE
    + r'|\b(?:sed|perl)\b[^|;&]*\s-\S*i\S*\b[^|;&]*' + _WEB_FILE
    + r'|\b(?:python3?|node|php|ruby|perl)\b[^|;&]*<<[\s\S]*' + _WEB_FILE,
    re.I)

# Запись в файл исключений из Bash: >, >>, tee, sed/perl -i, cp/mv/install/rsync в него или в .claude/.
_CONFIG_FILE = r'''["']?(?:[^\s"'<>|;&]*/)?\.claude/third-party-guard\.json["']?'''
_END = r'''(?=\s*(?:$|[|;&)\n]))'''
CONFIG_WRITES = re.compile(
    r'(?:>>?|>\|)\s*' + _CONFIG_FILE + _END
    + r'|\btee\b[^|;&\n]*\s' + _CONFIG_FILE + _END
    + r'|\b(?:sed|perl)\b[^|;&\n]*\s-\w*i[^|;&\n]*\s' + _CONFIG_FILE + _END
    + r'''|\b(?:cp|mv|install|rsync|ln)\b[^|;&\n]*\s(?:''' + _CONFIG_FILE
    + r'''|["']?(?:[^\s"'<>|;&]*/)?\.claude/?["']?)''' + _END)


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

    Ближайший вверх от start каталог с .claude/third-party-guard.json, иначе ближайший корень
    git, иначе CLAUDE_PROJECT_DIR, иначе cwd.
    """
    origin = os.path.realpath(start or cwd)
    for marker, exists in ((CONFIG_PATH, os.path.isfile), ('.git', os.path.exists)):
        directory = origin
        while True:
            if exists(os.path.join(directory, marker)):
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
    print(json.dumps({'hookSpecificOutput': {
        'hookEventName': 'PreToolUse',
        'permissionDecision': decision,
        'permissionDecisionReason': reason,
    }}, ensure_ascii=False))


def failure_reason(hook_name, error):
    return f'хук {hook_name} упал: {type(error).__name__}; проверь действие вручную'


def run_hook(hook_name, decide, switches):
    """Каркас PreToolUse: decide(tool_name, tool_input, cwd) -> (решение, причина) или None.

    Ошибка проверки не пропускает действие молча: решение ask с причиной, код выхода 0.
    """
    if is_disabled(*switches):
        return
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return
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
    found = []

    def add(kind, url, position):
        if host_of(url) not in allow_hosts:
            found.append((kind, lines[text[:position].count('\n')].strip()))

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


def is_config_file(path):
    return any(os.path.basename(p) == 'third-party-guard.json' and os.path.basename(os.path.dirname(p)) == '.claude'
               for p in (path, os.path.realpath(path)))


def writes_config(tool_name, tool_input, cwd):
    """Правка файла исключений: его вносит человек, агент только спрашивает."""
    if tool_name == 'Bash':
        command = text_of(tool_input.get('command'))
        return 'third-party-guard.json' in command and bool(CONFIG_WRITES.search(command))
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


def check(tool_name, tool_input, cwd):
    """Находки, которые принесёт вызов инструмента; пустой список — пропустить."""
    if tool_name == 'Bash':
        command = text_of(tool_input.get('command'))
        if not BASH_WRITES.search(command):
            return []
        config = read_config(project_root(cwd, cwd))
        return findings(command, set(h.lower() for h in config_list(config, 'allow_hosts')))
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
