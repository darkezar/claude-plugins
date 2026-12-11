#!/usr/bin/env python3
"""Не даёт агенту подключить к страницам ресурсы со сторонних серверов.

Шрифт с Google Fonts, скрипт или стиль с CDN, картинка или iframe с чужого хоста — каждый
такой запрос сообщает чужому серверу IP, браузер и время входа пользователя и домен
системы. Файл кладут к себе или собирают в бандл.

Хук смотрит только то, что правка добавляет: Edit, который убирает старое подключение,
проходит, а Write поверх файла не спотыкается о строки, которые в нём уже были.
Bash проверяется, когда команда пишет в файл вёрстки, стилей или скриптов.

Исключения проекта — `.claude/third-party-guard.json` в корне проекта:
  {"allow_hosts": ["pay.example.com"], "ignore_paths": ["legacy/selenium/**"]}
Хост в allow_hosts вносит человек, а не агент.

Переменные окружения:
  THIRD_PARTY_GUARD=off   выключить проверку
"""
import fnmatch
import json
import os
import re
import sys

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
# <link>, который ничего не загружает: ссылка на страницу, а не ресурс.
NAVIGATION_RELS = {'canonical', 'alternate', 'author', 'license', 'me', 'next', 'prev', 'search',
                   'help', 'bookmark', 'external', 'nofollow', 'noopener', 'noreferrer', 'tag'}
LINK_TAG = re.compile(r'<link\b[^>]*>', re.I)
LINK_HREF = re.compile(r'\shref=' + _URL, re.I)
LINK_REL = re.compile(r'''\srel=\{?\s*["'`]?([^"'`}>]+)''', re.I)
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
    ('import() с чужого адреса', re.compile(r'import\(\s*' + _URL, re.I)),
    # Статический ES-модуль: import … from 'https://…', import 'https://…', export … from 'https://…'.
    # Между ключевым словом и from — имена и скобки, без кавычек и точки с запятой; перенос строк можно.
    ('ES-импорт с чужого адреса', re.compile(
        r'''(?:^|[^\w$.])(?:import|export)\b(?:[^;"'`]*?\bfrom)?\s*["'`]((?:https?:)?//[^"'`\s]+)''', re.M)),
    # Service worker: importScripts('/local.js', 'https://…') — чужим может быть любой аргумент.
    ('importScripts()', re.compile(r'''importScripts\([^)]*?["'`]((?:https?:)?//[^"'`\s]+)''')),
    ('new Image()/new Audio()', re.compile(r'new\s+(?:Image|Audio)\(\s*' + _URL, re.I)),
]

_WEB_FILE = r'\S+(?:' + '|'.join(re.escape(e) for e in WEB_EXTENSIONS) + r')\b'
BASH_WRITES = re.compile(
    r'(?:^|[^0-9&>])>>?\s*["\']?' + _WEB_FILE
    + r'|\btee\b(?:\s+-\S+)*\s+["\']?' + _WEB_FILE
    + r'|\b(?:sed|perl)\b[^|;&]*\s-\S*i\S*\b[^|;&]*' + _WEB_FILE
    + r'|\b(?:python3?|node|php|ruby|perl)\b[^|;&]*<<[\s\S]*' + _WEB_FILE,
    re.I)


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


def read_config(cwd):
    """Исключения проекта из .claude/third-party-guard.json; их же читает package_manager_guard."""
    try:
        with open(os.path.join(cwd, '.claude', 'third-party-guard.json'), encoding='utf-8') as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def load_config(cwd):
    data = read_config(cwd)
    hosts = {str(h).lower() for h in data.get('allow_hosts', []) if h}
    return hosts, [str(p) for p in data.get('ignore_paths', []) if p]


def is_checked_file(path, cwd, ignore_paths):
    if not path.lower().endswith(WEB_EXTENSIONS):
        return False
    absolute = os.path.abspath(os.path.join(cwd, path))
    relative = os.path.relpath(absolute, cwd)
    probe = '/' + absolute.replace(os.sep, '/')
    if any(fnmatch.fnmatch(probe, p) for p in IGNORED_PATHS):
        return False
    return not any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(absolute, p) for p in ignore_paths)


def read_file(path, cwd):
    try:
        with open(os.path.join(cwd, path), encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def check(tool_name, tool_input, cwd):
    """Находки, которые принесёт вызов инструмента; пустой список — пропустить."""
    allow_hosts, ignore_paths = load_config(cwd)
    path = tool_input.get('file_path') or ''

    if tool_name == 'Bash':
        command = tool_input.get('command') or ''
        return findings(command, allow_hosts) if BASH_WRITES.search(command) else []

    if not path or not is_checked_file(path, cwd, ignore_paths):
        return []

    if tool_name == 'Write':
        return introduced(read_file(path, cwd), tool_input.get('content'), allow_hosts)
    if tool_name == 'Edit':
        return introduced(tool_input.get('old_string'), tool_input.get('new_string'), allow_hosts)
    if tool_name == 'MultiEdit':
        result = []
        for edit in tool_input.get('edits') or []:
            result += introduced(edit.get('old_string'), edit.get('new_string'), allow_hosts)
        return result
    return []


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


def main():
    if os.environ.get('THIRD_PARTY_GUARD', '').lower() == 'off':
        return
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return
    tool_name = payload.get('tool_name') or ''
    found = check(tool_name, payload.get('tool_input') or {}, payload.get('cwd') or os.getcwd())
    if found:
        print(json.dumps({'hookSpecificOutput': {
            'hookEventName': 'PreToolUse',
            'permissionDecision': 'deny',
            'permissionDecisionReason': reason(tool_name, found),
        }}, ensure_ascii=False))


if __name__ == '__main__':
    main()
