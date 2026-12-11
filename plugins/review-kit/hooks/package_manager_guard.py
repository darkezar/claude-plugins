#!/usr/bin/env python3
"""Сторонний код попадает в проект только через пакетный менеджер.

Библиотеку, шрифт или SDK ставят через npm (package.json + lock) или composer (composer.json +
lock; в Yii2 — asset-packagist: npm-asset/*, bower-asset/*). Тогда версия и контрольная сумма
лежат в lock-файле, пакет получает обновления и проходит аудит уязвимостей, а лицензия учтена.
Файл, скачанный curl/wget или скопированный руками из node_modules, ничего этого не имеет.

Хук отклоняет:
  - Bash: curl/wget, которые кладут в проект .js/.css/шрифты/.map, и архивы с распаковкой
    в проект;
  - Bash: cp/rsync/mv/cat из node_modules/ или vendor/ в другое место репозитория;
  - Write: минифицированный бандл (*.min.js, строки длиннее ~1000 символов кода) или файл
    с лицензионной шапкой чужой библиотеки вне node_modules/vendor.

Пропускает npm/yarn/pnpm/composer (в том числе npm i <адрес архива>), скачивание за пределы
проекта (/tmp и т. п.), сборку и скрипты из package.json.

Исключения вносит человек в `.claude/third-party-guard.json` (общий файл с third_party_guard):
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from third_party_guard import read_config  # noqa: E402

ASSET_EXTENSIONS = ('.js', '.mjs', '.cjs', '.css', '.scss', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.map')
CODE_EXTENSIONS = ('.js', '.mjs', '.cjs', '.css', '.scss')
MINIFIED_NAME = re.compile(r'\.min\.(?:js|mjs|cjs|css)$', re.I)
LONG_LINE = 1000

# Команда-обёртка перед настоящей командой.
WRAPPERS = {'sudo', 'command', 'exec', 'time', 'env', 'nice', 'nohup'}
SEPARATORS = {';', '&&', '||', '|', '&', '|&', ';;', '(', ')'}
REDIRECTS = {'>', '>>', '>|', '&>', '&>>'}


# ---------- пути ----------

def project_root(cwd):
    return os.path.realpath(os.environ.get('CLAUDE_PROJECT_DIR') or cwd)


def temp_roots():
    roots = {'/tmp', '/var/tmp', '/dev', os.path.realpath(tempfile.gettempdir())}
    if os.environ.get('TMPDIR'):
        roots.add(os.path.realpath(os.environ['TMPDIR']))
    return roots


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


def in_vendor_dir(path):
    """Путь внутри каталога пакетного менеджера: node_modules или vendor рядом с composer.json.

    public/vendor/ без composer.json рядом — это ручная копия, а не каталог composer.
    """
    parts = path.split('/')
    for index, part in enumerate(parts):
        if part == 'node_modules':
            return True
        if part == 'vendor':
            parent = '/'.join(parts[:index]) or '/'
            if os.path.exists(os.path.join(parent, 'composer.json')) \
                    or os.path.exists(os.path.join(parent, 'vendor', 'autoload.php')):
                return True
    return False


def is_allowed(path, root, allow_paths):
    relative = os.path.relpath(path, root)
    return any(fnmatch.fnmatch(relative, p) or fnmatch.fnmatch(path, p) for p in allow_paths)


def has_ext(name, extensions):
    return name.lower().split('?')[0].split('#')[0].endswith(extensions)


# ---------- разбор команды ----------

HEREDOC = re.compile(r'''<<-?\s*(['"]?)(\w+)\1[^\n]*\n[\s\S]*?\n\s*\2[ \t]*(?=\n|$)''')


def segments(command):
    """Простые команды по порядку: (слова, отделена ли от предыдущей конвейером)."""
    command = HEREDOC.sub(lambda m: m.group(0).split('\n', 1)[0], command).replace('\\\n', ' ')
    result = []
    for line in command.split('\n'):
        try:
            lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            tokens = line.split()
        words, piped = [], False
        for token in tokens:
            if token in SEPARATORS:
                if words:
                    result.append((words, piped))
                piped = token in ('|', '|&')
                words = []
            else:
                words.append(token)
        if words:
            result.append((words, piped))
    return result


def split_redirects(words):
    """Слова команды без перенаправлений и куда уходит stdout (последний > или >>)."""
    args, target, i = [], None, 0
    while i < len(words):
        word = words[i]
        if word in REDIRECTS:
            if args and args[-1].isdigit() and args[-1] != '1':
                args.pop()  # 2> файл — это stderr
            elif i + 1 < len(words):
                target = words[i + 1]
            i += 2
            continue
        if word in ('<', '>&', '<<', '<<<'):
            if word == '>&' and args and args[-1].isdigit():
                args.pop()  # 2>&1
            i += 2
            continue
        args.append(word)
        i += 1
    while args and (args[0] in WRAPPERS or re.match(r'^[A-Za-z_]\w*=', args[0])):
        args = args[1:]
    return args, target


def is_url(word):
    return bool(re.match(r'^(?:https?|ftp)://', word, re.I))


def url_basename(url):
    path = re.sub(r'^[a-z]+://[^/]*', '', url, flags=re.I).split('?')[0].split('#')[0]
    return path.rstrip('/').rsplit('/', 1)[-1] or 'index.html'


def is_local_url(url):
    host = re.sub(r'^[a-z]+://', '', url, flags=re.I).split('/')[0].split(':')[0].lower()
    return host in ('localhost', '127.0.0.1', '0.0.0.0', '::1') or host.endswith('.localhost')


CURL_VALUE_OPTS = {'-H', '-d', '-u', '-A', '-e', '-x', '-X', '-b', '-c', '-F', '-K', '-m', '-r', '-T', '-w',
                   '-E', '-U', '-Y', '-y', '-z', '-C', '-P', '-Q', '-t'}


def curl_outputs(args):
    """(файлы, куда пишет curl; пишет ли в stdout; URL)."""
    urls = [a for a in args if is_url(a)]
    outputs, remote_name, out_dir, i = [], False, '', 1
    while i < len(args):
        arg = args[i]
        if arg in ('-o', '--output') and i + 1 < len(args):
            outputs.append(args[i + 1]); i += 2; continue
        if arg.startswith('--output='):
            outputs.append(arg.split('=', 1)[1])
        elif arg == '--output-dir' and i + 1 < len(args):
            out_dir = args[i + 1]; i += 2; continue
        elif arg.startswith('--output-dir='):
            out_dir = arg.split('=', 1)[1]
        elif arg in ('--remote-name', '--remote-name-all'):
            remote_name = True
        elif re.match(r'^-[A-Za-z0-9#]+$', arg):
            cluster = arg[1:]
            if 'O' in cluster:
                remote_name = True
            if 'o' in cluster:
                rest = cluster[cluster.index('o') + 1:]
                if rest:
                    outputs.append(rest)
                elif i + 1 < len(args):
                    outputs.append(args[i + 1]); i += 2; continue
            elif cluster[-1:] and '-' + cluster[-1] in CURL_VALUE_OPTS:
                i += 2; continue
        elif arg in CURL_VALUE_OPTS:
            i += 2; continue
        i += 1
    if remote_name:
        outputs += [os.path.join(out_dir, url_basename(u)) for u in urls]
    else:
        outputs = [os.path.join(out_dir, o) if out_dir and o != '-' else o for o in outputs]
    to_stdout = '-' in outputs or not outputs
    return [o for o in outputs if o != '-'], to_stdout, urls


def wget_outputs(args):
    urls = [a for a in args if is_url(a)]
    document, prefix, i = None, '', 1
    while i < len(args):
        arg = args[i]
        if arg in ('-O', '--output-document') and i + 1 < len(args):
            document = args[i + 1]; i += 2; continue
        if arg.startswith('--output-document='):
            document = arg.split('=', 1)[1]
        elif arg in ('-P', '--directory-prefix') and i + 1 < len(args):
            prefix = args[i + 1]; i += 2; continue
        elif arg.startswith('--directory-prefix='):
            prefix = arg.split('=', 1)[1]
        elif re.match(r'^-[A-Za-z0-9]+$', arg):
            cluster = arg[1:]
            for flag in ('O', 'P'):
                if flag in cluster:
                    rest = cluster[cluster.index(flag) + 1:]
                    value = rest or (args[i + 1] if i + 1 < len(args) else '')
                    if flag == 'O':
                        document = value
                    else:
                        prefix = value
                    if not rest:
                        i += 1
                    break
        i += 1
    if document == '-':
        return [], True, urls
    if document:
        return [document], False, urls
    return [os.path.join(prefix, url_basename(u)) for u in urls], False, urls


def extraction_dir(command, args):
    """Каталог, куда tar/unzip распакуют архив, или None, если это не распаковка."""
    if command in ('tar', 'bsdtar', 'gtar'):
        flags = ' '.join(a for a in args[1:] if a.startswith('-')) + ' ' + (args[1] if len(args) > 1 else '')
        if not (re.search(r'(?:^|\s)-?[A-Za-z]*x', flags) or '--extract' in args or '--get' in args):
            return None
        for i, arg in enumerate(args):
            if arg in ('-C', '--directory') and i + 1 < len(args):
                return args[i + 1]
            if arg.startswith('--directory='):
                return arg.split('=', 1)[1]
            if arg.startswith('-C') and len(arg) > 2:
                return arg[2:]
        return '.'
    if command == 'unzip':
        for i, arg in enumerate(args):
            if arg == '-d' and i + 1 < len(args):
                return args[i + 1]
            if arg.startswith('-d') and len(arg) > 2:
                return arg[2:]
        return '.'
    return None


COPY_VALUE_OPTS = {'-t', '--target-directory', '-S', '--suffix', '-e', '--rsh', '--exclude', '--include',
                   '--filter', '-f', '--chmod', '--chown'}


def copy_parts(args):
    """(источники, назначение, рекурсивно ли) для cp/rsync/mv."""
    positional, target, recursive, i = [], None, args[0] in ('rsync', 'mv'), 1
    while i < len(args):
        arg = args[i]
        if arg in ('-t', '--target-directory') and i + 1 < len(args):
            target = args[i + 1]; i += 2; continue
        if arg.startswith('--target-directory='):
            target = arg.split('=', 1)[1]
        elif arg in COPY_VALUE_OPTS:
            i += 2; continue
        elif arg.startswith('-') and arg != '-':
            if re.match(r'^-[A-Za-z]*[rRa]', arg) or arg in ('--recursive', '--archive'):
                recursive = True
        else:
            positional.append(arg)
        i += 1
    if target is None and len(positional) >= 2:
        target = positional.pop()
    return positional, target, recursive


def vendored_source(path, recursive):
    """Источник из node_modules/vendor, копия которого — сторонний код в обход менеджера."""
    parts = path.replace(os.sep, '/').split('/')
    if 'node_modules' in parts:
        return has_ext(path, ASSET_EXTENSIONS) or recursive or any(c in path for c in '*?[')
    if 'vendor' in parts:
        if has_ext(path, ASSET_EXTENSIONS):
            return True
        after = parts[parts.index('vendor') + 1:]
        return bool(after) and after[0] in ('npm-asset', 'bower-asset') and (recursive or any(c in path for c in '*?['))
    return False


def bash_findings(command, cwd, root, allow_paths):
    found = []
    shell_cwd = cwd
    downloads = False
    extractions = []
    previous = None

    def target_hit(path, what):
        absolute = resolve(path, shell_cwd)
        if absolute and in_project(absolute, root) and not is_allowed(absolute, root, allow_paths):
            found.append((what, os.path.relpath(absolute, root)))
            return True
        return False

    for words, piped in segments(command):
        args, redirect = split_redirects(words)
        if not args:
            continue
        name = os.path.basename(args[0])

        if name == 'cd':
            moved = resolve(args[1] if len(args) > 1 else '~', shell_cwd)
            shell_cwd = moved or shell_cwd
        elif name in ('curl', 'wget'):
            files, to_stdout, urls = (curl_outputs if name == 'curl' else wget_outputs)(args)
            urls = [u for u in urls if not is_local_url(u)]
            if urls:
                downloads = True
                for path in files:
                    if has_ext(path, ASSET_EXTENSIONS):
                        target_hit(path, f'{name} скачивает файл в проект')
                if to_stdout and redirect and has_ext(redirect, ASSET_EXTENSIONS):
                    target_hit(redirect, f'{name} скачивает файл в проект')
        elif name in ('npm', 'yarn', 'pnpm') and len(args) > 1 and args[1] == 'pack':
            downloads = True
        elif name == 'tee' and previous in ('curl', 'wget') and piped:
            for path in args[1:]:
                if not path.startswith('-') and has_ext(path, ASSET_EXTENSIONS):
                    target_hit(path, f'{previous} | tee пишет файл в проект')
        elif name in ('cp', 'rsync', 'mv', 'install'):
            sources, target, recursive = copy_parts(args)
            if target and any(vendored_source(s, recursive) for s in sources):
                absolute = resolve(target, shell_cwd)
                if absolute and not in_vendor_dir(absolute):
                    target_hit(target, f'{name} копирует из node_modules/vendor')
        elif name in ('cat', 'head', 'tail') and redirect:
            if any(vendored_source(a, False) for a in args[1:]):
                absolute = resolve(redirect, shell_cwd)
                if absolute and not in_vendor_dir(absolute):
                    target_hit(redirect, f'{name} копирует из node_modules/vendor')

        destination = extraction_dir(name, args)
        if destination is not None:
            extractions.append((name, resolve(destination, shell_cwd), piped and previous in ('curl', 'wget')))

        if redirect and MINIFIED_NAME.search(redirect) and name not in ('curl', 'wget'):
            target_hit(redirect, 'команда пишет минифицированный файл')
        if name == 'tee':
            for path in args[1:]:
                if MINIFIED_NAME.search(path):
                    target_hit(path, 'команда пишет минифицированный файл')
        previous = name

    for name, destination, from_pipe in extractions:
        if (downloads or from_pipe) and destination and in_project(destination, root) \
                and not is_allowed(destination, root, allow_paths):
            found.append((f'{name} распаковывает скачанный архив в проект', os.path.relpath(destination, root) or '.'))
    return found


# ---------- содержимое файла ----------

STRING = re.compile(r'''"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`''')
CSS_URL = re.compile(r'url\([^)]*\)', re.I)
JS_KEYWORDS = re.compile(r'\b(?:function|return|var|let|const|if|else|for|while|this|new|typeof|void|null|'
                         r'undefined|throw|try|catch|switch|case|break)\b')
BANNER = re.compile(r'/\*!|@license\b|@preserve\b', re.I)
VERSION_OR_COPYRIGHT = re.compile(r'\bv?\d+\.\d+(?:\.\d+)?\b|\(c\)|©|copyright|license', re.I)


def own_names(root):
    """Имя и автор проекта: собственная шапка с ними — не чужая библиотека."""
    names = set()
    for manifest in ('package.json', 'composer.json'):
        try:
            with open(os.path.join(root, manifest), encoding='utf-8') as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        for value in [data.get('name')] + [data.get('author')] + list(data.get('authors') or []):
            if isinstance(value, dict):
                value = value.get('name')
            if isinstance(value, str) and len(value) >= 3:
                names.add(value.lower())
                names.add(value.split('/')[-1].lower())
    return names


def minified_line(line, path):
    """Строка минифицированного кода, а не длинная строка данных (base64, словарь, JSON)."""
    if len(line) <= LONG_LINE:
        return False
    code = STRING.sub('""', line)
    if path.lower().endswith(('.css', '.scss')):
        code = CSS_URL.sub('url()', code)
        return len(code) > LONG_LINE and code.count('}') >= 20
    return len(code) > LONG_LINE and len(JS_KEYWORDS.findall(code)) >= 20


def foreign_banner(text, names):
    head = text[:2000]
    for match in BANNER.finditer(head):
        end = head.find('*/', match.start())
        comment = head[max(0, head.rfind('/*', 0, match.start() + 1)):end if end != -1 else len(head)]
        if not VERSION_OR_COPYRIGHT.search(comment):
            continue
        lowered = comment.lower()
        if names and any(name in lowered for name in names):
            continue
        return comment.strip().split('\n')[0][:160]
    return None


def content_findings(path, old, new, root):
    found = []
    if not has_ext(path, CODE_EXTENSIONS):
        return found
    names = own_names(root)
    banner = foreign_banner(new or '', names)
    if banner and banner not in (old or ''):
        found.append(('лицензионная шапка сторонней библиотеки', banner))
    old_lines = set((old or '').split('\n'))
    for line in (new or '').split('\n'):
        if line not in old_lines and minified_line(line, path):
            found.append(('минифицированный код', f'строка из {len(line)} символов: {line[:80]}…'))
            break
    return found


def file_findings(tool_name, tool_input, cwd, root, allow_paths):
    path = tool_input.get('file_path') or ''
    if not path:
        return []
    absolute = resolve(path, cwd) or path
    if not in_project(absolute, root) or in_vendor_dir(absolute) \
            or is_allowed(absolute, root, allow_paths):
        return []
    shown = os.path.relpath(absolute, root)
    if tool_name == 'Write':
        if MINIFIED_NAME.search(absolute):
            return [('минифицированный файл', shown)]
        try:
            with open(absolute, encoding='utf-8', errors='replace') as fh:
                old = fh.read()
        except OSError:
            old = ''
        return content_findings(absolute, old, tool_input.get('content'), root)
    if tool_name == 'Edit':
        return content_findings(absolute, tool_input.get('old_string'), tool_input.get('new_string'), root)
    if tool_name == 'MultiEdit':
        result = []
        for edit in tool_input.get('edits') or []:
            result += content_findings(absolute, edit.get('old_string'), edit.get('new_string'), root)
        return result
    return []


# ---------- вход ----------

def check(tool_name, tool_input, cwd):
    root = project_root(cwd)
    allow_paths = [str(p) for p in read_config(root).get('allow_vendored_paths', []) if p]
    if tool_name == 'Bash':
        return bash_findings(tool_input.get('command') or '', cwd, root, allow_paths)
    if tool_name in ('Write', 'Edit', 'MultiEdit'):
        return file_findings(tool_name, tool_input, cwd, root, allow_paths)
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


def main():
    if os.environ.get('THIRD_PARTY_GUARD', '').lower() == 'off' \
            or os.environ.get('PACKAGE_MANAGER_GUARD', '').lower() == 'off':
        return
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        return
    found = check(payload.get('tool_name') or '', payload.get('tool_input') or {},
                  payload.get('cwd') or os.getcwd())
    if found:
        print(json.dumps({'hookSpecificOutput': {
            'hookEventName': 'PreToolUse',
            'permissionDecision': 'deny',
            'permissionDecisionReason': reason(found),
        }}, ensure_ascii=False))


if __name__ == '__main__':
    main()
