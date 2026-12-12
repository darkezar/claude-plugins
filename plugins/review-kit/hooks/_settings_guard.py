"""Защита файла исключений, каталога .claude, настроек и плагинов Claude Code для third_party_guard.

Исключения (.claude/third-party-guard.json) вносит человек, и выключать хуки решает он же:
агент не правит этот файл, не подменяет каталог .claude, не выключает хуки через
.claude/settings*.json (в том числе снимая true у review-kit в enabledPlugins), не выключает и не
удаляет плагин review-kit, не удаляет ~/.claude и не меняет установленный review-kit в каталоге
плагинов. Проверка — страховка от небрежности, а не граница защиты.

Настройки проверяются по тому, что команда в них записывает: текст (echo, heredoc), источник
копии, результат sed. Если содержимое не видно (файл из подстановки, git show, curl), хук
спрашивает человека; отказ «выключает хуки» — только когда выключение найдено.
"""
import collections
import fnmatch
import glob
import json
import os
import re

from _common import (
    CONFIG_NAME, COPIERS, FILE_TOOLS, INTERPRETERS, MARK, REMOTE_TARGET, SHELL_KEYWORDS, SHELLS, TAR_NAMES,
    VALUE_OPTIONS, WRITE_HINT, BashText, OverBudget, SlowRegex, TooLarge, applied_edit, command_name,
    command_options, copy_parts, curl_outputs, edit_pairs, expand_home, expand_known, file_path_of, find_exec,
    git_subcommand, option_values, parse_options, project_root, read_budgeted, resolve_in, tar_extract, text_of,
    unwrap, unzip_extract, walk, within, wget_outputs,
)
from _sed import apply_sed, sed_commands, sed_reads_only, sed_script_and_files

# Файл исключений в Bash: с его именем допустимы только читающие и нейтральные команды, без
# записи в файл (кроме /dev/null); операторы ;, &&, ||, | между ними — любые.
READERS = {'cat', 'less', 'head', 'tail', 'tac', 'jq', 'grep', 'rg', 'wc', 'ls', 'stat', 'file', 'diff',
           'sort', 'uniq', 'tr', 'cut', 'sed', 'find', 'python', 'python3', 'git', 'xargs', 'gh'}
NEUTRAL_COMMANDS = {'echo', 'printf', 'true', 'false', 'test', '[', '[[', ':', 'cd', 'pushd', 'popd', 'pwd',
                    'read', 'done', 'fi', 'esac', '}'}
# git add и git commit файл не меняют: они только берут его в индекс и коммит.
GIT_READERS = {'grep', 'ls-files', 'check-ignore', 'diff', 'log', 'show', 'blame', 'status', 'add', 'commit'}
# gh, который только отправляет текст на GitHub (описание PR, комментарий) или читает: имя файла
# исключений в тексте — не запись в файл. Запись в файл — перенаправлением, его видно отдельно.
GH_TEXT = {('pr', 'create'), ('pr', 'comment'), ('pr', 'edit'), ('pr', 'view'), ('pr', 'list'), ('pr', 'review'),
           ('pr', 'status'), ('pr', 'checks'), ('pr', 'diff'), ('issue', 'create'), ('issue', 'comment'),
           ('issue', 'edit'), ('issue', 'view'), ('issue', 'list'), ('issue', 'status'), ('release', 'create'),
           ('release', 'edit'), ('release', 'view'), ('release', 'list'), ('search', 'code')}
GH_FIELDS = ('-f', '-F', '--field', '--raw-field', '--input')
# Опции читающих команд, которые пишут в файл или запускают команду.
READER_WRITE_OPTIONS = {
    'less': ('-o', '-O', '--log-file', '--LOG-FILE', '+'), 'rg': ('--pre',), 'file': ('-C', '--compile'),
}
SORT_WRITE_OPTIONS = {'-o', '--output', '--compress-program'}
FIND_ACTIONS = ('-exec', '-execdir', '-ok', '-okdir', '-delete', '-fls', '-fprint')  # -fprint0, -fprintf тоже
FIND_FILTERS = ('-name', '-iname', '-path', '-ipath', '-wholename', '-iwholename', '-regex', '-iregex')
INPLACE_EDITORS = {'sed', 'perl'}
GIT_RESTORERS = {'checkout', 'restore', 'apply', 'stash', 'reset'}
# git в каталоге плагинов: откат или подмена версии — ask; git pull (обновление) проходит.
GIT_PLUGIN_CHANGERS = {'checkout', 'switch', 'reset', 'restore', 'stash', 'apply', 'rebase', 'revert',
                       'cherry-pick', 'am', 'clean'}
REMOVERS = {'rm', 'rmdir', 'unlink', 'shred', 'truncate'}
UNKNOWN_NAME = set('*?[{$`' + MARK)  # имя по маске или из подстановки
UNKNOWN_PART = re.compile('[$`' + MARK + ']')
GLOB = re.compile(r'[*?\[{]')
SETTINGS_NAME = 'settings*.json'
# Имена, на которые может попасть маска в .claude: файл исключений и настройки.
GUARDED_NAMES = (CONFIG_NAME, 'settings.json', 'settings.local.json')
MAX_EXPAND = 256  # файлов маски или каталога, которые хук перебирает; больше — как неизвестное имя
# Слова, без которых команда не трогает ни .claude, ни настройки, ни плагины.
KEYWORDS = ('claude', 'settings', 'plugin', 'review-kit', CONFIG_NAME)
TOUCHING = REMOVERS | COPIERS | TAR_NAMES | INTERPRETERS | SHELLS | {
    'find', 'git', 'unzip', 'eval', 'npx', 'bunx', 'pnpx', 'pnpm', 'yarn', 'npm', 'node', 'bun', 'deno'}

# Переключатели хуков в настройках Claude Code: агент не выключает проверку сам.
SWITCH_NAMES = ('THIRD_PARTY_GUARD', 'PACKAGE_MANAGER_GUARD')
GUARD_SWITCH = re.compile(
    r'''\b(''' + '|'.join(SWITCH_NAMES) + r''')\b["']?\s{0,40}[:=]?\s{0,40}["']?([^"'\s,}]{0,100})''', re.I)
# Выключение всех хуков и самого review-kit в настройках: disableAllHooks: true и
# enabledPlugins["review-kit@<каталог>"]: false. Значение — следующее слово; нет его — не поняли.
PLUGIN_NAME = 'review-kit'
DISABLE_ALL_HOOKS = re.compile(r'''["']?disableAllHooks["']?\s{0,40}(?::\s{0,40}(\w{0,20}))?''', re.I)
PLUGIN_SETTING = re.compile(
    r'''["'](''' + re.escape(PLUGIN_NAME) + r'''@[^"'\s]{0,200})["']\s{0,40}(?::\s{0,40}(\w{0,20}))?''', re.I)
# claude plugin disable|uninstall|remove review-kit[@каталог] или --all; claude plugin marketplace remove|rm.
PLUGIN_ACTIONS = {'disable', 'uninstall', 'remove'}
MARKETPLACE_ACTIONS = {'remove', 'rm'}
# Как ещё запускают Claude Code: npx|bunx|pnpm dlx|yarn dlx|npm exec @anthropic-ai/claude-code,
# node …/@anthropic-ai/claude-code/cli.js, claude.exe.
CLAUDE_PACKAGE = '@anthropic-ai/claude-code'
CLAUDE_SCRIPT = re.compile(r'claude-code/[^/\s]*\.m?js$', re.I)
# Файлы каталога плагинов, по которым Claude Code знает, что review-kit установлен и откуда.
PLUGIN_REGISTRY = ('installed_plugins.json', 'known_marketplaces.json')
# Путь к настройкам и плагинам в коде интерпретатора (python3 -c "open('.claude/settings.json', 'w')…").
SETTINGS_IN_CODE = re.compile(r'''\.claude/settings[^'"\s/]{0,40}\.json''', re.I)
PLUGINS_IN_CODE = re.compile(r'''\.claude/plugins((?:/[^'"`\s)]{0,1000})?)(?=/?(?:['"`\s)]|$))''', re.I)
CLAUDE_DIR_IN_CODE = re.compile(r'''(?:^|['"`/~\s])\.claude/?(?=['"`\s)]|$)''', re.I)  # путь к .claude
REMOVE_HINT = re.compile(r'''\b(?:rmtree|remove|removedirs|rmdir|unlink|rename|replace|move)\b'''
                         r'''|\brm(?:Sync)?\s{0,40}\(''', re.I)


# ---------- что за команда ----------

def reads_only(words):
    """Команда только читает: из списка читающих и без опций, которые пишут или запускают код.

    Слова оболочки (while, do, if) перед командой допустимы; обёртки и присваивания (sudo, env,
    LESSOPEN=…) чтением не считаются. xargs — читающая, если читает команда, которую он запускает.
    """
    index = 0
    while index < len(words) and words[index] in SHELL_KEYWORDS:
        index += 1
    if index == len(words):
        return True  # голое do, then, {
    if os.path.basename(words[index]) == 'xargs':
        _, _, rest = parse_options(words[index:], *VALUE_OPTIONS['xargs'], stop_at_positional=True)
        return reads_only(words[index + rest:]) if index + rest < len(words) else True
    name, args = command_name(words[index:])
    if os.path.basename(words[index]) != name:
        return False
    if name in NEUTRAL_COMMANDS:
        return True
    if name not in READERS:
        return False
    if name == 'gh':
        return gh_reads_only(args)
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


def gh_reads_only(args):
    """gh pr create/comment, gh issue …, gh api без изменения (GET): текст уходит на GitHub, в
    локальный файл gh не пишет. gh api -X PUT/-f … меняет файл в репозитории на GitHub — нет."""
    positional = [a for a in args if not a.startswith('-')]
    if positional[:1] == ['api']:
        method = 'GET'
        for index, arg in enumerate(args):
            if arg in ('-X', '--method') and index + 1 < len(args):
                method = args[index + 1]
            elif arg.startswith(('--method=', '-X')) and len(arg) > 2:
                method = arg.split('=', 1)[1] if '=' in arg else arg[2:]
            elif arg in GH_FIELDS or arg.startswith(tuple(f + '=' for f in GH_FIELDS if f.startswith('--'))):
                method = 'POST' if method == 'GET' else method
        return method.upper() == 'GET'
    return tuple(positional[:2]) in GH_TEXT


def is_claude_package(word):
    word = word.lower()
    word = word[4:] if word.startswith('npm:') else word
    return word == CLAUDE_PACKAGE or word.startswith(CLAUDE_PACKAGE + '@')


def claude_cli_args(name, args):
    """Аргументы Claude Code, если команда его запускает: claude, claude.exe, "$CLAUDE",
    npx|bunx|pnpm dlx|yarn dlx|npm exec [-y] @anthropic-ai/claude-code, node …/claude-code/cli.js;
    иначе None."""
    base = name.lower()
    base = base[:-4] if base.endswith('.exe') else base
    if base == 'claude' or base.startswith(('$', '`', MARK)):
        return args  # "$CLAUDE" plugin …: что за команда, не видно
    if base in ('node', 'bun', 'deno') and not (base == 'bun' and args[:1] == ['x']) \
            and not (base == 'deno' and args[:1] == ['run']):
        script = next((i for i, a in enumerate(args) if not a.startswith('-')), None)
        if script is not None and (CLAUDE_SCRIPT.search(args[script]) or UNKNOWN_PART.search(args[script])):
            return args[script + 1:]
        return None
    if base in ('npx', 'bunx', 'pnpx'):
        runner = args
    elif (base in ('pnpm', 'yarn') and args[:1] in (['dlx'], ['exec'])) \
            or (base == 'npm' and args[:1] in (['exec'], ['x'])) \
            or (base == 'bun' and args[:1] == ['x']) or (base == 'deno' and args[:1] == ['run']):
        runner = args[1:]
    else:
        return None
    index, package = 0, False
    while index < len(runner) and runner[index].startswith('-'):
        arg = runner[index]
        if arg == '--':
            index += 1
            break
        if arg in ('-p', '--package'):
            package = package or (index + 1 < len(runner) and is_claude_package(runner[index + 1]))
            index += 2
            continue
        if arg.startswith('--package='):
            package = package or is_claude_package(arg.split('=', 1)[1])
        index += 1
    if index < len(runner) and (is_claude_package(runner[index]) or os.path.basename(runner[index]) == 'claude'
                                or (package and not runner[index].startswith('-'))):
        return runner[index + 1:]
    return None


def skip_options(args, stop_words):
    """args с первого слова из stop_words или первого позиционного; опции и, возможно, их значения
    (слово после опции без «=») пропускаются: claude --model opus --verbose plugin …"""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg.lower() in stop_words:
            return args[index:]
        if arg == '--':
            return []
        if arg.startswith('-') or (index and args[index - 1].startswith('-') and '=' not in args[index - 1]):
            index += 1
            continue
        return args[index:]
    return []


def maybe_review_kit(word):
    lowered = word.lower()
    return lowered == PLUGIN_NAME or lowered.startswith(PLUGIN_NAME + '@') or bool(UNKNOWN_PART.search(word)) \
        or bool(GLOB.search(word)) or word == '{}'


def disables_plugin(words):
    """claude plugin disable|uninstall|remove review-kit[@каталог], --all/-a, имя из xargs или
    подстановки: 'plugin'; claude plugin marketplace remove|rm <каталог>: 'marketplace' — какие
    плагины в каталоге, хук не знает, а review-kit ставится из каталога плагинов; иначе None.
    Обёртки (sudo, timeout, xargs…) и глобальные опции claude перед plugin пропускаются."""
    wrappers, real = unwrap(words)
    args = claude_cli_args(os.path.basename(real[0]), real[1:]) if real else None
    if args is None:
        return None
    rest = skip_options(args, {'plugin', 'plugins'})
    if not rest or rest[0].lower() not in ('plugin', 'plugins'):
        return None
    rest = skip_options(rest[1:], PLUGIN_ACTIONS | {'marketplace'})
    if not rest:
        return None
    action, rest = rest[0].lower(), rest[1:]
    if action == 'marketplace':
        rest = skip_options(rest, MARKETPLACE_ACTIONS)
        return 'marketplace' if rest[:1] and rest[0].lower() in MARKETPLACE_ACTIONS else None
    if action not in PLUGIN_ACTIONS:
        return None
    names = [a for a in rest if not a.startswith('-')]
    if 'xargs' in wrappers or not names or any(a in ('--all', '-a') for a in rest) \
            or any(maybe_review_kit(n) for n in names):
        return 'plugin'
    return None


def find_parts(args):
    """(стартовые пути, выражение) find: find [-H|-L|-P] [-D …] [-O…] путь… выражение."""
    index = 0
    while index < len(args) and (args[index] in ('-H', '-L', '-P') or re.fullmatch(r'-O\d*', args[index])
                                 or args[index] == '-D'):
        index += 2 if args[index] == '-D' else 1
    start = index
    while index < len(args) and not args[index].startswith('-') and args[index] not in ('(', '!', ')', ','):
        index += 1
    return args[start:index], args[index:]


# ---------- пути .claude, настроек и плагинов ----------

def is_claude_dir(word):
    """Каталог .claude (в любом регистре) сам по себе: .claude, ./.claude/, x/.claude, .claude/."""
    return os.path.basename(os.path.normpath(word)).lower() == '.claude'


def inside_claude_dir(word):
    return '.claude' in os.path.normpath(word).lower().split('/')


def is_relative(word):
    return not word.startswith(('/', '~', '$', MARK))


def enters_claude_dir(target, in_claude):
    """Остаётся ли команда в .claude после cd target (по тексту: каталог может быть неизвестен)."""
    if inside_claude_dir(target):
        return True
    normal = os.path.normpath(target)
    return in_claude and is_relative(target) and '$' not in target and normal.split('/')[0] != '..'


def config_dir():
    """$CLAUDE_CONFIG_DIR из окружения хука, если он задан: там тоже настройки и плагины."""
    value = os.environ.get('CLAUDE_CONFIG_DIR')
    return os.path.realpath(os.path.expanduser(value)) if value else None


def plugin_dirs():
    dirs = {os.path.realpath(expand_home('~/.claude/plugins'))}
    if config_dir():
        dirs.add(os.path.join(config_dir(), 'plugins'))
    return dirs


def literal_path(path):
    """Путь с настоящим каталогом, но без разыменования последнего имени: rm ссылки удаляет ссылку."""
    path = os.path.normpath(path)
    return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)) if path != '/' else path


def has_review_kit(directory):
    try:
        return any(name.lower() == PLUGIN_NAME for name in os.listdir(directory))
    except OSError:
        return False


def plugin_area(path, dirs):
    """Запись в каталог плагинов: 'plugin' — задевает установленный review-kit (cache/*/review-kit,
    каталог в marketplaces с plugins/review-kit, installed_plugins.json, known_marketplaces.json,
    сам каталог плагинов, cache и marketplaces целиком); 'plugin-other' — другой путь в каталоге
    плагинов (ask); None — путь не в каталоге плагинов."""
    for directory in dirs:
        if not within(path, directory):
            continue
        parts = [] if path == directory else os.path.relpath(path, directory).split(os.sep)
        if not parts or parts[0].lower() in PLUGIN_REGISTRY:
            return 'plugin'
        head = parts[0].lower()
        if head == 'cache':
            if len(parts) == 1:
                return 'plugin'
            if len(parts) == 2:  # cache/<каталог>: review-kit в нём или каталог неизвестен
                cached = os.path.join(directory, 'cache', parts[1])
                return 'plugin' if not os.path.isdir(cached) or has_review_kit(cached) else 'plugin-other'
            return 'plugin' if parts[2].lower() == PLUGIN_NAME else 'plugin-other'
        if head == 'marketplaces':
            if len(parts) == 1:
                return 'plugin'
            source = os.path.join(directory, 'marketplaces', parts[1], 'plugins')
            return 'plugin' if has_review_kit(source) else 'plugin-other'
        return 'plugin-other'
    return None


def removes_plugins(path, dirs):
    """Удаление или перенос path: каталог плагинов или его предок — 'plugin', внутри — как plugin_area."""
    if any(within(directory, path) for directory in dirs):
        return 'plugin'
    return plugin_area(path, dirs)


def is_settings_file(path):
    """settings*.json в каталоге .claude или в $CLAUDE_CONFIG_DIR (без учёта регистра)."""
    if not fnmatch.fnmatch(os.path.basename(path).lower(), SETTINGS_NAME):
        return False
    parent = os.path.dirname(path)
    return is_claude_dir(parent) or (config_dir() is not None and os.path.realpath(parent) == config_dir())


def is_config_name(path):
    return os.path.basename(path).lower() == CONFIG_NAME and is_claude_dir(os.path.dirname(path))


def either(predicate, path):
    """predicate для пути как он есть или для настоящего пути (симлинк на файл в .claude)."""
    return any(predicate(p) for p in (path, os.path.realpath(path)))


def mask_hits(word, in_claude, unknown_dir):
    """Маска или подстановка в имени может задеть файл исключений или настройки: её каталог —
    .claude (или может им оказаться), а имя может совпасть с third-party-guard.json или
    settings*.json. Имя из подстановки ($X) — может совпасть с чем угодно."""
    normal = os.path.normpath(word)
    parent, name = os.path.dirname(normal), os.path.basename(normal).lower()
    parent_name = os.path.basename(parent).lower()
    claude_parent = is_claude_dir(parent) or fnmatch.fnmatch('.claude', parent_name) \
        or bool(UNKNOWN_PART.search(parent_name)) \
        or (unknown_dir and in_claude and (parent in ('', '.') or '..' in parent.split('/')))
    if not claude_parent:
        return False
    if UNKNOWN_PART.search(name) or '{' in name:
        return True
    return any(fnmatch.fnmatch(guarded, name) for guarded in GUARDED_NAMES)


# ---------- содержимое настроек ----------

def disabling_settings(text):
    """Что в тексте настроек выключает хуки: Counter меток и понят ли текст.

    Метки: переключатели хуков, ('disableAllHooks',) при true, ('plugin', ключ) при false. Если
    текст — JSON-объект, метки берутся и из разобранного JSON (обход через \\u-экранирование в
    ключе там тоже виден): disableAllHooks, enabledPlugins и переключатели в env. Упоминание
    disableAllHooks или review-kit@… без значения true/false — текст не понят.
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
    data = parse_json(text)
    if isinstance(data, dict):
        if data.get('disableAllHooks') is True:
            marks[('json', 'disableAllHooks')] += 1
        plugins = data.get('enabledPlugins')
        for key, value in (plugins.items() if isinstance(plugins, dict) else ()):
            if isinstance(key, str) and key.lower().startswith(PLUGIN_NAME + '@') and value is False:
                marks[('json', 'plugin', key.lower())] += 1
        env = data.get('env')
        for key, value in (env.items() if isinstance(env, dict) else ()):
            if isinstance(key, str) and key.upper() in SWITCH_NAMES:
                marks[('json', 'env', key.upper(), str(value).lower())] += 1
    return marks, understood


def parse_json(text):
    """Разобранный JSON настроек (BOM в начале допустим) или None."""
    try:
        return json.loads(text.lstrip('﻿'))
    except (ValueError, RecursionError):
        return None


def plugin_keys(text):
    """Ключи review-kit@… со значением true в enabledPlugins: из JSON, а если он не разобрался, —
    по тексту."""
    data = parse_json(text)
    if isinstance(data, dict):
        plugins = data.get('enabledPlugins')
        return {key for key, value in plugins.items() if isinstance(key, str)
                and key.lower().startswith(PLUGIN_NAME + '@') and value is True} if isinstance(plugins, dict) else set()
    if data is not None:
        return set()
    return {m.group(1) for m in PLUGIN_SETTING.finditer(text) if (m.group(2) or '').lower() == 'true'}


def keeps_plugins(text, keys):
    """В тексте настроек у каждого из keys по-прежнему true: JSON разбирается, enabledPlugins на месте."""
    data = parse_json(text)
    plugins = data.get('enabledPlugins') if isinstance(data, dict) else None
    return isinstance(plugins, dict) and all(plugins.get(key) is True for key in keys)


def settings_change(before, after, protected=frozenset()):
    """'deny' — запись выключает хуки (в том числе снимает true у review-kit из protected: ключ,
    секция или весь файл пропали, JSON сломан), 'ask' — непонятное значение, None — проходит."""
    old, _ = disabling_settings(before)
    new, understood = disabling_settings(after)
    if new - old or (protected and not keeps_plugins(after, protected)):
        return 'deny'
    return None if understood else 'ask'


def producer_verdict(text):
    """Содержимое не видно, виден только текст команды, которая его делает (jq …, sed …):
    'deny', если в нём выключение хуков, иначе 'unseen'."""
    lowered = text.lower()
    words = set(re.findall(r'[a-z]+', lowered))
    if GUARD_SWITCH.search(text) or ('disableallhooks' in lowered and 'true' in words) \
            or (PLUGIN_NAME in lowered and words & {'false', 'del', 'delete'}):
        return 'deny'
    return 'unseen'


# Источник содержимого записи: ('text', текст), ('files', [абсолютные пути; None — путь неизвестен]),
# ('sed', (вызов sed, команды[, что было в файле до sed])), ('producer', текст команды) — содержимое не
# видно, виден текст команды.
Content = collections.namedtuple('Content', 'kind value')


class ClaudeGuard:
    """Что Bash-команда делает с .claude, настройками, файлом исключений и плагинами."""

    def __init__(self, bash, cwd):
        self.bash, self.cwd = bash, os.path.realpath(cwd)
        self.project = project_root(self.cwd, self.cwd)
        self.plugin_dirs, self.config_dir = plugin_dirs(), config_dir()
        self.user_dir = os.path.realpath(expand_home('~/.claude'))
        self.homes = [d for d in (self.user_dir, self.config_dir) if d]
        self.written = {}  # путь -> Content: что команда записала раньше (для cp/mv и sed этого файла)
        self.verdicts = []  # (решение, вид): config, dir, mask, plugin, plugin-other, marketplace, switch,
        #                     remove, unseen, unclear
        self.guarded = None  # настройки, где сейчас включён review-kit: путь -> ключи

    def verdict(self):
        commands = self.bash.with_shell_bodies
        lowered = self.bash.command.lower()
        vocabulary = ' '.join(w for c in commands for w in c.words + c.outputs + c.inputs + c.herestrings).lower()
        if not any(word in lowered or word in vocabulary for word in KEYWORDS) \
                and not any(command_name(c.words)[0] in TOUCHING for c in commands) \
                and not inside_claude_dir(self.cwd) and not any(within(self.cwd, home) for home in self.homes):
            return None  # ни .claude, ни настроек, ни плагинов, ни удаления, ни файла исключений
        if (CONFIG_NAME in lowered or CONFIG_NAME in vocabulary) \
                and not all(reads_only(c.words) and not c.outputs for c in commands):
            self.verdicts.append(('deny', 'config'))
        in_claude, previous, stack, inherited = False, False, [], None
        try:
            for simple, cwd in walk(commands, self.cwd):
                name, args = command_name(simple.words)
                inherited = self.command(simple, name, args, cwd, in_claude, inherited if simple.piped else None)
                if name in ('cd', 'pushd'):
                    operands = [a for a in args if a == '-' or not a.startswith('-')]
                    target = operands[0] if operands else '~'
                    if name == 'pushd':
                        stack.append(in_claude)
                    previous, in_claude = in_claude, previous if target == '-' else enters_claude_dir(target, in_claude)
                elif name == 'popd':
                    previous, in_claude = in_claude, stack.pop() if stack else False
        except (TooLarge, OverBudget):
            # Не успели или не смогли прочитать всё: найденное выключение — по-прежнему отказ.
            found = strongest(self.verdicts)
            if found and found[0] == 'deny':
                return found
            raise
        return strongest(self.verdicts)

    # Одна простая команда: её записи и что она отдаёт дальше по конвейеру.

    def command(self, simple, name, args, cwd, in_claude, inherited):
        disabled = disables_plugin(simple.words)
        if disabled:
            self.verdicts.append(('deny', disabled))
        stdin = Content('text', '\n'.join(self.bash.bodies)) if simple.heredoc \
            else Content('text', '\n'.join(simple.herestrings)) if simple.herestrings \
            else files_content(simple.inputs, cwd) if simple.inputs else inherited
        output = self.output(name, args, stdin, simple, cwd)
        for target in simple.outputs:
            content = Content('producer', 'stderr') if target in simple.streams else output
            self.write(target, cwd, in_claude, content, append=target in simple.appends)
        if name in ('tee', 'sponge'):
            for target in parse_options([name] + args)[1]:
                self.write(target, cwd, in_claude, stdin or Content('producer', name), append='-a' in args)
        elif name in INPLACE_EDITORS and any(a == '--in-place' or (a[:1] == '-' and a[:2] != '--' and 'i' in a)
                                             for a in args):
            self.inplace(name, args, cwd, in_claude)
        elif name in COPIERS:
            self.copy(name, args, cwd, in_claude)
        elif name in TAR_NAMES or name == 'unzip':
            parts = unzip_extract([name] + args) if name == 'unzip' else tar_extract([name] + args)
            if parts:
                self.directory(parts[1], cwd, in_claude)
        elif name == 'git':
            self.git(args, cwd, in_claude)
        elif name in ('curl', 'wget'):
            for target in (curl_outputs if name == 'curl' else wget_outputs)([name] + args)[0]:
                self.write(target, cwd, in_claude, Content('producer', name))
        elif name == 'dd':
            for arg in args:
                if arg.startswith('of='):
                    self.write(arg[3:], cwd, in_claude, Content('producer', 'dd'))
        elif name in REMOVERS:
            for operand in command_options(name, [name] + args)[1]:
                self.remove(operand, cwd, in_claude)
        elif name == 'find':
            self.find(args, cwd, in_claude)
        elif name in INTERPRETERS:
            self.interpreter(args, stdin, cwd, in_claude)
        return output

    def output(self, name, args, stdin, simple, cwd):
        """Что команда пишет в stdout: Content или None (ничего важного)."""
        if name in ('echo', 'printf'):
            text = ' '.join(a for a in args if not (name == 'echo' and a in ('-n', '-e', '-E')))
            return Content('producer', text) if UNKNOWN_PART.search(text) else Content('text', text)
        if name in ('cat', 'head', 'tail', 'tac', 'tee', 'sponge'):
            files = [f for f in command_options(name, [name] + args)[1] if f != '-']
            if name in ('cat', 'head', 'tail', 'tac') and files:
                return files_content(files, cwd)
            return stdin
        if name in ('true', ':', ''):
            return Content('text', '')
        return Content('producer', ' '.join(simple.words))

    def write(self, word, cwd, in_claude, content, append=False):
        """Запись в word: что она задевает и, для настроек, что в них окажется."""
        absolute = resolve_in(word, cwd)
        area = plugin_area(literal_path(absolute), self.plugin_dirs) if absolute else self.plugin_text(word, in_claude)
        if area:
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
            return
        kind = self.claude_target(word, absolute, in_claude)
        if kind == 'settings':
            self.verdicts.append(self.settings(absolute or word, content, append))
            return
        if kind:
            self.verdicts.append(('deny', kind))
        if absolute:
            if content and content.kind == 'sed':
                # sed -i по обычному файлу: что выйдет, считается, только если файл потом копируют в настройки.
                before = self.written.get(absolute, Content('files', [absolute]))
                content = Content('sed', content.value[:2] + (before,))
            self.written[absolute] = content

    def claude_target(self, word, absolute, in_claude):
        """Что в .claude задевает запись: config, settings, mask, dir или None.

        mask — имя по маске или из подстановки, которое может оказаться файлом исключений или
        настройками (см. mask_hits). dir — сам каталог .claude (копия в него неизвестных имён,
        распаковка).
        """
        path = absolute or word
        inside = inside_claude_dir(path) or (absolute is None and in_claude and is_relative(word))
        if absolute and not inside and either(is_settings_file, absolute):
            return 'settings'  # $CLAUDE_CONFIG_DIR/settings.json
        if not inside:
            return None
        if UNKNOWN_NAME & set(path):
            return 'mask' if mask_hits(path, in_claude, absolute is None) else None
        if is_claude_dir(path) or (absolute is None and in_claude and os.path.normpath(word) == '.'):
            return 'dir' if self.protected(path) else None
        name = os.path.basename(os.path.normpath(path)).lower()
        parent_is_claude = is_claude_dir(os.path.dirname(os.path.normpath(path))) or (
            absolute is None and in_claude and os.path.dirname(os.path.normpath(word)) in ('', '.'))
        if name == CONFIG_NAME and parent_is_claude:
            return 'config'
        if fnmatch.fnmatch(name, SETTINGS_NAME) and parent_is_claude:
            return 'settings'
        return None

    def protected(self, claude_dir):
        """Каталог .claude, подмена которого задевает проект или пользователя: в проекте сессии
        (вложенный .claude с файлом исключений действует на свой подкаталог), ~/.claude или
        $CLAUDE_CONFIG_DIR. Неизвестный путь — защищённый."""
        if not os.path.isabs(claude_dir):
            return True
        real = os.path.realpath(claude_dir)
        return within(real, self.project) or real in self.homes

    @staticmethod
    def plugin_text(word, in_claude):
        """Каталог плагинов по тексту пути, когда каталог команды неизвестен: .claude/plugins/…"""
        normal = os.path.normpath(word).lower().split('/')
        if any(a == '.claude' and b == 'plugins' for a, b in zip(normal, normal[1:])) \
                or (in_claude and is_relative(word) and normal[0] == 'plugins'):
            return 'plugin'
        return None

    # Настройки

    def disk(self, path):
        """Текст файла на диске до команды (в счёт отдельного бюджета защиты)."""
        return read_budgeted(path, 'guard') if os.path.isabs(path) else ''

    def current(self, path):
        """Текст файла к этому месту команды: записанный раньше (None — не виден) или с диска."""
        if path in self.written:
            return self.text(self.written[path], set())
        return self.disk(path)

    def settings(self, path, content, append):
        """(решение, вид) для записи content в настройки path; запоминает, что в них окажется."""
        protected = plugin_keys(self.disk(path))
        current = self.current(path)
        after = None
        if content and content.kind == 'sed':
            call, commands = content.value
            if current is not None and commands is not None and not call.unmodeled:
                try:
                    after = apply_sed(current, commands, call.extended, call.quiet)
                except (SlowRegex, TooLarge):
                    after = None
            unseen = ' '.join(call.scripts)
        else:
            text = self.text(content, set())
            after = text if text is None or not append else None if current is None else current + text
            unseen = self.producer_text(content)
        if after is None:
            self.written[path] = Content('producer', unseen)
            return ('deny', 'switch') if producer_verdict(unseen) == 'deny' else ('ask', 'unseen')
        self.written[path] = Content('text', after)
        change = settings_change(current if current is not None else '', after, protected)
        return (change, 'switch' if change == 'deny' else 'unclear') if change else (None, None)

    def text(self, content, seen):
        """Текст содержимого или None, если его не видно."""
        if content is None:
            return None
        if content.kind == 'text':
            return content.value
        if content.kind == 'sed' and len(content.value) == 3:
            call, commands, base = content.value
            before = self.text(base, seen)
            if before is None or commands is None or call.unmodeled:
                return None
            try:
                return apply_sed(before, commands, call.extended, call.quiet)
            except (SlowRegex, TooLarge):
                return None
        if content.kind != 'files':
            return None
        texts = []
        for absolute in content.value:
            if absolute in self.written and absolute not in seen:
                text = self.text(self.written[absolute], seen | {absolute})
            elif absolute == '/dev/null':
                text = ''
            elif absolute and os.path.isfile(absolute) and os.access(absolute, os.R_OK):
                text = read_budgeted(absolute, 'guard')
            else:
                text = None
            if text is None:
                return None
            texts.append(text)
        return '\n'.join(texts)

    def producer_text(self, content, depth=0):
        """Текст команд, которые сделали содержимое: по нему видно явное выключение хуков."""
        if content is None or depth > 20:
            return ''
        if content.kind in ('producer', 'text'):
            return content.value
        if content.kind == 'sed':
            return ' '.join(content.value[0].scripts) if content.value[0] else ''
        if content.kind == 'files':
            return ' '.join(self.producer_text(self.written.get(path), depth + 1) for path in content.value)
        return ''

    # Удаление и перенос

    def guarded_settings(self, path):
        """Настройки внутри path, где сейчас включён review-kit: известные (~/.claude,
        $CLAUDE_CONFIG_DIR, .claude проекта) и в самом path, если это .claude или файл настроек."""
        if self.guarded is None:
            self.guarded = {}
            for directory in set(self.homes) | {os.path.join(self.project, '.claude')}:
                self.scan_settings(directory)
        if either(is_settings_file, path):
            self.scan_file(path)
        elif is_claude_dir(path):
            self.scan_settings(path)
        return [f for f in self.guarded if within(f, path)]

    def scan_settings(self, directory):
        try:
            names = os.listdir(directory)
        except OSError:
            return
        for name in names:
            if fnmatch.fnmatch(name.lower(), SETTINGS_NAME):
                self.scan_file(os.path.join(directory, name))

    def scan_file(self, path):
        path = literal_path(path)
        if path not in self.guarded and os.path.isfile(path):
            keys = plugin_keys(self.disk(path))
            if keys:
                self.guarded[path] = keys

    def remove(self, word, cwd, in_claude, find_filtered=False):
        """Удаление или перенос word (rm, mv источник, truncate, find -delete, rsync --delete):
        ~/.claude, $CLAUDE_CONFIG_DIR и их предки, каталог плагинов, .claude проекта, настройки
        с включённым review-kit; маска или подстановка внутри них."""
        absolute = resolve_in(word, cwd)
        if absolute is None:
            if is_claude_dir(word) or (in_claude and is_relative(word) and mask_hits(word, True, True)):
                self.verdicts.append(('deny', 'dir' if is_claude_dir(word) else 'mask'))
            else:
                self.unknown_removal(word, cwd)
            return
        if GLOB.search(absolute):
            self.masked_removal(absolute, find_filtered)
            return
        self.removal(literal_path(absolute), find_filtered)

    def removal(self, path, find_filtered=False):
        if any(within(home, path) for home in self.homes):
            self.verdicts.append(('deny', 'remove'))
            return
        area = removes_plugins(path, self.plugin_dirs)
        if area:
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
            return
        if find_filtered:
            return  # find -name … -delete в проекте: удаляет только совпавшее
        if is_claude_dir(path) and self.protected(path):
            self.verdicts.append(('deny', 'dir'))
        elif self.guarded_settings(path):
            self.verdicts.append(('deny', 'remove'))

    def masked_removal(self, pattern, find_filtered):
        """rm -rf ~/.claude/*, cd ~/.claude && rm -rf *, rm ~/.*: маска внутри защищённого каталога
        или маска, которая может совпасть с ним; совпавшие сейчас файлы — как обычное удаление."""
        parent, name = os.path.dirname(pattern), os.path.basename(pattern)
        real_parent = os.path.realpath(parent) if not GLOB.search(parent) else parent
        for home in self.homes:
            if within(real_parent, home) or (within(home, real_parent) and home != real_parent and fnmatch.fnmatch(
                    os.path.relpath(home, real_parent).split(os.sep)[0].lower(), name.lower())):
                self.verdicts.append(('deny', 'remove'))
                return
        if any(within(real_parent, d) for d in self.plugin_dirs):
            # Маска в каталоге плагинов может совпасть с чем угодно в нём: как удаление её каталога.
            area = removes_plugins(real_parent, self.plugin_dirs)
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
            return
        if is_claude_dir(real_parent) and self.protected(real_parent) and mask_hits(pattern, False, False):
            self.verdicts.append(('deny', 'mask'))
            return
        matches = glob.glob(pattern)
        for match in matches[:MAX_EXPAND]:
            self.removal(literal_path(match), find_filtered)

    def unknown_removal(self, word, cwd):
        """Путь с подстановкой: известна часть до неё. Внутри ~/.claude, каталога плагинов или
        .claude — отказ; в предке ~/.claude ($HOME/$X) — спросить."""
        known = re.split(r'[$`' + MARK + ']', expand_known(word, cwd) or word, maxsplit=1)[0]
        prefix = resolve_in(os.path.dirname(known) if not known.endswith('/') else known, cwd) if known else None
        if not prefix:
            return
        prefix = os.path.realpath(prefix)
        if any(within(prefix, home) for home in self.homes) or any(within(prefix, d) for d in self.plugin_dirs) \
                or (inside_claude_dir(prefix) and self.protected(prefix)):
            self.verdicts.append(('deny', 'remove'))
        elif any(within(home, prefix) for home in self.homes):
            self.verdicts.append(('ask', 'remove-unseen'))

    def find(self, args, cwd, in_claude):
        """find с -delete или -exec, который не только читает: стартовый путь — как при удалении.
        В проекте find с -name/-path удаляет только совпавшее: отказ, если фильтр называет
        .claude, настройки или плагины."""
        starts, expression = find_parts(args)
        execs = find_exec(expression)
        if '-delete' not in expression and all(reads_only(inner) for inner in execs):
            return
        named = any(a in FIND_FILTERS for a in expression)
        mentions = any(re.search(r'claude|settings|plugin|review-kit|' + re.escape(CONFIG_NAME), a, re.I)
                       for a in expression)
        for start in starts or ['.']:
            self.remove(start, cwd, in_claude, find_filtered=named and not mentions)

    # Копии, распаковка, git

    def copy(self, name, args, cwd, in_claude):
        options, _, _ = command_options(name, [name] + args)
        names = {option for option, _ in options}
        sources, target, _, into_dir = copy_parts(name, [name] + args)
        remote = bool(target and REMOTE_TARGET.match(target))
        if name == 'rsync':
            if any(n.startswith('--del') for n in names) and target and not remote:
                self.remove(target, cwd, in_claude)  # rsync --delete: лишнее в цели удаляется
            if '--remove-source-files' in names:
                for source in sources:
                    self.remove(source, cwd, in_claude)
        if not target or remote:
            return
        if name == 'mv':
            for source in sources:
                self.remove(source, cwd, in_claude)  # mv .claude x: каталог .claude уходит целиком
        destination = resolve_in(target, cwd)
        into_dir = into_dir or target.endswith(('/', '/.', '/..')) or target in ('.', '..') \
            or bool(destination and os.path.isdir(destination))
        base = cwd
        if name == 'ln' and names & {'-s', '--symbolic'} and destination:
            base = destination if into_dir else os.path.dirname(destination)  # цель ссылки — от её каталога
        if not into_dir:
            self.write(target, cwd, in_claude, files_content(sources, base))
            return
        for source in sources:
            for entry, path in self.entries(name, source, base):
                if entry is None:
                    self.write(target, cwd, in_claude, Content('producer', source))
                    continue
                if entry.lower() == '.claude' and os.path.isdir(path):
                    # Копия каталога .claude: в цель попадают его файлы — судим по их именам.
                    for inner, inner_path in self.entries(name, path + '/.', cwd):
                        self.write(os.path.join(target, entry, inner) if inner else os.path.join(target, entry),
                                   cwd, in_claude, files_content([inner_path], cwd) if inner
                                   else Content('producer', source))
                    continue
                self.write(os.path.join(target, entry), cwd, in_claude, files_content([path], cwd))

    def entries(self, name, source, cwd):
        """(имя в каталоге цели, путь источника) для источника копии; имя None — имена не видны
        (подстановка, содержимое несуществующего каталога, слишком много): запись в сам каталог."""
        unknown = [(None, None)]
        absolute = resolve_in(source, cwd)
        if absolute is None:
            return unknown
        if source.endswith('/.') or (name == 'rsync' and source.endswith('/')):
            try:
                names = sorted(os.listdir(absolute))
            except OSError:
                return unknown
            if len(names) > MAX_EXPAND:
                return unknown
            return [(n, os.path.join(absolute, n)) for n in names]
        if GLOB.search(source):
            matches = glob.glob(absolute)
            if len(matches) > MAX_EXPAND:
                return unknown
            return [(os.path.basename(m), m) for m in matches]
        return [(os.path.basename(absolute.rstrip('/')), absolute)]

    def directory(self, word, cwd, in_claude):
        """Распаковка в каталог word: в .claude, в ~/.claude или в каталог плагинов — подмена."""
        absolute = resolve_in(word, cwd)
        area = plugin_area(literal_path(absolute), self.plugin_dirs) if absolute else self.plugin_text(word, in_claude)
        if area:
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
        elif (absolute and any(within(literal_path(absolute), home) for home in self.homes)) \
                or inside_claude_dir(absolute or word) or (absolute is None and in_claude and is_relative(word)):
            if self.protected(absolute or word):
                self.verdicts.append(('deny', 'dir'))

    def git(self, args, cwd, in_claude):
        """git checkout/restore/reset/stash/apply: каталог .claude целиком, маска, файл исключений — deny;
        настройки — ask (что окажется в файле, не видно); другие файлы и git restore --staged — проходят.
        git rm/mv — как удаление. В каталоге плагинов откат версии (checkout, reset…) — ask."""
        options, sub = git_subcommand(['git'] + args)
        if not sub:
            return
        directories = option_values(options, '-C')
        base = resolve_in(directories[-1], cwd) if directories else cwd
        if base and sub[0] in GIT_PLUGIN_CHANGERS and any(within(os.path.realpath(base), d) for d in self.plugin_dirs):
            self.verdicts.append(('ask', 'plugin-other'))
            return
        base_in_claude = in_claude if not directories else inside_claude_dir(directories[-1]) or (
            in_claude and is_relative(directories[-1]))
        flags = set(sub[1:])
        paths = [a for a in sub[1:] if not a.startswith('-')]
        if sub[0] in ('rm', 'mv'):
            if sub[0] == 'rm' and '--cached' in flags:
                return
            for word in paths[:-1] if sub[0] == 'mv' else paths:
                if base:
                    self.remove(word, base, base_in_claude)
            if sub[0] == 'mv' and len(paths) >= 2 and base:
                self.write(paths[-1], base, base_in_claude, files_content(paths[:-1], base))
            return
        if sub[0] not in GIT_RESTORERS:
            return
        if sub[0] == 'restore' and flags & {'--staged', '-S'} and not flags & {'--worktree', '-W'}:
            return  # только индекс: файлы в рабочем каталоге не меняются
        if not paths:
            if base_in_claude:
                self.verdicts.append(('deny', 'dir'))
            return
        for word in paths:
            absolute = resolve_in(word, base) if base else None
            kind = self.claude_target(word, absolute, base_in_claude)
            if kind == 'settings':
                self.verdicts.append(('ask', 'unseen'))
            elif kind:
                self.verdicts.append(('deny', kind))

    # Код интерпретатора

    def interpreter(self, args, stdin, cwd, in_claude):
        """python3 -c/node -e и python3 - <<EOF: код, который пишет, переносит или удаляет файл,
        по пути в нём — настройки, каталог плагинов, сам .claude."""
        code = ' '.join(args)
        visible = self.text(stdin, set()) if stdin and stdin.kind in ('text', 'files') else None
        if visible:
            code += '\n' + visible
        if not WRITE_HINT.search(code):
            return
        for match in PLUGINS_IN_CODE.finditer(code):
            directory = sorted(self.plugin_dirs)[0]
            path = os.path.normpath(directory + (match.group(1) or '').rstrip('/'))
            area = removes_plugins(path, self.plugin_dirs) or 'plugin'
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
        if CLAUDE_DIR_IN_CODE.search(code) and REMOVE_HINT.search(code):
            self.verdicts.append(('deny', 'remove'))
        for match in SETTINGS_IN_CODE.finditer(code):
            self.write(match.group(0), cwd, in_claude, Content('producer', code))

    def inplace(self, name, args, cwd, in_claude):
        files = [a for a in args if not a.startswith('-')]
        call = sed_script_and_files(args) if name == 'sed' else None
        commands = None
        if call:
            files = call.files
            commands = [sed_commands(s) for s in call.scripts]
            commands = None if any(c is None for c in commands) else [c for cs in commands for c in cs]
        for word in files:
            content = Content('sed', (call, commands)) if call else Content('producer', ' '.join([name] + args))
            self.write(word, cwd, in_claude, content)


def files_content(words, cwd):
    """Content из файлов: пути разрешаются от каталога, где выполняется команда."""
    return Content('files', [resolve_in(word, cwd) for word in words])


def strongest(verdicts):
    """Самое строгое решение и его вид: deny важнее ask; среди равных — первое."""
    for decision in ('deny', 'ask'):
        for verdict, kind in verdicts:
            if verdict == decision:
                return verdict, kind
    return None


# ---------- Write, Edit, MultiEdit ----------

def file_verdict(tool_name, tool_input, cwd):
    path = file_path_of(tool_input, cwd)
    if not path or tool_name not in FILE_TOOLS:
        return None
    if either(is_config_name, path):
        return 'deny', 'config'
    area = plugin_area(literal_path(path), plugin_dirs())
    if area:
        return ('deny' if area == 'plugin' else 'ask'), area
    if not either(is_settings_file, path):
        return None
    disk = read_budgeted(path, 'guard')
    protected = plugin_keys(disk)
    whole = (disk, text_of(tool_input.get('content'))) if tool_name == 'Write' \
        else applied_edit(tool_name, tool_input, path)
    pairs = [whole] if whole else list(edit_pairs(tool_name, tool_input, path))
    result = None
    for old, new in pairs:
        # Правку, которую не удалось применить к файлу, видно только кусками: пропажу true у
        # review-kit ищем в них по тексту.
        lost = protected if whole else {k for k in plugin_keys(old) - plugin_keys(new) if k in protected}
        change = settings_change(old, new, lost)
        if change == 'deny':
            return 'deny', 'switch'
        if change:
            result = 'ask', 'unclear'
    return result


# ---------- причины ----------

CONFIG_REASON = (
    '.claude/third-party-guard.json — файл исключений хуков third_party_guard и '
    'package_manager_guard (allow_hosts, ignore_paths, allow_vendored_paths): исключения вносит '
    'человек, а не агент. Не меняй этот файл ни этим, ни другим инструментом: если исключение нужно, '
    'скажи пользователю, какую строку добавить, — он внесёт её сам.'
)
BASH_CONFIG_HINT = (
    '\nС именем этого файла в команде проходит только чтение (cat, jq, grep, sed -n, git diff/log/show, '
    'git add/commit, gh pr/issue и т. п.) без записи в файл; если имя попало в текст другой команды, '
    'перефразируй.'
)
DIR_REASON = (
    'Команда может изменить каталог .claude целиком (переносит или удаляет его, копирует в него файлы, '
    'имена которых не видны, распаковывает в него, восстанавливает из git): в нём файл исключений хуков '
    'third_party_guard и package_manager_guard (исключения вносит человек, а не агент) и настройки Claude '
    'Code (выключать хуки решает человек). Отдельный файл в .claude, кроме third-party-guard.json и '
    'settings*.json, правь или копируй по имени.'
)
MASK_REASON = (
    'Команда может изменить файл в .claude, имя которого задано маской или подстановкой: так можно '
    'задеть файл исключений .claude/third-party-guard.json (исключения вносит человек, а не агент) или '
    'настройки settings*.json. Назови файл явно.'
)
SWITCH_REASON = (
    'Действие выключает хуки через настройки Claude Code (settings*.json): переключатель THIRD_PARTY_GUARD '
    'или PACKAGE_MANAGER_GUARD, "disableAllHooks": true, false у review-kit в enabledPlugins или '
    'пропажа true у review-kit, который включён сейчас (ключ или секция enabledPlugins удалены, файл '
    'затёрт или перестал быть JSON). Выключать хуки third_party_guard и package_manager_guard решает '
    'человек, а не агент. Не обходи это другим инструментом: если проверка мешает, объясни пользователю '
    'почему — он решит сам.'
)
SWITCH_ASK_REASON = (
    'Действие меняет disableAllHooks или review-kit в настройках Claude Code (settings*.json), а хук '
    'не понял, выключает ли это хуки: проверь вручную. Выключать хуки решает человек, а не агент.'
)
UNSEEN_REASON = (
    'Команда пишет в настройки Claude Code (settings*.json) содержимое, которое хук не видит (результат '
    'другой команды, файл из подстановки, git, скачанное): проверь, что оно не выключает хуки '
    '(THIRD_PARTY_GUARD, PACKAGE_MANAGER_GUARD, disableAllHooks, review-kit в enabledPlugins). Правку '
    'настроек через Write или Edit хук проверяет сам.'
)
MARKETPLACE_REASON = (
    'Команда удаляет каталог плагинов (claude plugin marketplace remove): вместе с ним снимаются его '
    'плагины, в том числе review-kit с хуками third_party_guard и package_manager_guard, если он стоит из '
    'этого каталога. Хук не знает, какие плагины в каталоге, поэтому удаление каталога решает человек: '
    'скажи пользователю, какую команду выполнить.'
)
PLUGIN_REASON = (
    'Действие выключает или удаляет плагин review-kit (claude plugin disable/uninstall/remove) или '
    'меняет его в каталоге плагинов Claude Code (~/.claude/plugins: cache/*/review-kit, каталог с ним в '
    'marketplaces, installed_plugins.json, known_marketplaces.json): так выключаются хуки '
    'third_party_guard и package_manager_guard. Это решает человек, а не агент: если проверка мешает, '
    'объясни пользователю почему — он решит сам.'
)
PLUGIN_ASK_REASON = (
    'Действие меняет каталог плагинов Claude Code (~/.claude/plugins, $CLAUDE_CONFIG_DIR/plugins) вне '
    'установленного review-kit или откатывает версию каталога плагинов (git checkout/reset): подтверди, '
    'что это нужно. Обновление каталога (git pull) проходит без вопроса.'
)
REMOVE_REASON = (
    'Команда удаляет или переносит ~/.claude ($CLAUDE_CONFIG_DIR), каталог над ним, файлы в нём по маске '
    'или подстановке, каталог плагинов или настройки Claude Code, где включён review-kit: так '
    'выключаются хуки third_party_guard и package_manager_guard и пропадает файл исключений '
    '(исключения вносит человек, а не агент). Это решает человек: если нужно, скажи пользователю, какую '
    'команду выполнить.'
)
REMOVE_ASK_REASON = (
    'Команда удаляет или переносит путь из подстановки в каталоге над ~/.claude ($HOME/$X): хук не видит, '
    'не окажется ли это ~/.claude с настройками и плагинами Claude Code. Проверь путь.'
)
REASONS = {'dir': DIR_REASON, 'mask': MASK_REASON, 'switch': SWITCH_REASON, 'unclear': SWITCH_ASK_REASON,
           'unseen': UNSEEN_REASON, 'plugin': PLUGIN_REASON, 'plugin-other': PLUGIN_ASK_REASON,
           'marketplace': MARKETPLACE_REASON, 'remove': REMOVE_REASON, 'remove-unseen': REMOVE_ASK_REASON}


def guard_claude(tool_name, tool_input, cwd, bash=None):
    """Файл исключений, каталог .claude, выключение хуков и плагина: (решение, причина) или None."""
    if tool_name == 'Bash':
        bash = bash or BashText(text_of(tool_input.get('command')))
        verdict = ClaudeGuard(bash, cwd).verdict()
    else:
        verdict = file_verdict(tool_name, tool_input, cwd)
    if not verdict:
        return None
    decision, kind = verdict
    if kind == 'config':
        if tool_name == 'Bash':
            return decision, 'Команда может изменить ' + CONFIG_REASON + BASH_CONFIG_HINT
        return decision, 'Действие меняет ' + CONFIG_REASON
    return decision, REASONS[kind]
