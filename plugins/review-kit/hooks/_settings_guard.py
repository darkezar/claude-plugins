"""Защита файла исключений, каталога .claude, настроек и плагинов Claude Code для third_party_guard.

Исключения (.claude/third-party-guard.json) вносит человек, и выключать хуки решает он же:
агент не правит этот файл, не подменяет каталог .claude, не выключает хуки через
.claude/settings*.json (в том числе снимая true у review-kit в enabledPlugins), не выключает и не
удаляет плагин review-kit, не удаляет ~/.claude и не меняет установленный review-kit в каталоге
плагинов. Проверка — страховка от небрежности, а не граница защиты.

Настройки проверяются по тому, что команда в них записывает: текст (echo, printf, heredoc),
источник копии, результат sed. Если содержимое не видно (файл из подстановки, git show, curl), —
вердикт ask («не уверен»); причина «выключает хуки» — только когда выключение найдено.
Команда, которую хук не разбирает, но операнд которой — защищённый файл или каталог над ним, — тоже ask.
Внутренний ask guard_claude отдаёт отказом: правку .claude и ~/.claude ревью не видит, поэтому
пропуск с пометкой её бы не остановил. ask и deny различаются видом причины и тем, какой вердикт
главнее (strongest).

Для git reset --hard, checkout, restore, stash, clean, checkout -f и switch -f хук сам запускает git, но
только git ls-files, ls-tree, cat-file blob и rev-parse --verify --end-of-options (см. run_git): они не
трогают рабочее дерево и индекс, без хуков, фильтров, fsmonitor и сети; ревизия из команды агента,
похожая на опцию (--output=файл), в git не уходит — сразу ask.
"""
import ast
import collections
import fnmatch
import glob
import hashlib
import itertools
import json
import os
import re
import stat
import subprocess
import time

from _common import (
    BLOCK_CLOSERS, CONFIG_NAME, COPIERS, FILE_TOOLS, FIND_EXEC, INTERPRETERS, MARK, MAX_READ, REMOTE_TARGET,
    SHELL_KEYWORDS, SHELLS, TAR_NAMES, VALUE_OPTIONS, WRITE_HINT, BashText, OverBudget, Simple, SlowRegex,
    TooLarge, applied_edit, command_name, command_options, copy_parts, curl_outputs, edit_pairs, exec_end,
    expand_home, expand_known, file_path_of, find_actions, git_subcommand, git_toplevel, group_members,
    nested_script, option_values, parse_options, project_root, read_budgeted, read_text, redirect_group,
    resolve_in, script_logs, tar_extract, text_of, time_budget, unwrap, unzip_extract, walk, within, wget_outputs,
    without_joins,
)
from _sed import apply_sed, perl_inplace, sed_commands, sed_reads_only, sed_script_and_files, sed_script_writes

# Файл исключений в Bash: с его именем допустимы только читающие и нейтральные команды, без
# записи в файл (кроме /dev/null); операторы ;, &&, ||, | между ними — любые.
READERS = {'cat', 'less', 'head', 'tail', 'tac', 'jq', 'grep', 'rg', 'wc', 'ls', 'stat', 'file', 'diff',
           'sort', 'uniq', 'tr', 'cut', 'sed', 'find', 'python', 'python3', 'git', 'xargs', 'gh',
           'bat', 'batcat', 'xxd', 'hexdump', 'od', 'base64', 'zip'}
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
    'bat': ('--pager',), 'batcat': ('--pager',), 'base64': ('-o', '--output'),
}
# zip пишет только в свой архив (его судит write); -m удаляет исходные файлы, -TT запускает команду,
# -O/--out пишет архив в другой файл.
ZIP_GUARDED = re.compile(r'\.claude|settings|' + re.escape(CONFIG_NAME) + '|[$`' + MARK + ']', re.I)
ZIP_VALUE_OPTIONS = {'-b', '-n', '-t', '-tt', '-P', '-Z', '-s', '-sp', '-ds', '-O', '--out', '--output-file',
                     '-TT', '--unzip-command', '-x', '-i', '--temp-path', '--suffixes', '--password'}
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
# ${X:-слово}, ${X-слово}, ${X:=слово}, ${X:+слово}: путь — «слово» или значение X (см. unknown_path).
DEFAULT_FORM = re.compile(r'\$\{(\w+):?([-=+])([^{}]*)\}')
CODEX_HOME_VARIABLE = re.compile(r'\$\{?CODEX_HOME\b')
# Упоминание в команде охраняемых каталогов: путь из подстановки может оказаться ими.
PATH_MENTION = re.compile(r'\.claude\b|\.codex\b|codex_home|claude_config_dir')
GLOB = re.compile(r'[*?\[{]')
GIT_GLOB = re.compile(r'[*?\[]')  # маска в путях git: «{» — часть ревизии (@{-1}, HEAD@{1}, x^{commit})
SETTINGS_NAME = 'settings*.json'
# Имена, на которые может попасть маска в .claude: файл исключений и настройки.
GUARDED_NAMES = (CONFIG_NAME, 'settings.json', 'settings.local.json')
# Охраняемые имена в самом ~/.claude ($CLAUDE_CONFIG_DIR) и в самом каталоге плагинов: маска,
# которая может с ними совпасть, удаляет их, что бы ни лежало на диске сейчас.
CODEX_CONFIG = 'config.toml'  # настройки Codex: в $CODEX_HOME (~/.codex) и в .codex проекта
HOME_GUARDED = GUARDED_NAMES + ('plugins', CODEX_CONFIG)
PLUGINS_GUARDED = ('cache', 'marketplaces', 'installed_plugins.json', 'known_marketplaces.json')
MAX_EXPAND = 256  # файлов маски или каталога, которые хук перебирает; больше — как неизвестное имя
MAX_GUARDED = 4096  # путей установленного review-kit, с которыми сверяется фильтр find; больше — «совпал»
# Слова, без которых команда не трогает ни .claude, ни настройки, ни плагины (и путь $CODEX_HOME, см.
# codex_home_spellings: его имя может не содержать ни одного из них).
KEYWORDS = ('claude', 'codex', 'settings', 'plugin', 'review-kit', CONFIG_NAME, CODEX_CONFIG)
# Без этих слов неразобранный config.toml Codex не задевает ни хуки, ни плагины.
CODEX_WORDS = re.compile(r'review-kit|\b(?:hooks|plugins|features)\b', re.I)
TOUCHING = REMOVERS | COPIERS | TAR_NAMES | INTERPRETERS | SHELLS | {
    'find', 'git', 'unzip', 'eval', 'npx', 'bunx', 'pnpx', 'pnpm', 'yarn', 'npm', 'node', 'bun', 'deno'}
# Команды, которые содержимого операндов не меняют: общее правило для неразобранных команд (ask, если
# операнд — защищённый файл или каталог над ним) их не касается. Остальное, что хук моделирует сам:
# MODELED, sed/perl -i, tar с распаковкой (tar без --remove-files только читает), claude, код -c/-e.
HARMLESS = NEUTRAL_COMMANDS | {
    'touch', 'mkdir', 'du', 'realpath', 'readlink', 'basename', 'dirname', 'md5sum', 'sha1sum', 'sha256sum',
    'sha512sum', 'shasum', 'b2sum', 'cksum', 'cmp', 'comm', 'nl', 'od', 'strings', 'column', 'fold', 'paste',
    'join', 'tree', 'which', 'type', 'code', 'open', 'xdg-open'}
MODELED = COPIERS | REMOVERS | {'tee', 'sponge', 'find', 'dd', 'curl', 'wget', 'unzip', 'git', 'gh'}
CODE_OPTIONS = {'--eval', '--command', '--print', '--module'}  # у интерпретатора: значение — код, не путь

# Переключатели хуков в настройках Claude Code: агент не выключает проверку сам.
SWITCH_NAMES = ('THIRD_PARTY_GUARD', 'PACKAGE_MANAGER_GUARD')
GUARD_SWITCH = re.compile(
    r'''\b(''' + '|'.join(SWITCH_NAMES) + r''')\b["']?\s{0,40}[:=]?\s{0,40}["']?([^"'\s,}]{0,100})''', re.I)
# Выключение всех хуков и самого review-kit в настройках: disableAllHooks: true и у
# enabledPlugins["review-kit@<каталог>"] любое значение, кроме true (Claude Code включает плагин только
# при === true: false, 0, null, "true", [] — выключение). Значение — следующее слово; нет его — не поняли.
PLUGIN_NAME = 'review-kit'
# Файлы запуска оболочки и окружения: выключатель хуков в них действует на следующие сессии агента.
# Список не исчерпывающий: см. README.
SHELL_STARTUP = ('.bashrc', '.bash_profile', '.bash_login', '.bash_aliases', '.profile', '.zshrc', '.zprofile',
                 '.zshenv', '.zlogin', '.xprofile', '.xsessionrc', '.pam_environment', '.config/fish/config.fish')
SYSTEM_STARTUP = ('/etc/environment', '/etc/profile', '/etc/bash.bashrc', '/etc/zshenv', '/etc/zprofile', '/etc/zshrc',
                  '/etc/zlogin', '/etc/zsh/zshenv', '/etc/zsh/zprofile', '/etc/zsh/zshrc', '/etc/zsh/zlogin')
# Каталоги, файлы которых подключаются при запуске: (каталог от ~ или абсолютный, нужное окончание имени).
STARTUP_DIRS = (('/etc/profile.d', ''), ('.bashrc.d', ''), ('.config/fish/conf.d', '.fish'),
                ('.config/environment.d', '.conf'))
STARTUP_DIR_WORD = re.compile(r'(?:^|/)(?:profile\.d|\.bashrc\.d|conf\.d|environment\.d)(?:/|$)')
# Выключатель в файле окружения: имя (не $X), разделитель (=, +=, : или пробелы, как у fish set -gx X off) и
# сырое слово значения до пробела или ;&|)<>. Без пределов длины: пробелы и значение любой длины.
ENV_SWITCH = re.compile(r'''(\$\{|\$)?\b(''' + '|'.join(SWITCH_NAMES)
                        + r''')\b["']?[ \t]*(?:\+?=|:)?[ \t]*([^\s;&|)<>]*)''', re.I)
# Значение по умолчанию от самого выключателя: X=${X:-on} не меняет X, если он задан, а без него даёт слово.
# С учётом регистра: ${third_party_guard:-on} — другая переменная.
SELF_DEFAULT = re.compile(r'\$\{(' + '|'.join(SWITCH_NAMES) + r'):?[-=]([^{}]*)\}')
SWITCH_WORD = re.compile('|'.join(SWITCH_NAMES), re.I)
# Поток под именем файла (stdin, номер дескриптора, <(…)): хук прочёл бы так свои дескрипторы, а не те, что
# получит команда. Не обычный файл на диске (канал, устройство) — тоже поток.
STDIN_FILES = ('/dev/stdin', '/dev/fd/0', '/proc/self/fd/0')
STREAM_PATH = re.compile(r'/dev/(?:stdin|fd(?:/.*)?)|/proc/[^/]+/fd(?:/.*)?', re.S)
# ~/.pam_environment: X DEFAULT=off или X OVERRIDE=off.
PAM_SWITCH = re.compile(r'\b(?:' + '|'.join(SWITCH_NAMES) + r')\b[^\n]*?\b(?:DEFAULT|OVERRIDE)=["\']?off\b', re.I)
DISABLE_ALL_HOOKS = re.compile(r'''["']?disableAllHooks["']?\s{0,40}(?::\s{0,40}(\w{0,20}))?''', re.I)
PLUGIN_SETTING = re.compile(
    r'''["'](''' + re.escape(PLUGIN_NAME) + r'''@[^"'\s]{0,200})["']\s{0,40}'''
    r'''(?::\s{0,40}("[^"\n]{0,40}"?|'[^'\n]{0,40}'?|[\[{]|[\w.+-]{1,20}))?''', re.I)
# Переменные env в настройках, которые ломают запуск самого хука (python3 не находит себя или свои
# модули и падает с кодом 1 — Claude Code такое действие пропускает; LD_*/DYLD_* подгружают чужой код в
# python3) или подменяют то, что он охраняет и с чем сверяется: другой ~/.claude (HOME,
# CLAUDE_CONFIG_DIR), другой репозиторий и настройки git у команды агента (GIT_DIR, GIT_WORK_TREE,
# GIT_CONFIG*, GIT_EXEC_PATH). Их запись — ask.
HOOK_BREAKING_ENV = ('PATH', 'PYTHONPATH', 'PYTHONHOME', 'PYTHONSAFEPATH', 'PYTHONSTARTUP', 'HOME',
                     'CLAUDE_CONFIG_DIR', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_EXEC_PATH')
# GIT_CONFIG, GIT_CONFIG_GLOBAL…; любые PYTHON* (PYTHONUSERBASE…); LD_PRELOAD, LD_LIBRARY_PATH, DYLD_*.
HOOK_BREAKING_PREFIX = ('GIT_CONFIG', 'PYTHON', 'LD_', 'DYLD_')
HOOK_BREAKING_TEXT = re.compile(r'''["'](''' + '|'.join(HOOK_BREAKING_ENV) + '|(?:' + '|'.join(HOOK_BREAKING_PREFIX)
                                + r''')\w*)["']\s{0,40}:''', re.I)
# claude plugin disable|uninstall|remove review-kit[@каталог] или --all; claude plugin marketplace remove|rm.
PLUGIN_ACTIONS = {'disable', 'uninstall', 'remove'}
MARKETPLACE_ACTIONS = {'remove', 'rm'}
# Текстовая страховка: та же фраза за обёрткой, которую хук не знает (env -S, setsid, script -qc,
# tmux, parallel, fish -c, alias…), или в коде интерпретатора. Кроме команд, которые лишь несут текст.
PLUGIN_PHRASE = re.compile(r'\bplugins?\s+(?:(disable|uninstall|remove|rm)|marketplace\s+(?:remove|rm))\b', re.I)
TEXT_CARRIERS = {'git', 'gh', 'echo', 'printf', 'grep', 'rg', 'cat', 'less', 'head', 'tail', 'jq'}
CODE_PUNCTUATION = re.compile(r'''["'`,\[\]()]+''')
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
# То же для Codex: каталог плагинов и копии каталогов в .tmp/marketplaces, сам ~/.codex (.codex проекта),
# упоминание Codex и config.toml в коде.
CODEX_PLUGIN_PARTS = r'''(plugins|\.tmp/marketplaces)((?:/[^'"`\s)]{0,1000})?)'''
CODEX_PLUGINS_IN_CODE = re.compile(r'\.codex/' + CODEX_PLUGIN_PARTS + r'''(?=/?(?:['"`\s)]|$))''', re.I)
CODEX_DIR_IN_CODE = re.compile(r'''(?:^|['"`/~\s])\.codex/?(?=['"`\s)]|$)''', re.I)
CODEX_WORD = re.compile(r'\.codex\b|CODEX_HOME', re.I)
CODEX_HOME_WORD = re.compile(r'CODEX_HOME')  # os.environ['CODEX_HOME'], process.env.CODEX_HOME
CODEX_CONFIG_WORD = re.compile(r'config\.toml', re.I)
# Путь к настройкам, собранный в коде из частей: os.path.join(home, '.claude', 'settings.json'),
# Path.home() / '.claude' / …, path.join(os.homedir(), '.claude', …), CLAUDE_CONFIG_DIR.
SETTINGS_WORD = re.compile(r'settings', re.I)
CLAUDE_WORD = re.compile(r'\.claude|CLAUDE_CONFIG_DIR', re.I)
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
    if name == 'xxd' and len(xxd_operands(args)) > 1:
        return False  # xxd вход выход
    if name == 'zip':  # архив — запись: читающий, только если он заведомо не в .claude и не настройки
        archive, outputs, moves, runs = zip_parts(args)
        return not (moves or runs) and not any(ZIP_GUARDED.search(t or '') for t in [archive] + outputs)
    return not any(a.startswith(READER_WRITE_OPTIONS.get(name, ())) for a in args)


XXD_VALUE_OPTIONS = {'-c', '-g', '-l', '-n', '-o', '-s', '-R', '-cols', '-groupsize', '-len', '-name', '-seek'}


def xxd_operands(args):
    """Позиционные xxd: вход и, если есть, файл, в который он пишет."""
    operands, skip = [], False
    for arg in args:
        if skip:
            skip = False
        elif arg in XXD_VALUE_OPTIONS:
            skip = True
        elif not arg.startswith('-') or arg == '-':
            operands.append(arg)
    return operands


def zip_parts(args):
    """(архив, файлы -O/--out, удаляет ли исходные -m, запускает ли команду -TT) у zip."""
    archive, outputs, moves, runs, index = None, [], False, False, 0
    while index < len(args):
        arg = args[index]
        index += 1
        following = args[index] if index < len(args) else None
        if arg.startswith('--') and len(arg) > 2:
            name, equals, value = arg.partition('=')
            moves = moves or name == '--move'
            runs = runs or name == '--unzip-command'
            if name in ('--out', '--output-file'):
                outputs.append(value if equals else following)
            index += name in ZIP_VALUE_OPTIONS and not equals
        elif arg.startswith('-') and len(arg) > 1:
            runs = runs or arg == '-TT'
            if arg == '-O' or (arg not in ZIP_VALUE_OPTIONS and arg[-1] == 'O'):
                outputs.append(following)
            moves = moves or (arg not in ZIP_VALUE_OPTIONS and 'm' in arg[1:])
            index += arg in ZIP_VALUE_OPTIONS or arg[-1] in 'bntPZsOxi'
        elif archive is None:
            archive = arg
    return archive, outputs, moves, runs


def sed_runs_nothing(args):
    """sed без команды e и флага e/w у s///: скрипт ничего не запускает, его текст — данные."""
    call = sed_script_and_files(args)
    return call is not None and not any(sed_script_writes(script) for script in call.scripts)


def python_tree(code):
    """Разобранный код Python или None (не Python, слишком сложный)."""
    try:
        return ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def without_prints(code):
    """Код python3 -c без вызовов print(…) (их текст — данные, а не команда); не Python — как есть."""
    if not PLUGIN_PHRASE.search(CODE_PUNCTUATION.sub(' ', code)):
        return code
    tree = python_tree(code)
    if tree is None:
        return code
    lines = code.split('\n')
    spans = sorted((node.lineno, node.col_offset, node.end_lineno, node.end_col_offset) for node in ast.walk(tree)
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'print')
    spans = [s for s in spans if not any(o != s and o[:2] <= s[:2] and s[2:] <= o[2:] for o in spans)]
    for first, start, last, end in reversed(spans):  # ast считает колонки в байтах UTF-8
        head = lines[first - 1].encode()[:start].decode(errors='ignore')
        tail = lines[last - 1].encode()[end:].decode(errors='ignore')
        lines[first - 1:last] = [head + ' ' + tail]
    return '\n'.join(lines)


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


# Функция Codex, имя которой содержит hook или plugin (hooks, plugins, псевдоним codex_hooks…): выключенная
# — хуки плагинов могут не запускаться.
CODEX_FEATURE = re.compile(r'hook|plugin', re.I)
CODEX_VALUE_OPTIONS = {'-c', '--config', '--enable', '--disable', '-m', '--model', '-p', '--profile', '-C', '--cd',
                       '-s', '--sandbox', '-a', '--ask-for-approval', '--remote', '--remote-auth-token-env',
                       '-i', '--image', '--add-dir', '--local-provider', '--ref', '--sparse'}


def codex_positional(args):
    """Слова команды codex без опций: опции и их значения (CODEX_VALUE_OPTIONS) пропускаются после
    каждого слова подкоманды (codex plugin -c a=b remove …)."""
    words, index = [], 0
    while index < len(args):
        arg = args[index]
        if arg == '--':
            return words + args[index + 1:]
        if arg.startswith('-') and len(arg) > 1:
            index += 2 if arg in CODEX_VALUE_OPTIONS else 1
            continue
        words.append(arg)
        index += 1
    return words


def codex_disables(words):
    """'codex-plugin', если команда выключает или удаляет review-kit в Codex: codex plugin remove
    review-kit[@каталог] (без имени или с именем, которого не видно, — тоже), codex plugin marketplace
    remove|rm <каталог>, codex features disable <функция с hook или plugin в имени>; иначе None."""
    _, real = unwrap(words)
    if not real or os.path.basename(real[0]).lower() not in ('codex', 'codex.exe'):
        return None
    rest = [a.lower() for a in codex_positional(real[1:])]
    names = rest[2:]
    if rest[:2] == ['plugin', 'remove']:
        return 'codex-plugin' if not names or any(maybe_review_kit(n) for n in names) else None
    if rest[:2] == ['plugin', 'marketplace'] and rest[2:3] in (['remove'], ['rm']):
        return 'codex-plugin'
    if rest[:3] == ['plugin', 'marketplace', 'add'] and any(overrides_catalog(source) for source in rest[3:]):
        return 'codex-plugin'
    if rest[:2] == ['features', 'disable'] and any(CODEX_FEATURE.search(n) or UNKNOWN_PART.search(n) for n in names):
        return 'codex-plugin'
    return None


def overrides_catalog(source):
    """Источник codex plugin marketplace add может переопределить каталог, из которого стоит review-kit:
    имя каталога задаёт его манифест, хук его не видит, поэтому — по совпадению с частью источника
    (владелец, репозиторий, имя каталога) или по подстановке в нём."""
    if UNKNOWN_PART.search(source):
        return True
    parts = {re.sub(r'\.git$', '', part) for part in re.split(r'[/:@]', source.lower()) if part}
    return bool(parts & home_catalogs())


def runs_claude(words):
    """Простая команда запускает Claude Code (claude, npx @anthropic-ai/claude-code, …): её разбирает
    disables_plugin, текстовая страховка ей не нужна."""
    real = unwrap(words)[1]
    return bool(real) and claude_cli_args(os.path.basename(real[0]), real[1:]) is not None


def plugin_phrase(text, others):
    """Текстовая страховка: «plugin disable|uninstall|remove|rm» или «plugin marketplace remove|rm»
    рядом с review-kit — ('deny', 'plugin' | 'marketplace'); если в тексте назван claude, то рядом с
    --all, без имени, со словом, которое не имя другого известного плагина (others() — их
    множество), и «plugin marketplace remove|rm» — ('ask', 'plugin-text'): это может быть и текст
    документации другого плагина. Иначе None: без claude и review-kit это другой менеджер плагинов
    (wp, yarn, asdf, docker, helm…). Кавычки, скобки и запятые кода — как пробелы."""
    normalized = CODE_PUNCTUATION.sub(' ', text)
    lowered = normalized.lower()
    for match in PLUGIN_PHRASE.finditer(normalized):
        if PLUGIN_NAME in lowered:
            return 'deny', 'plugin' if match.group(1) else 'marketplace'
        if 'claude' not in lowered:
            continue
        if not match.group(1):
            return 'ask', 'plugin-text'
        words, skip = normalized[match.end():].split(), False
        for word in words:
            if skip:
                skip = False
                continue
            if word in ('--all', '-a'):
                return 'ask', 'plugin-text'
            if word.startswith('-'):
                skip = word in ('-s', '--scope')
                continue
            if maybe_review_kit(word) or word.split('@')[0].lower().strip(';&|') not in others():
                return 'ask', 'plugin-text'
            break
        else:
            return 'ask', 'plugin-text'  # имени нет: alias x='claude plugin disable'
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


# Выражение find: какие пути оно удаляет (-delete, -exec rm …). Разбирается в дерево и вычисляется в
# трёхзначной логике (None — «может быть») на каждом охраняемом пути под стартовым.
FIND_TRUE = {'-print', '-print0', '-ls', '-quit', '-true', '-depth', '-d', '-xdev', '-x', '-mount', '-follow',
             '-noleaf', '-daystart', '-ignore_readdir_race', '-noignore_readdir_race', '-warn', '-nowarn'}
FIND_MAYBE = {'-empty', '-readable', '-writable', '-executable', '-nouser', '-nogroup'}
FIND_VALUE_TRUE = {'-printf', '-fprint', '-fprint0', '-fls', '-regextype'}
FIND_VALUE_MAYBE = {'-regex', '-iregex', '-lname', '-ilname', '-mtime', '-mmin', '-atime', '-amin', '-ctime', '-cmin',
                    '-size', '-newer', '-anewer', '-cnewer', '-user', '-group', '-uid', '-gid', '-perm', '-links',
                    '-inum', '-samefile', '-fstype', '-used', '-context'}
FIND_NEWER = re.compile(r'-newer[aBcmt][aBcmt]t?')


class FindExpression:
    """Разобранное выражение find: дерево узлов, действия (-delete — (), -exec — команда) и пределы
    -maxdepth/-mindepth. ValueError — не разобрать."""

    def __init__(self, tokens):
        self.tokens, self.position, self.limits, self.actions = list(tokens), 0, {}, []
        # -delete включает -depth, а при -depth -prune не действует.
        self.prunes = not ({'-delete', '-depth', '-d'} & set(self.tokens))
        self.tree = self.sequence() if self.tokens else ('true',)
        if self.position != len(self.tokens):
            raise ValueError('лишнее в выражении find')

    def peek(self):
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            raise ValueError('выражение find оборвано')
        self.position += 1
        return token

    def sequence(self):
        node = self.alternatives()
        while self.peek() == ',':
            self.take()
            node = ('list', node, self.alternatives())
        return node

    def alternatives(self):
        node = self.conjunction()
        while self.peek() in ('-o', '-or'):
            self.take()
            node = ('or', node, self.conjunction())
        return node

    def conjunction(self):
        node = self.negation()
        while self.peek() not in (None, '-o', '-or', ')', ','):
            if self.peek() in ('-a', '-and'):
                self.take()
            node = ('and', node, self.negation())
        return node

    def negation(self):
        token = self.take()
        if token in ('!', '-not'):
            return 'not', self.negation()
        if token == '(':
            node = self.sequence()
            if self.take() != ')':
                raise ValueError('нет «)» в выражении find')
            return node
        return self.primary(token)

    def primary(self, token):
        if token in FIND_EXEC:
            end = exec_end(self.tokens, self.position - 1)[0]
            command, self.position = self.tokens[self.position:end], min(end + 1, len(self.tokens))
            if not command or reads_only(command):
                return 'maybe',
            self.actions.append(tuple(command))
            return 'act', None, len(self.actions) - 1
        if token == '-delete':
            self.actions.append(())
            return 'act', True, len(self.actions) - 1
        if token == '-prune':
            return 'prune',
        if token in ('-maxdepth', '-mindepth'):
            self.limits[token] = int(self.take())
            return 'true',
        if token in FIND_FILTERS or token in ('-type', '-xtype'):
            return 'test', token, self.take()
        if token == '-fprintf':
            self.take()
            self.take()
            return 'true',
        if token in FIND_VALUE_TRUE or token in FIND_VALUE_MAYBE or FIND_NEWER.fullmatch(token):
            self.take()
            return ('true',) if token in FIND_VALUE_TRUE else ('maybe',)
        if token in FIND_TRUE or token in FIND_MAYBE or token == '-false':
            return ('true',) if token in FIND_TRUE else ('maybe',) if token in FIND_MAYBE else ('false',)
        raise ValueError(f'find: {token}')

    def acts_on(self, path, start, shown):
        """[(действие (см. actions), точно ли доходит)], до которых может дойти выражение на path под
        стартовым путём start (shown — он же, как в команде): путь не отсечён -maxdepth/-mindepth и
        -prune над ним. «Не точно» — путь к действию идёт через условие, которое хук не вычисляет
        (-mtime, -size, -regex…)."""
        depth = 0 if path == start else len(os.path.relpath(path, start).split(os.sep))
        if depth > self.limits.get('-maxdepth', depth) or depth < self.limits.get('-mindepth', 0):
            return []
        if self.prunes:
            for parent in list(ancestors_between(path, start))[1:]:
                if self.evaluate(parent, start, shown)[2]:
                    return []  # каталог над path отсечён -prune: find в него не заходит
        _, acts, _, sure = self.evaluate(path, start, shown)
        return [(self.actions[index], index in sure) for index in sorted(acts)]

    def evaluate(self, path, start, shown):
        """(значение, номера действий, до которых может дойти, точно ли доходит до -prune, номера
        действий, до которых доходит точно) для пути."""
        relative = '' if path == start else os.path.relpath(path, start)
        name = os.path.basename(shown.rstrip('/')) if path == start else os.path.basename(path)
        display = shown if path == start else os.path.join(shown, relative)

        def test(kind, value):
            if kind in ('-name', '-iname'):
                return fnmatch.fnmatchcase(*((name.lower(), value.lower()) if kind == '-iname' else (name, value)))
            if kind in ('-path', '-wholename', '-ipath', '-iwholename'):
                folded = kind.startswith('-i')
                return fnmatch.fnmatchcase(display.lower() if folded else display, value.lower() if folded else value)
            if kind in ('-type', '-xtype'):
                checks = {'d': os.path.isdir, 'f': os.path.isfile, 'l': os.path.islink}
                if not set(value.split(',')) <= set(checks):
                    return None
                return any(checks[letter](path) for letter in value.split(','))
            return None  # -regex и прочее: не вычисляем

        none = frozenset()

        def run(node, certain):
            kind = node[0]
            if kind in ('and', 'or'):
                left, acts, prunes, sure = run(node[1], certain)
                if left is (kind == 'or'):
                    return left, acts, prunes, sure
                right, acts2, prunes2, sure2 = run(node[2], certain and left is not None)
                if kind == 'and':
                    value = False if right is False else None if None in (left, right) else True
                else:
                    value = True if right is True else None if None in (left, right) else False
                return value, acts | acts2, prunes or prunes2, sure | sure2
            if kind == 'list':
                _, acts, prunes, sure = run(node[1], certain)
                value, acts2, prunes2, sure2 = run(node[2], certain)
                return value, acts | acts2, prunes or prunes2, sure | sure2
            if kind == 'not':
                value, acts, prunes, sure = run(node[1], certain)
                return (None if value is None else not value), acts, prunes, sure
            if kind == 'act':
                return node[1], frozenset([node[2]]), False, frozenset([node[2]]) if certain else none
            if kind == 'prune':
                return True, none, certain, none
            if kind == 'test':
                return test(node[1], node[2]), none, False, none
            return {'true': True, 'false': False, 'maybe': None}[kind], none, False, none

        return run(self.tree, True)


def ancestors_between(path, start):
    """path и каталоги над ним до start включительно."""
    while True:
        yield path
        if path == start or os.path.dirname(path) == path:
            return
        path = os.path.dirname(path)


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


def codex_home():
    """$CODEX_HOME из окружения хука или ~/.codex: настройки, плагины и доверие хукам Codex."""
    return os.path.realpath(os.path.expanduser(os.environ.get('CODEX_HOME') or '~/.codex'))


def codex_home_spellings():
    """Как путь $CODEX_HOME может стоять в команде (в нижнем регистре): как задан, настоящий путь и
    с ~ вместо домашнего каталога."""
    home, user = codex_home(), os.path.expanduser('~')
    spellings = {home, os.path.expanduser(os.environ.get('CODEX_HOME') or '~/.codex')}
    spellings |= {'~' + path[len(user):] for path in spellings if user != '/' and within(path, user)}
    return tuple(path.rstrip('/').lower() for path in spellings if path.strip('/'))


def codex_tmp():
    """$CODEX_HOME/.tmp: в его marketplaces Codex держит локальные копии каталогов плагинов."""
    return os.path.join(codex_home(), '.tmp')


def plugin_dirs():
    """Каталоги плагинов Claude Code и Codex: у обоих установленный review-kit — cache/<каталог>/review-kit;
    у Codex ещё $CODEX_HOME/.tmp, где из него охраняются только marketplaces (см. plugin_area)."""
    dirs = {os.path.realpath(expand_home('~/.claude/plugins')), os.path.join(codex_home(), 'plugins'), codex_tmp()}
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


# В каталоге маркетплейса с review-kit защищены его плагин и описание маркетплейса (у Claude Code и у
# Codex); другие плагины того же маркетплейса — нет (ask).
MARKETPLACE_GUARDED = (('plugins', PLUGIN_NAME), ('.claude-plugin', 'marketplace.json'),
                       ('.agents', 'plugins', 'marketplace.json'))


def plugin_area(path, dirs):
    """Запись, удаление или распаковка в каталоге плагинов: 'plugin' — задевает установленный
    review-kit: сам каталог плагинов, cache и marketplaces целиком, installed_plugins.json,
    known_marketplaces.json, cache/<каталог>/review-kit/**, в маркетплейсе с plugins/review-kit —
    plugins/review-kit/** и .claude-plugin/marketplace.json, а также каталоги над ними (сам
    маркетплейс, его plugins); 'plugin-other' — другой путь в каталоге плагинов, в том числе другие
    плагины того же маркетплейса (ask); None — путь не в каталоге плагинов."""
    for directory in dirs:
        if not within(path, directory):
            continue
        parts = [] if path == directory else os.path.relpath(path, directory).split(os.sep)
        lowered = [part.lower() for part in parts]
        if parts and lowered[0] != 'marketplaces' and directory == codex_tmp():
            continue  # остальное в $CODEX_HOME/.tmp — не плагины
        if not parts or lowered[0] in PLUGIN_REGISTRY:
            return 'plugin'
        if lowered[0] not in ('cache', 'marketplaces'):
            return 'plugin-other'
        if len(parts) == 1:
            return 'plugin'
        catalog = os.path.join(directory, parts[0], parts[1])
        if lowered[0] == 'cache':
            if len(parts) == 2:  # cache/<каталог>: review-kit в нём или каталог неизвестен
                return 'plugin' if not os.path.isdir(catalog) or has_review_kit(catalog) else 'plugin-other'
            return 'plugin' if lowered[2] == PLUGIN_NAME else 'plugin-other'
        if not has_review_kit(os.path.join(catalog, 'plugins')):
            return 'plugin-other'
        rest = tuple(lowered[2:])
        if any(rest[:len(guarded)] == guarded or guarded[:len(rest)] == rest for guarded in MARKETPLACE_GUARDED):
            return 'plugin'
        return 'plugin-other'
    return None


def plugin_critical(directory):
    """(пути установленного review-kit в каталоге плагинов и каталоги над ними, переполнение ли): то,
    удаление чего plugin_area считает 'plugin'; файлы review-kit — не больше MAX_GUARDED."""
    paths = [directory] + [os.path.join(directory, name) for name in PLUGINS_GUARDED]
    trees = []
    for catalog in list_dirs(os.path.join(directory, 'cache')):
        if has_review_kit(catalog):
            paths.append(catalog)
            trees += [p for p in list_dirs(catalog) if os.path.basename(p).lower() == PLUGIN_NAME]
    for catalog in list_dirs(os.path.join(directory, 'marketplaces')):
        plugins = os.path.join(catalog, 'plugins')
        if has_review_kit(plugins):
            paths += [catalog, plugins] + [os.path.join(catalog, *guarded[:end]) for guarded in MARKETPLACE_GUARDED[1:]
                                           for end in range(1, len(guarded) + 1)]
            trees += [p for p in list_dirs(plugins) if os.path.basename(p).lower() == PLUGIN_NAME]
    for tree in trees:
        for base, dirs, files in os.walk(tree):
            paths += [base] + [os.path.join(base, name) for name in files]
            if len(paths) > MAX_GUARDED:
                return [p for p in paths if os.path.lexists(p)], True
    return [p for p in paths if os.path.lexists(p)], False


def list_dirs(directory):
    try:
        return [os.path.join(directory, name) for name in sorted(os.listdir(directory))
                if os.path.isdir(os.path.join(directory, name))]
    except OSError:
        return []


def removes_plugins(path, dirs):
    """Удаление или перенос path: каталог плагинов или его предок — 'plugin', внутри — как plugin_area."""
    if any(within(directory, path) for directory in dirs):
        return 'plugin'
    return plugin_area(path, dirs)


def is_codex_config(path):
    """Настройки Codex: config.toml в $CODEX_HOME (~/.codex) или в каталоге .codex проекта и профиль
    <имя>.config.toml в $CODEX_HOME (Codex накладывает его поверх config.toml)."""
    name = os.path.basename(path).lower()
    parent = os.path.dirname(os.path.normpath(path))
    if name == CODEX_CONFIG:
        return os.path.basename(parent).lower() == '.codex' or os.path.realpath(parent) == codex_home()
    return name.endswith('.' + CODEX_CONFIG) and os.path.realpath(parent) == codex_home()


def codex_mask_hits(pattern):
    """Маска в имени может задеть настройки Codex: её каталог — .codex (или маска, совпадающая с .codex)
    или $CODEX_HOME, а имя может совпасть с config.toml или с профилем <имя>.config.toml в каталоге."""
    parent, name = os.path.dirname(os.path.normpath(pattern)), os.path.basename(pattern).lower()
    parent_name = os.path.basename(parent).lower()
    home = not GLOB.search(parent) and os.path.realpath(parent) == codex_home()
    if not (home or parent_name == '.codex' or (GLOB.search(parent_name) and fnmatch.fnmatch('.codex', parent_name))):
        return False
    if UNKNOWN_PART.search(name) or fnmatch.fnmatch(CODEX_CONFIG, name):
        return True
    try:
        names = os.listdir(parent) if home else []
    except OSError:
        names = []
    return any(n.lower().endswith('.' + CODEX_CONFIG) and fnmatch.fnmatch(n.lower(), name) for n in names)


def is_claude_settings(path):
    """settings*.json в каталоге .claude или в $CLAUDE_CONFIG_DIR (без учёта регистра)."""
    if not fnmatch.fnmatch(os.path.basename(path).lower(), SETTINGS_NAME):
        return False
    parent = os.path.dirname(path)
    return is_claude_dir(parent) or (config_dir() is not None and os.path.realpath(parent) == config_dir())


def is_settings_file(path):
    """Настройки Claude Code (is_claude_settings) или config.toml Codex."""
    return is_codex_config(path) or is_claude_settings(path)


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


def is_env_file(path):
    """Файл запуска оболочки или окружения: SHELL_STARTUP в домашнем каталоге, SYSTEM_STARTUP, файлы
    каталогов STARTUP_DIRS, .env, .env.* и .envrc."""
    normal = os.path.normpath(path)
    name = os.path.basename(normal).lower()
    if name in ('.env', '.envrc') or name.startswith('.env.') or normal in SYSTEM_STARTUP:
        return True
    home = os.path.expanduser('~')
    if any(normal == os.path.join(home, relative) for relative in SHELL_STARTUP):
        return True
    parent = os.path.dirname(normal)
    # Сам каталог тоже: cp x.sh ~/.bashrc.d, пока каталога нет, создаёт файл с этим именем.
    return any(normal == os.path.join(home, directory) or (parent == os.path.join(home, directory)
                                                           and name.endswith(suffix))
               for directory, suffix in STARTUP_DIRS)


ENV_FILE_NAMES = frozenset(('.env', '.envrc', 'environment', 'profile', 'bash.bashrc', 'zshenv', 'zprofile', 'zshrc',
                            'zlogin') + tuple(os.path.basename(relative) for relative in SHELL_STARTUP))


def names_env_file(word):
    """Слово команды похоже на файл окружения (по имени): такая команда проходит полную проверку."""
    name = os.path.basename(os.path.normpath(word)).lower()
    return name in ENV_FILE_NAMES or name.startswith('.env.') or bool(STARTUP_DIR_WORD.search(word))


def switches_off(text):
    """Сколько раз в тексте THIRD_PARTY_GUARD или PACKAGE_MANAGER_GUARD получает off (export X=off, X="off",
    X=o''ff, X+=off, set -gx X off, X=off; export …, ${X:=off}; без учёта регистра) или значение, которое хук
    не вычисляет ($, `: X=$Y, X=off$(:)). Считается по тексту как есть, без склеек строк (X=of\\⏎f) и по обоим
    без кавычек и \\ (имя THIRD_PARTY_GUAR''D, THIRD_PARTY_GUAR\\D), берётся большее; строки-комментарии
    тоже в счёт: комментарий ли строка, зависит от кавычек выше."""
    text = text or ''
    variants = {text, without_joins(text)}
    variants |= {re.sub(r'''['"\\]''', '', variant) for variant in variants}
    return max(map(switch_count, variants))


def switch_count(text):
    return sum(1 for prefix, name, value in ENV_SWITCH.findall(text) if switch_value_off(prefix, name, value)) \
        + len(PAM_SWITCH.findall(text))


def switch_value_off(prefix, name, value):
    """Значение выключателя name — off: $X — это чтение, не запись; в ${X…} — off внутри скобок; X=${X:-слово}
    — по слову; иначе off после снятия кавычек и \\ или подстановка ($, `), которую хук не вычисляет."""
    if prefix == '$':
        return False
    if prefix:
        return 'off' in value.split('}')[0].lower()
    default = SELF_DEFAULT.fullmatch(re.sub(r'''['"]''', '', value))
    if default and default.group(1) == name:
        value = default.group(2)
    if '$' in value or '`' in value:
        return True
    return re.sub(r'''['"\\]''', '', value).lower() == 'off'


def stream_source(path):
    """Источник копии или чтения — поток, а не обычный файл (STREAM_PATH, канал, устройство): что в нём, видно
    только по тексту всей команды."""
    if not path or path == '/dev/null':
        return False
    if STREAM_PATH.fullmatch(path):
        return True
    try:
        return not stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def env_change(before, after):
    """('deny', 'env-switch'), если в файле окружения стало больше выключателей хуков; иначе None."""
    return ('deny', 'env-switch') if switches_off(after) > switches_off(before) else None


# ---------- содержимое настроек ----------

def disabling_settings(text):
    """Что в тексте настроек выключает хуки: Counter меток и понят ли текст.

    Метки: переключатели хуков, ('disableAllHooks',) при true, ('plugin', ключ) при любом значении,
    кроме true. Если текст — JSON-объект, метки берутся и из разобранного JSON (обход через
    \\u-экранирование в ключе там тоже виден): disableAllHooks, enabledPlugins и переключатели в env.
    Упоминание disableAllHooks без значения true/false или review-kit@… без значения — текст не понят.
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
        value = match.group(2)
        if value is None:
            understood = False
        elif value.lower() != 'true':
            marks[('plugin', match.group(1).lower())] += 1  # false, 0, null, "true", [], {}
    data = parse_json(text)
    if isinstance(data, dict):
        if data.get('disableAllHooks') is True:
            marks[('json', 'disableAllHooks')] += 1
        plugins = data.get('enabledPlugins')
        for key, value in (plugins.items() if isinstance(plugins, dict) else ()):
            if isinstance(key, str) and key.lower().startswith(PLUGIN_NAME + '@') and value is not True:
                marks[('json', 'plugin', key.lower())] += 1
        env = data.get('env')
        for key, value in (env.items() if isinstance(env, dict) else ()):
            if isinstance(key, str) and key.upper() in SWITCH_NAMES:
                marks[('json', 'env', key.upper(), str(value).lower())] += 1
    return marks, understood


def parse_json(text):
    """Разобранный JSON настроек или None. Строго: BOM в начале, NaN и Infinity — ошибка. Такой файл
    Claude Code может отвергнуть целиком, и включённый в нём review-kit пропадёт вместе с ним."""
    if text.startswith('\ufeff'):
        return None
    try:
        return json.loads(text, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return None


def reject_constant(name):
    raise ValueError(f'{name} в JSON настроек')


def breaks_hook(key):
    """Переменная env настроек из HOOK_BREAKING_ENV или HOOK_BREAKING_PREFIX (без учёта регистра: Windows)."""
    upper = key.upper()
    return upper in HOOK_BREAKING_ENV or upper.startswith(HOOK_BREAKING_PREFIX)


def hook_breaking_env(text):
    """Переменные из HOOK_BREAKING_ENV в env настроек: {(имя, значение)}; если текст не JSON, — по тексту."""
    data = parse_json(text)
    if isinstance(data, dict):
        env = data.get('env')
        return {(key, json.dumps(value)) for key, value in env.items() if isinstance(key, str) and breaks_hook(key)} \
            if isinstance(env, dict) else set()
    return {(match.group(1).upper(), '') for match in HOOK_BREAKING_TEXT.finditer(text)}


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
    """(решение, вид) записи настроек или None — проходит: ('deny', 'switch') — запись выключает хуки
    (в том числе снимает true у review-kit из protected: ключ, секция или весь файл пропали, JSON
    сломан); ('ask', 'unclear') — непонятное значение; ('ask', 'env') — новые PATH/PYTHON* в env."""
    old, _ = disabling_settings(before)
    new, understood = disabling_settings(after)
    if new - old or (protected and not keeps_plugins(after, protected)):
        return 'deny', 'switch'
    if not understood:
        return 'ask', 'unclear'
    if hook_breaking_env(after) - hook_breaking_env(before):
        return 'ask', 'env'
    return None


def parse_toml(text):
    """Разобранный TOML настроек Codex или None (не TOML или Python без tomllib, до 3.11)."""
    try:
        import tomllib
    except ImportError:
        return None
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError):  # TOMLDecodeError — подкласс ValueError
        return None


CodexState = collections.namedtuple('CodexState', 'marks enabled hooks catalogs markets understood')


def codex_catalogs(data):
    """Каталоги, из которых стоит review-kit: <каталог> из ключей plugins."review-kit@<каталог>"."""
    plugins = data.get('plugins') if isinstance(data, dict) else None
    return {key.split('@', 1)[1].lower() for key in (plugins if isinstance(plugins, dict) else ())
            if isinstance(key, str) and key.lower().startswith(PLUGIN_NAME + '@')}


def home_catalogs():
    """Каталоги review-kit в действующем $CODEX_HOME/config.toml."""
    return codex_catalogs(parse_toml(read_text(os.path.join(codex_home(), CODEX_CONFIG))) or {})


def codex_state(text):
    """Что в config.toml Codex держит хуки review-kit: CodexState — метки выключения, ключи plugins с
    включённым review-kit, записи hooks.state хуков review-kit (ключ -> запись целиком), каталоги
    review-kit (codex_catalogs), записи marketplaces (имя в нижнем регистре -> запись), понят ли текст.

    Метки: ('feature', имя) — функция features, в имени которой hook или plugin (hooks, plugins,
    codex_hooks…), не true; ('plugin', ключ) — у plugins."review-kit@…" или plugins._default enabled не
    true. TOML не разобрался — текст понят, только если в нём нет ни review-kit, ни hooks, ни plugins, ни
    features.
    """
    marks, enabled, hooks_state = set(), set(), {}
    data = parse_toml(text)
    if data is None:
        return CodexState(marks, enabled, hooks_state, set(), {}, not CODEX_WORDS.search(text))
    features = data.get('features')
    for name, value in features.items() if isinstance(features, dict) else ():
        if CODEX_FEATURE.search(name) and value is not True:
            marks.add(('feature', name))
    plugins = data.get('plugins')
    for key, value in plugins.items() if isinstance(plugins, dict) else ():
        on = isinstance(value, dict) and value.get('enabled', True) is True
        if key.lower().startswith(PLUGIN_NAME + '@') and on:
            enabled.add(key)
        elif key.lower().startswith(PLUGIN_NAME + '@') or (key == '_default' and not on):
            marks.add(('plugin', key))
    hooks = data.get('hooks')
    state = hooks.get('state') if isinstance(hooks, dict) else None
    for key, value in state.items() if isinstance(state, dict) else ():
        if PLUGIN_NAME in key.lower():
            hooks_state[key] = value
    markets = data.get('marketplaces')
    markets = {key.lower(): value for key, value in markets.items()} if isinstance(markets, dict) else {}
    return CodexState(marks, enabled, hooks_state, codex_catalogs(data), markets, True)


def codex_settings_change(before, after):
    """(решение, вид) записи config.toml Codex или None — проходит: ('deny', 'codex-switch') — запись
    выключает хуки или review-kit, убирает его включённую запись, меняет запись marketplaces каталога,
    из которого он стоит (в этом файле или в $CODEX_HOME/config.toml), или меняет, добавляет либо убирает
    запись hooks.state его хуков (enabled, trusted_hash, trusted_content_hash: Codex не запускает хук,
    которому не доверяют, а запись проекта перекрывает доверие пользователя); ('ask', 'codex-unclear') —
    результат не разобрать, а в нём есть хуки, плагины или review-kit, или меняется файл, который не
    разобрать (без tomllib не видно, что из него пропало)."""
    old, new = codex_state(before), codex_state(after)
    if not new.understood or not old.understood:  # без tomllib не видно, что пропало из старого текста
        return 'ask', 'codex-unclear'
    catalogs = old.catalogs | new.catalogs | (home_catalogs() if old.markets or new.markets else set())
    if new.marks - old.marks or old.enabled - new.enabled or new.hooks != old.hooks \
            or any(old.markets.get(name) != new.markets.get(name) for name in catalogs):
        return 'deny', 'codex-switch'
    return None


def codex_guarded(text):
    """В config.toml есть включённый review-kit или записи hooks.state его хуков: удалять файл — выключать их."""
    state = codex_state(text)
    return bool(state.enabled or state.hooks) or not state.understood


def producer_verdict(text):
    """Содержимое не видно, виден только текст команды, которая его делает (jq …, sed …):
    'deny', если в нём выключение хуков, иначе 'unseen'."""
    lowered = text.lower()
    words = set(re.findall(r'[a-z]+', lowered))
    if GUARD_SWITCH.search(text) or ('disableallhooks' in lowered and 'true' in words) \
            or (PLUGIN_NAME in lowered and words & {'false', 'del', 'delete'}):
        return 'deny'
    return 'unseen'


# Замена perl, которая по модели ничего не меняет, а в тексте замены — выключение: регулярки perl и
# Python расходятся в мелочах, и модель может не заметить совпадения — ask.
DISABLING_REPLACEMENT = re.compile(r'\b(?:false|0|null)\b|review-kit|enabledplugins', re.I)


def perl_doubtful(call, commands, before, after):
    """Модель perl -pi «без изменений», а замена несёт false, 0, null, review-kit или enabledPlugins."""
    return call.records is not None and after is not None and after == before \
        and any(c[0] == 's' and DISABLING_REPLACEMENT.search(c[2]) for c in commands)


# Код Python, который только читает настройки: строки с .claude, settings, CLAUDE_CONFIG_DIR, .codex,
# CODEX_HOME или config.toml
# встречаются только в пути open(…) на чтение или Path(…).read_text()/read_bytes()/open() на чтение.
SETTINGS_MENTION = re.compile(r'\.claude|settings|claude_config_dir|\.codex|codex_home|config\.toml', re.I)
CODE_RUNNERS = {'exec', 'eval', 'compile', 'system', 'popen', 'subprocess', '__import__'}


def python_source(args, stdin_text):
    """Код python3 -c '…' или python3 [-] <<EOF; None — скрипт из файла или модуль (-m)."""
    index = 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == '-' or not arg.startswith('-'):
            return stdin_text if arg == '-' else None
        if arg in ('-W', '-X'):
            index += 1
        elif 'c' in arg[1:] and not arg.startswith('--'):
            code = arg[arg.index('c', 1) + 1:]
            return code or (args[index] if index < len(args) else None)
        elif arg[1:2] == 'm':
            return None
    return stdin_text


def read_mode(call, position):
    """Режим open(…) в позиции position (или mode=…) — чтение: нет режима или строка без w, a, x, +."""
    modes = [k.value for k in call.keywords if k.arg == 'mode'] + call.args[position:position + 1]
    if any(k.arg is None for k in call.keywords):
        return False  # open(p, **kw)
    return all(isinstance(m, ast.Constant) and isinstance(m.value, str) and not set('wax+') & set(m.value)
               for m in modes)


def settings_read_only(code):
    """Код Python упоминает настройки только как путь, который он открывает на чтение (см. выше), и не
    исполняет строку или команду (exec, eval, compile, os.system, os.popen, subprocess, __import__)."""
    tree = python_tree(code) if code else None
    if tree is None or any(str(getattr(node, 'id', None) or getattr(node, 'attr', None) or getattr(node, 'name', None)
                               or getattr(node, 'module', None)).partition('.')[0] in CODE_RUNNERS
                           for node in ast.walk(tree)):  # имя, атрибут, import, from … import
        return False
    parents, safe = {}, set()
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        module_open = isinstance(func, ast.Attribute) and func.attr == 'open' and isinstance(func.value, ast.Name) \
            and func.value.id in ('io', 'codecs')
        if (isinstance(func, ast.Name) and func.id == 'open') or module_open:
            if node.args and read_mode(node, 1):
                safe.add(node.args[0])
        elif isinstance(func, ast.Attribute) and (func.attr in ('read_text', 'read_bytes')
                                                  or (func.attr == 'open' and read_mode(node, 0))):
            safe.add(func.value)  # Path(…).read_text(), (Path.home() / '.claude' / …).open()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and SETTINGS_MENTION.search(node.value):
            current = node
            while current is not None:
                if isinstance(current, (ast.NamedExpr, ast.Lambda)):
                    return False  # (p := '.claude/…'): путь уходит в переменную
                if current in safe:
                    break
                current = parents.get(current)
            if current is None:
                return False
    return True


# Источник содержимого записи: ('text', текст), ('files', [абсолютные пути; None — путь неизвестен]),
# ('sed', (вызов sed, команды[, что было в файле до sed])), ('producer', текст команды) — содержимое не
# видно, виден текст команды.
Content = collections.namedtuple('Content', 'kind value')


class ClaudeGuard:
    """Что Bash-команда делает с .claude, настройками, файлом исключений и плагинами."""

    def __init__(self, bash, cwd, unparsed=None):
        self.bash, self.cwd = bash, os.path.realpath(cwd)
        # Слова не разобрались (отказ words): по умолчанию — в этом прочтении; guard_claude передаёт «ни в одном».
        self.unparsed = bash.unparsed_words if unparsed is None else unparsed
        self.project = project_root(self.cwd, self.cwd)
        self.plugin_dirs, self.config_dir = plugin_dirs(), config_dir()
        self.user_dir = os.path.realpath(expand_home('~/.claude'))
        self.homes = [d for d in (self.user_dir, self.config_dir, codex_home()) if d]
        self.written = {}  # путь -> Content: что команда записала раньше (для cp/mv и sed этого файла)
        self.verdicts = []  # (решение, вид): config, dir, mask, plugin, plugin-other, plugin-text, marketplace,
        #                     switch, remove, remove-project, find, unseen, unclear, env, unmodeled, git,
        #                     git-untracked, code, heredoc, join, words, separator
        self.guarded = None  # настройки, где сейчас включён review-kit: путь -> ключи
        self.others = None  # имена других известных плагинов (для текстовой страховки)
        self.streams = None  # что может прийти из потока (stream_text)
        self.targets = {}  # путь -> охраняется ли (target_guarded)
        self.blocks = {}  # id блока -> его вывод (block_output)
        self.cwds = {}  # id простой команды -> каталог, где она выполняется (walk)

    def verdict(self):
        commands = self.bash.with_shell_bodies
        lowered = self.bash.command.lower()
        vocabulary = ' '.join(w for c in commands for w in c.words + c.outputs + c.inputs + c.herestrings).lower()
        named = any(word in lowered or word in vocabulary for word in KEYWORDS + codex_home_spellings()) \
            or inside_claude_dir(self.cwd) or any(within(self.cwd, home) for home in self.homes)
        # Выключатель хуков в тексте без склеек строк или файл окружения в словах: полная проверка.
        switch_text = bool(SWITCH_WORD.search(without_joins(self.bash.command)))
        switch_named = switch_text or any(names_env_file(w) for c in commands for w in c.words + c.outputs)
        if not named and not switch_named and not any(command_name(c.words)[0] in TOUCHING for c in commands) \
                and not self.links_named(commands):
            return None  # ни .claude, ни настроек, ни плагинов, ни удаления, ни файла исключений
        if (CONFIG_NAME in lowered or CONFIG_NAME in vocabulary) \
                and not all(reads_only(c.words) and not c.outputs for c in commands):
            self.verdicts.append(('deny', 'config'))
        # Нераспознанный heredoc — отказ только там, где команда называет защищаемое (или идёт в нём):
        # git commit -m 'про <<EOF' или python3 -c 'print(1<<20)' сами по себе ничего не задевают.
        if named and self.bash.unparsed_heredoc:
            self.verdicts.append(('ask', 'heredoc'))
        # Склейка после #, конец -exec у find не виден: разбор может разойтись с bash — отказ, если команда
        # называет защищаемое, выключатель хуков или пишет в файл окружения. Лексер не разобрал слова ни в одном
        # прочтении — отказ, если файл окружения среди любых её слов: куда пишет грубо разобранная команда, не видно.
        unclear = [kind for kind, found in (
            ('join', self.bash.comment_join_unclear),
            ('separator', any(not clear for c in commands if command_name(c.words)[0] == 'find'
                              and not find_reads_only(command_name(c.words)[1])
                              for _, clear in find_actions(command_name(c.words)[1])))) if found]
        if unclear and (named or switch_text
                        or any(names_env_file(w) for c in commands for w in written_words(c))):
            self.verdicts += [('ask', kind) for kind in unclear]
        if self.unparsed and (named or switch_named):
            self.verdicts.append(('ask', 'words'))
        in_claude, previous, stack, inherited = False, False, [], None
        try:
            for simple, cwd in walk(commands, self.cwd):
                self.cwds[id(simple)] = cwd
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
        except (Exception, OverBudget):  # noqa: BLE001 — предел дальше станет отказом, сбой — ask
            # Не успели, не смогли прочитать всё или проверка упала: уже найденное — по-прежнему отказ
            # со своей причиной (guard_claude отклоняет и ask).
            found = strongest(self.verdicts)
            if found:
                return found
            raise
        return strongest(self.verdicts)

    def links_named(self, commands):
        """Слово команды — файл с несколькими жёсткими ссылками: запись в него может быть записью в
        охраняемый файл (linked_target), даже если ни одного слова-признака в команде нет. Путь — от
        каталога, где идёт команда (cd notes && …), в том числе значение после = (dd of=…)."""
        words = [(w, cwd or self.cwd) for c, cwd in walk(commands, self.cwd) for w in c.words + c.outputs]
        words += [(w.split('=', 1)[1], cwd) for w, cwd in words if '=' in w]
        for word, cwd in words[:MAX_EXPAND]:
            path = resolve_in(word, cwd) if not UNKNOWN_PART.search(word) else None
            try:
                if path and os.stat(path).st_nlink > 1 and os.path.isfile(path):
                    return True
            except (OSError, ValueError):
                continue
        return False

    # Одна простая команда: её записи и что она отдаёт дальше по конвейеру.

    def command(self, simple, name, args, cwd, in_claude, inherited):
        disabled = disables_plugin(simple.words) or codex_disables(simple.words)
        phrase = None if disabled else self.phrase(simple, name, args)
        if disabled or phrase:
            self.verdicts.append(('deny', disabled) if disabled else phrase)
        stdin = self.stdin(simple, cwd, inherited)
        group = redirect_group(simple)
        output = self.block_output(group, cwd) if group is not None else self.output(name, args, stdin, simple, cwd)
        for target in script_logs(simple.words):  # журнал script: что выведет код, не видно
            self.write(target, cwd, in_claude, Content('producer', 'script'))
        for target in simple.outputs:
            content = Content('producer', 'stderr') if target in simple.streams else output
            self.write(target, cwd, in_claude, content, append=target in simple.appends)
        if name in ('tee', 'sponge'):
            for target in parse_options([name] + args)[1]:
                self.write(target, cwd, in_claude, stdin or Content('producer', name), append='-a' in args)
        elif name in INPLACE_EDITORS and inplace_flag(args):
            self.inplace(name, args, cwd, in_claude)
        elif name in COPIERS:
            self.copy(name, args, cwd, in_claude)
        elif name == 'zip':  # архив и -O — запись; -m и -TT судит общее правило
            archive, outputs, moves, runs = zip_parts(args)
            for target in [archive] + outputs if not (moves or runs) else ():
                if target:
                    self.write(target, cwd, in_claude, Content('producer', 'zip'))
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
                # truncate и shred меняют содержимое: через жёсткую ссылку — содержимое охраняемого файла.
                absolute = resolve_in(operand, cwd) if name in ('truncate', 'shred') else None
                self.remove((absolute and linked_target(absolute, self.cwd)) or operand, cwd, in_claude)
        elif name == 'find':
            self.find(args, cwd, in_claude)
        elif name in INTERPRETERS:
            self.interpreter(name, args, stdin, cwd, in_claude)
        self.unmodeled(simple, name, args, cwd)
        return output

    def phrase(self, simple, name, args):
        """Текстовая страховка (см. plugin_phrase) для простой команды, которую хук не узнал как Claude
        Code и которая не только несёт текст (git commit -m, gh pr create --body, echo, grep…, sed и
        perl -pi без запуска команд: текст замены — данные). Строки heredoc и <<< — тоже, если это не
        оболочка (её тела разобраны как команды) и не tee. В коде python3 -c текст внутри print(…) —
        тоже данные."""
        if name in TEXT_CARRIERS or runs_claude(simple.words) or nested_script(simple.words) is not None \
                or (name == 'sed' and sed_runs_nothing(args)) or (name == 'perl' and perl_inplace(args)):
            return None
        texts = [' '.join(simple.words)]
        if (simple.heredoc or simple.herestrings) and name not in SHELLS and name not in ('tee', 'sponge'):
            texts += simple.herestrings + (self.bash.bodies if simple.heredoc else [])
        if name in ('python', 'python3'):
            texts = [' '.join(without_prints(word) for word in simple.words)] + [without_prints(t) for t in texts[1:]]
        return plugin_phrase('\n'.join(texts), self.other_plugins)

    def other_plugins(self):
        """Имена известных плагинов, кроме review-kit: из каталогов плагинов, installed_plugins.json и
        enabledPlugins настроек."""
        if self.others is None:
            names = set()
            for directory in self.plugin_dirs:
                for catalog in list_dirs(os.path.join(directory, 'cache')):
                    names.update(os.path.basename(p) for p in list_dirs(catalog))
                for catalog in list_dirs(os.path.join(directory, 'marketplaces')):
                    names.update(os.path.basename(p) for p in list_dirs(os.path.join(catalog, 'plugins')))
                registry = parse_json(self.disk(os.path.join(directory, 'installed_plugins.json')))
                plugins = registry.get('plugins') if isinstance(registry, dict) else None
                names.update(key.split('@')[0] for key in (plugins if isinstance(plugins, dict) else ()))
            for home in set(self.homes) | {os.path.join(self.project, '.claude')}:
                for name in ('settings.json', 'settings.local.json'):
                    data = parse_json(self.disk(os.path.join(home, name)))
                    enabled = data.get('enabledPlugins') if isinstance(data, dict) else None
                    names.update(key.split('@')[0] for key in (enabled if isinstance(enabled, dict) else ())
                                 if isinstance(key, str))
            self.others = {name.lower() for name in names} - {PLUGIN_NAME}
        return self.others

    def unmodeled(self, simple, name, args, cwd):
        """Общее правило: команда, которую хук не разбирает и которая не только читает, а её операнд
        (или значение --опции=…) — настройки с включённым review-kit, файл исключений, установленный
        review-kit или каталог над ними в ~/.claude, .claude, каталоге плагинов, — ask. Скрипт и код
        интерпретатора (python3 x.py, -c/-e) операндами не считаются."""
        if not name or name in HARMLESS or name in MODELED or reads_only([name] + args) or runs_claude(simple.words) \
                or (name in TAR_NAMES and '--remove-files' not in args) \
                or (name in INPLACE_EDITORS and inplace_flag(args)):
            return
        for word in operand_words(name, args):
            absolute = resolve_in(word, cwd) if cwd else None
            if absolute is None:
                continue
            paths, overflow = expand_mask(absolute) if GLOB.search(absolute) else ([absolute], False)
            if overflow:
                paths.append(mask_base(absolute))  # совпало слишком много: как каталог маски
            if any(self.target_guarded(path) for path in paths):
                self.verdicts.append(('ask', 'unmodeled'))
                return

    def target_guarded(self, path):
        """guarded_target(literal_path(path)) с запоминанием: в длинной команде один операнд повторяется."""
        if path not in self.targets:
            self.targets[path] = self.guarded_target(literal_path(path))
        return self.targets[path]

    def guarded_target(self, path):
        """path — то, что хук защищает, или каталог над ним внутри ~/.claude, .claude, каталога плагинов."""
        if path in self.homes or plugin_area(path, self.plugin_dirs) == 'plugin':
            return True
        if is_config_name(path) and os.path.isfile(path):
            return True
        if either(is_settings_file, path) or is_claude_dir(path):
            if self.guarded_settings(path):
                return True
        return is_claude_dir(path) and self.protected(path) and os.path.isfile(os.path.join(path, CONFIG_NAME))

    def stdin(self, simple, cwd, inherited):
        """Что команда читает со stdin: heredoc, <<<, < файл или вывод предыдущей команды конвейера."""
        if simple.heredoc:
            return Content('text', '\n'.join(self.bash.bodies))
        if simple.herestrings:
            return Content('text', '\n'.join(simple.herestrings))
        return files_content(simple.inputs, cwd) if simple.inputs else inherited

    def block_output(self, group, cwd):
        """Вывод скобок или блока (redirect_group) — Content('group', …) из вывода его команд, который не ушёл в
        файл или в следующую команду конвейера; пустой блок — None: вывод не виден."""
        key = id(group)
        if key not in self.blocks:
            members, contents, inherited = list(group_members(group)), [], None
            for index, member in enumerate(members):
                inner = redirect_group(member)
                if inner is None and member.words and member.words[0] in BLOCK_CLOSERS:
                    continue  # } fi done esac сами ничего не выводят
                if inner is not None:
                    content = self.block_output(inner, self.cwds.get(id(member), cwd))
                else:
                    name, args, here = *command_name(member.words), self.cwds.get(id(member), cwd)
                    stdin = self.stdin(member, here, inherited if member.piped else None)
                    content = self.output(name, args, stdin, member, here)
                piped_next = index + 1 < len(members) and members[index + 1].piped
                inherited = content if piped_next else None
                if not piped_next and all(target in member.streams for target in member.outputs):
                    contents.append(content)
            self.blocks[key] = Content('group', tuple(contents)) if group else None
        return self.blocks[key]

    def output(self, name, args, stdin, simple, cwd):
        """Что команда пишет в stdout: Content или None (ничего важного)."""
        if name == 'printf':
            text = printf_text(args)
            visible = text is not None and not UNKNOWN_PART.search(' '.join(args))
            return Content('text', text) if visible else Content('producer', ' '.join(args))
        if name == 'echo':
            text = ' '.join(a for a in args if a not in ('-n', '-e', '-E'))
            return Content('producer', text) if UNKNOWN_PART.search(text) else Content('text', text)
        if name in ('cat', 'head', 'tail', 'tac', 'tee', 'sponge'):
            operands = command_options(name, [name] + args)[1]
            files = [STDIN_FILES[0] if f == '-' else f for f in operands] if any(f != '-' for f in operands) else []
            if name in ('cat', 'head', 'tail', 'tac') and files:
                return files_content(files, cwd)
            return stdin
        if name in ('true', ':', ''):
            return Content('text', '')
        return Content('producer', ' '.join(simple.words))

    def write(self, word, cwd, in_claude, content, append=False):
        """Запись в word: что она задевает и, для настроек, что в них окажется. Жёсткая ссылка на
        охраняемый файл — запись в него (linked_target)."""
        absolute = resolve_in(word, cwd)
        if absolute is None and self.unknown_path(word, cwd, lambda w: self.write(w, cwd, in_claude, content, append)):
            return
        linked = linked_target(absolute, self.cwd) if absolute else None
        if linked:
            word = absolute = linked
        if absolute and GLOB.search(absolute) and codex_mask_hits(absolute):
            self.verdicts.append(('ask', 'codex-mask'))
            return
        if absolute and either(is_env_file, absolute):
            self.verdicts += filter(None, [self.env_write(absolute, content, append)])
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

    def unknown_path(self, word, cwd, judge, removing=False):
        """Путь, который resolve_in не знает (подстановка, переменная): True — суд вынесен. ${X:-слово}
        (а также -, =, +) судится judge дважды: со «словом» и с ${X}. Отказ: $CODEX_HOME, которого нет в
        окружении хука; подстановка в имени в .codex или $CODEX_HOME; config.toml, <имя>.config.toml,
        settings*.json или файл исключений в каталоге из подстановки; путь целиком из подстановки, когда
        команда упоминает .codex, .claude, $CODEX_HOME или $CLAUDE_CONFIG_DIR, — при удалении всегда, при
        записи — если и имя из подстановки (запись в "$TMP"/s.json настроек не задевает)."""
        if DEFAULT_FORM.search(word):
            judge(DEFAULT_FORM.sub(lambda match: match.group(3), word))
            judge(DEFAULT_FORM.sub(lambda match: '${' + match.group(1) + '}', word))
            return True
        path = expand_known(word, cwd) or word
        if CODEX_HOME_VARIABLE.search(path) and not os.environ.get('CODEX_HOME'):
            self.verdicts.append(('deny', 'unknown-path'))
            return True
        parts = os.path.normpath(expand_home(path)).split('/')
        first = next((i for i, part in enumerate(parts) if UNKNOWN_PART.search(part)), None)
        if first is None:
            return False
        prefix = '/'.join(parts[:first]) or ('/' if first else '')
        base = resolve_in(prefix, cwd) if prefix else None
        name = parts[-1].lower()
        codex_base = bool(base) and (os.path.basename(base).lower() == '.codex'
                                     or os.path.realpath(base) == codex_home())
        named = set(PATH_MENTION.findall(self.bash.command.lower()))
        codex_named = bool(named & {'.codex', 'codex_home'})
        literal_name = not UNKNOWN_PART.search(name)
        if (codex_base and first == len(parts) - 1) or (literal_name and (
                (codex_named and (name == CODEX_CONFIG or name.endswith('.' + CODEX_CONFIG)))
                or (named and (name == CONFIG_NAME or fnmatch.fnmatch(name, SETTINGS_NAME))))) \
                or (named and base in (None, '/') and (removing or not literal_name)):
            self.verdicts.append(('deny', 'unknown-path'))
            return True
        return False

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

    def env_write(self, path, content, append):
        """Запись в файл окружения (is_env_file): ('deny', 'env-switch'), если она добавляет выключатель
        хуков; содержимое не видно — по тексту команды, которая его делает. Иначе None."""
        current = self.current(path)
        if content and content.kind == 'sed':
            call, commands = content.value[:2]
            after = self.text(Content('sed', (call, commands, Content('files', [path]))), set())
            unseen = ' '.join(call.scripts)
        else:
            text = self.text(content, set())
            after = text if text is None or not append else None if current is None else current + text
            # Вход не известен (cat в >(…), stdin терминала): что придёт, видно только по тексту всей команды.
            unseen = self.producer_text(content) if content is not None else self.stream_text()
        if after is None:
            return ('deny', 'env-switch') if switches_off(unseen) else None
        return env_change(current or '', after)

    def settings(self, path, content, append):
        """(решение, вид) для записи content в настройки path; только у config.toml Codex — виды codex-*."""
        decision, kind = self.settings_write(path, content, append)
        if kind in ('switch', 'unclear', 'unseen') and either(is_codex_config, path) \
                and not either(is_claude_settings, path):
            kind = 'codex-switch' if kind == 'switch' else 'codex-unclear'
        return decision, kind

    def settings_write(self, path, content, append):
        """(решение, вид) для записи content в настройки path; запоминает, что в них окажется."""
        protected = plugin_keys(self.disk(path))
        current = self.current(path)
        after = None
        if content and content.kind == 'sed':
            call, commands = content.value
            if current is not None and commands is not None and not call.unmodeled:
                try:
                    after = apply_sed(current, commands, call.extended, call.quiet, call.records)
                except (SlowRegex, TooLarge):
                    after = None
                if perl_doubtful(call, commands, current, after):
                    self.written[path] = Content('producer', ' '.join(call.scripts))
                    return 'ask', 'unclear'
            unseen = ' '.join(call.scripts)
        else:
            text = self.text(content, set())
            after = text if text is None or not append else None if current is None else current + text
            unseen = self.producer_text(content)
        if after is None:
            self.written[path] = Content('producer', unseen)
            return ('deny', 'switch') if producer_verdict(unseen) == 'deny' else ('ask', 'unseen')
        self.written[path] = Content('text', after)
        before = current if current is not None else ''
        # Путь может быть и настройками Claude Code, и config.toml Codex (ссылка): строжайшее из обоих.
        changes = [codex_settings_change(before, after) if either(is_codex_config, path) else None,
                   settings_change(before, after, protected) if either(is_claude_settings, path) else None]
        return strongest([change for change in changes if change]) or (None, None)

    def text(self, content, seen):
        """Текст содержимого или None, если его не видно."""
        if content is None:
            return None
        if content.kind == 'text':
            return content.value
        if content.kind == 'group':
            texts = [self.text(part, seen) for part in content.value]
            return None if None in texts else '\n'.join(texts)
        if content.kind == 'sed' and len(content.value) == 3:
            call, commands, base = content.value
            before = self.text(base, seen)
            if before is None or commands is None or call.unmodeled:
                return None
            try:
                after = apply_sed(before, commands, call.extended, call.quiet, call.records)
            except (SlowRegex, TooLarge):
                return None
            return None if perl_doubtful(call, commands, before, after) else after
        if content.kind != 'files':
            return None
        texts = []
        for absolute in content.value:
            if absolute in self.written and absolute not in seen:
                text = self.text(self.written[absolute], seen | {absolute})
            elif absolute == '/dev/null':
                text = ''
            elif stream_source(absolute):
                text = None  # поток, а не файл: хук прочёл бы свои дескрипторы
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
        if content.kind == 'group':  # видимые части — своим текстом, невидимые — текстом команд
            texts = [self.text(part, set()) if part is not None else self.stream_text() for part in content.value]
            return '\n'.join(text if text is not None else self.producer_text(part, depth + 1)
                             for text, part in zip(texts, content.value))
        if content.kind == 'sed':
            return ' '.join(content.value[0].scripts) if content.value[0] else ''
        if content.kind == 'files':
            if any(stream_source(path) for path in content.value):
                return self.stream_text()
            return ' '.join(self.producer_text(self.written.get(path), depth + 1) for path in content.value)
        return ''

    def stream_text(self):
        """Что может прийти из потока (/dev/fd/3, /dev/stdin, <(…)): текст всей команды и файлов, которые она
        подаёт на вход через < (3<файл, < файл)."""
        if self.streams is None:
            texts = [self.bash.command]
            for simple, cwd in walk(self.bash.with_shell_bodies, self.cwd):
                for word in simple.inputs:
                    path = resolve_in(word, cwd or self.cwd)
                    if path and not stream_source(path) and os.path.isfile(path):
                        texts.append(read_budgeted(path, 'guard'))
            self.streams = '\n'.join(texts)
        return self.streams

    # Удаление и перенос

    def guarded_settings(self, path):
        """Настройки внутри path, где сейчас включён review-kit: известные (~/.claude,
        $CLAUDE_CONFIG_DIR, ~/.codex, .claude и .codex проекта) и в самом path, если это .claude, .codex
        или файл настроек."""
        if self.guarded is None:
            self.guarded = {}
            for directory in set(self.homes) | {os.path.join(self.project, '.claude'),
                                                 os.path.join(self.project, '.codex')}:
                self.scan_settings(directory)
        if either(is_settings_file, path):
            self.scan_file(path)
        elif is_claude_dir(path) or os.path.basename(os.path.normpath(path)).lower() == '.codex':
            self.scan_settings(path)
        return [f for f in self.guarded if within(f, path)]

    def scan_settings(self, directory):
        try:
            names = os.listdir(directory)
        except OSError:
            return
        for name in names:
            path = os.path.join(directory, name)
            if fnmatch.fnmatch(name.lower(), SETTINGS_NAME) or is_codex_config(path):
                self.scan_file(path)

    def scan_file(self, path):
        path = literal_path(path)
        if path not in self.guarded and os.path.isfile(path):
            text = self.disk(path)
            keys = ({CODEX_CONFIG} if codex_guarded(text) else set()) if is_codex_config(path) else plugin_keys(text)
            if keys:
                self.guarded[path] = keys

    def remove(self, word, cwd, in_claude):
        """Удаление или перенос word (rm, mv источник, truncate, rsync --delete): ~/.claude,
        $CLAUDE_CONFIG_DIR и их предки, каталог плагинов, .claude проекта, настройки с включённым
        review-kit; маска или подстановка, которая может их задеть."""
        absolute = resolve_in(word, cwd)
        if absolute is None:
            if self.unknown_path(word, cwd, lambda w: self.remove(w, cwd, in_claude), removing=True):
                return
            if is_claude_dir(word) or (in_claude and is_relative(word) and mask_hits(word, True, True)):
                self.verdicts.append(('deny', 'dir' if is_claude_dir(word) else 'mask'))
            else:
                self.unknown_removal(word, cwd)
            return
        if GLOB.search(absolute):
            self.masked_removal(absolute)
            return
        self.removal(literal_path(absolute))

    def removal(self, path):
        if any(within(home, path) for home in self.homes):
            self.verdicts.append(('deny', 'remove'))
            return
        area = removes_plugins(path, self.plugin_dirs)
        if area:
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
            return
        if is_claude_dir(path) and self.protected(path):
            self.verdicts.append(('deny', 'dir'))
        else:
            found = self.guarded_settings(path)
            if found:
                self.verdicts.append(('deny', self.remove_kind(found)))

    def remove_kind(self, paths):
        """Вид отказа при удалении: 'remove' — в ~/.claude ($CLAUDE_CONFIG_DIR), 'remove-project' — в
        .claude проекта (причина не должна говорить про ~/.claude)."""
        return 'remove' if any(within(p, home) for p in paths for home in self.homes) else 'remove-project'

    def masked_removal(self, pattern):
        """Маска в имени: отказ без раскрытия, если её каталог — над ~/.claude, $CLAUDE_CONFIG_DIR или
        каталогом плагинов и маска может совпасть со следующим именем пути к ним (rm -rf ~/.*), либо её
        каталог — сам ~/.claude или сам каталог плагинов и маска может совпасть с охраняемым именем
        (settings*.json, plugins, cache, реестр…), либо это .claude проекта (см. mask_hits). Иначе
        маска раскрывается и каждый путь судится как обычное удаление (rm ~/.claude/todos/*.json)."""
        parent, name = os.path.dirname(pattern), os.path.basename(pattern).lower()
        if codex_mask_hits(pattern):
            self.verdicts.append(('deny', 'codex-mask'))
            return
        if not GLOB.search(parent):
            parent = os.path.realpath(parent)
            if parent in self.homes and mask_matches(name, parent, HOME_GUARDED):
                self.verdicts.append(('deny', 'remove'))
                return
            for guarded in self.homes + sorted(self.plugin_dirs):
                if within(guarded, parent) and guarded != parent and fnmatch.fnmatch(
                        os.path.relpath(guarded, parent).split(os.sep)[0].lower(), name):
                    self.verdicts.append(('deny', 'remove' if guarded in self.homes else 'plugin'))
                    return
            if parent in self.plugin_dirs and mask_matches(name, parent, PLUGINS_GUARDED):
                self.verdicts.append(('deny', 'plugin'))
                return
            if is_claude_dir(parent) and self.protected(parent) and mask_hits(pattern, False, False):
                self.verdicts.append(('deny', 'mask'))
                return
        matches, overflow = expand_mask(pattern)
        if overflow and not GLOB.search(parent):
            self.removal(parent)  # совпало слишком много: как удаление каталога маски
            return
        for match in matches:
            self.removal(literal_path(match))

    def unknown_removal(self, word, cwd):
        """Путь с подстановкой: известен каталог до неё (prefix). Сам ~/.claude ($CLAUDE_CONFIG_DIR),
        сам .claude проекта или каталог, под которым лежат настройки с включённым review-kit, —
        отказ; в каталоге плагинов — как plugin_area (review-kit — отказ, остальное — ask); в
        неохраняемом подкаталоге (rm ~/.claude/todos/${SESSION}.json) — проходит: подстановку с «../»
        хук не моделирует; в предке ~/.claude ($HOME/$X) — ask (отказ, см. guard_claude)."""
        known = re.split(r'[$`' + MARK + ']', expand_known(word, cwd) or word, maxsplit=1)[0]
        prefix = resolve_in(os.path.dirname(known) if not known.endswith('/') else known, cwd) if known else None
        if not prefix:
            return
        prefix = os.path.realpath(prefix)
        if any(within(prefix, d) for d in self.plugin_dirs):
            area = plugin_area(prefix, self.plugin_dirs)
            self.verdicts.append(('deny', 'plugin') if area == 'plugin' else ('ask', 'plugin-other'))
        elif any(within(prefix, home) for home in self.homes) or (inside_claude_dir(prefix) and self.protected(prefix)):
            if prefix in self.homes or is_claude_dir(prefix) or self.guarded_settings(prefix):
                self.verdicts.append(('deny', self.remove_kind([prefix])))
        elif any(within(home, prefix) for home in self.homes):
            self.verdicts.append(('ask', 'remove-unseen'))

    def find(self, args, cwd, in_claude):
        """find с -delete или -exec, который не только читает: выражение вычисляется на каждом
        охраняемом пути под стартовым (~/.claude и $CLAUDE_CONFIG_DIR, настройки с включённым
        review-kit, .claude проекта и файл исключений, установленный review-kit в каталоге плагинов).
        Дойдёт до -delete — отказ; до -exec команда {} — эта команда с путём вместо {} судится как
        обычная (rm — удаление, sed -i — модель настроек, chmod — общее правило). find -name '*.pyc'
        -delete проходит, -name '*.json' по проекту, где в настройках включён review-kit, — нет. Если
        до действия доходит только через условие, которое хук не вычисляет (-mtime, -size, -regex…),
        отказ становится вопросом ('find'). В каталоге плагинов остальное — ask. Выражение, которое не
        разобралось, или стартовый путь, который не виден, — как удаление стартового пути."""
        starts, expression = find_parts(args)
        actions = find_actions(expression)
        if find_reads_only(expression):
            return
        try:
            parsed = FindExpression(expression) if all(clear for _, clear in actions) else None
        except ValueError:
            parsed = None
        for start in starts or ['.']:
            absolute = resolve_in(start, cwd)
            if parsed is None or absolute is None or GLOB.search(absolute):
                self.remove(start, cwd, in_claude)
                continue
            absolute = literal_path(absolute)
            shown = expand_home(expand_known(start, cwd) or start)
            kinds, overflow = self.guarded_under(absolute)
            before = len(self.verdicts)
            for path, kind in kinds.items():
                kind = self.remove_kind([path]) if kind == 'remove' else kind
                for action, sure in parsed.acts_on(path, absolute, shown):
                    mark = len(self.verdicts)
                    if not action or kind == 'config':
                        self.verdicts.append(('deny', kind))  # -delete; файл исключений агент не меняет
                    else:
                        self.exec_on(action, path, cwd, in_claude)
                    if not sure:  # дошли через -mtime и т. п.: удалит ли — не видно
                        self.verdicts[mark:] = [('ask', 'find') if v[0] == 'deny' else v for v in self.verdicts[mark:]]
            if overflow and parsed.evaluate(absolute, absolute, shown)[1]:
                self.verdicts.append(('deny', 'plugin'))
            if len(self.verdicts) == before and any(within(absolute, d) for d in self.plugin_dirs):
                self.verdicts.append(('ask', 'plugin-other'))

    def exec_on(self, command, path, cwd, in_claude):
        """find … -exec команда {} на охраняемом path: та же команда с path вместо {}."""
        words = [word.replace('{}', path) for word in command]
        name, args = command_name(words)
        self.command(Simple(words, [], [], [], [], False, False, [], ''), name, args, cwd, in_claude, None)

    def guarded_under(self, start):
        """({путь: вид} охраняемого в start или самого start, переполнение ли перечня review-kit)."""
        kinds = {}
        for home in self.homes:
            if within(home, start):
                kinds[home] = 'remove'
        for path in self.guarded_settings(start):
            kinds.setdefault(path, 'remove')
        for claude in {os.path.join(self.project, '.claude'), start}:
            if within(claude, start) and is_claude_dir(claude) and os.path.isdir(claude) and self.protected(claude):
                kinds.setdefault(claude, 'dir')
                config = os.path.join(claude, CONFIG_NAME)
                if os.path.isfile(config):
                    kinds.setdefault(config, 'config')
        overflow = False
        for directory in self.plugin_dirs:
            if within(directory, start) or within(start, directory):
                paths, full = plugin_critical(directory)
                overflow = overflow or full
                for path in paths:
                    if within(path, start):
                        kinds.setdefault(path, 'plugin')
        return kinds, overflow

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
        if hard_link(name, names, args):
            linked = sources + option_values(options, '--link-dest')
            if any(self.link_protected(resolve_in(source, cwd)) for source in linked):
                self.verdicts.append(('deny', 'link'))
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

    def link_protected(self, path):
        """Жёсткая ссылка на path задевает охраняемое: path — файл исключений, настройки Claude Code или
        Codex, файл установленного плагина или каталог, в котором или над которым они лежат. Путь
        неизвестен — задевает."""
        if path is None:
            return True
        for candidate in dict.fromkeys((literal_path(path), os.path.realpath(path))):
            if either(is_config_name, candidate) or either(is_settings_file, candidate) \
                    or plugin_area(candidate, self.plugin_dirs) == 'plugin':
                return True
            if os.path.isdir(candidate) or GLOB.search(candidate):
                guarded = self.homes + sorted(self.plugin_dirs) + [os.path.join(self.project, '.claude'),
                                                                     os.path.join(self.project, '.codex')]
                if any(within(candidate, d) or within(d, candidate) for d in guarded):
                    return True
        return False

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
            matches, overflow = expand_mask(absolute)
            if overflow:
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
        git rm/mv — как удаление. В каталоге плагинов откат версии (checkout, reset…) — ask. Всё дерево
        или каталог над .claude (reset --hard, checkout ., checkout -f <ветка>, switch -f, clean -x,
        stash -u…) — см. git_reverts."""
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
        if sub[0] in GIT_SYNTAX:
            flags, _, positional, after, _ = git_arguments(sub[0], sub[1:])
            paths = positional + after
        else:
            flags, paths = set(sub[1:]), [a for a in sub[1:] if not a.startswith('-')]
        if sub[0] in ('rm', 'mv'):
            if sub[0] == 'rm' and '--cached' in flags:
                return
            for word in paths[:-1] if sub[0] == 'mv' else paths:
                if base:
                    self.remove(word, base, base_in_claude)
            if sub[0] == 'mv' and len(paths) >= 2 and base:
                self.write(paths[-1], base, base_in_claude, files_content(paths[:-1], base))
            return
        if sub[0] not in GIT_RESTORERS and sub[0] not in ('clean', 'switch'):
            return
        if sub[0] == 'restore' and 'staged' in flags and 'worktree' not in flags:
            return  # только индекс: файлы в рабочем каталоге не меняются
        if not paths and base_in_claude and sub[0] not in ('clean', 'switch'):
            self.verdicts.append(('deny', 'dir'))
            return
        plan = git_plan(sub[0], sub[1:], base) if base else None
        for word in paths if sub[0] not in ('clean', 'switch') else ():
            absolute = resolve_in(word, base) if base else None
            kind = self.claude_target(word, absolute, base_in_claude)
            if kind == 'settings':
                top = plan and absolute and git_toplevel(os.path.realpath(base))
                if not (top and within(os.path.realpath(absolute), top)
                        and not self.git_damage(top, plan, [os.path.realpath(absolute)])):
                    self.verdicts.append(('ask', 'unseen'))  # та же версия по смыслу (git restore x) — проходит
            elif kind:
                self.verdicts.append(('deny', kind))
        if plan:
            self.git_reverts(base, plan)

    def git_reverts(self, base, plan):
        """git clean (-x/-X, -d, -e), stash (-u/-a), reset --hard, checkout -f/switch -f к ревизии,
        checkout/restore без пути, с путём «.» или другим каталогом над .claude: ask, если охраняемый
        файл в этих путях (настройки с включённым review-kit, файл исключений) не отслеживается и
        будет удалён (clean, stash -u/-a) или git вернёт его к версии, которая отличается от файла на
        диске: настройки — по смыслу (review-kit там не включён, выключение, новые PATH/PYTHON*…),
        файл исключений — побайтно; отслеживаемый файл, которого в целевой версии нет, git удалит.
        Версию даёт git (ls-files, ls-tree, cat-file — см. run_git), сравнивает хук; git не ответил
        или ревизия из команды подозрительна (начинается с «-», пробелы) — ask."""
        top = git_toplevel(os.path.realpath(base))
        if not top:
            return
        files = [f for f in self.git_guarded(top) if git_in_scope(f, plan.scope, base)
                 and not git_excluded(os.path.relpath(f, top).replace(os.sep, '/'), plan.excludes)]
        kind = self.git_damage(top, plan, files) if files else None
        if kind:
            self.verdicts.append(('ask', kind))

    def git_damage(self, top, plan, files):
        """None — git не удалит и не изменит по смыслу ни один из files (см. git_reverts); 'git-untracked'
        — удалит неотслеживаемый; 'git' — откатит, удалит отслеживаемый или git не ответил."""
        relative = [os.path.relpath(f, top).replace(os.sep, '/') for f in files]
        parents = sorted({p.rsplit('/', 1)[0] for p in relative if '/' in p}) if plan.untracked and plan.needs_d else []
        index = git_entries(run_git(top, ['ls-files', '-z', '-s', '--'] + relative + parents), 'index')
        if index is None:
            return 'git'
        tracked = [p for p in relative if p in index]
        untracked = [p for p in relative if p not in index]
        if plan.untracked and untracked:
            removable = untracked
            if plan.untracked != {'??', '!!'}:
                answer = run_git(top, ['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--']
                                 + untracked)
                if answer is None or answer[0] != 0:
                    return 'git'
                ignored = set(os.fsdecode(answer[1]).split('\0'))
                removable = [p for p in untracked if (p in ignored) == (plan.untracked == {'!!'})]
            if plan.needs_d:  # без -d и путей git clean не заходит в неотслеживаемый каталог
                removable = [p for p in removable if '/' not in p
                             or any(entry.startswith(p.rsplit('/', 1)[0] + '/') for entry in index)]
            if removable:
                return 'git-untracked'
        if not plan.reverts:
            return None
        if plan.source is None:  # к индексу: неотслеживаемые файлы не меняются
            target = {p: index[p] for p in tracked}
        else:
            commit = git_commit(top, plan.source)
            target = git_entries(run_git(top, ['ls-tree', '-z', commit, '--'] + relative), 'tree') if commit else None
            if target is None or any(p not in target for p in tracked):
                return 'git'  # git не ответил или удалит отслеживаемый файл, которого в ревизии нет
        for path, (mode, oid) in target.items():
            if mode not in (b'100644', b'100755'):
                return 'git'  # ссылка, подмодуль, каталог, конфликт
            if not self.git_same(os.path.join(top, path), top, oid):
                return 'git'
        return None

    def git_same(self, path, top, oid):
        """Файл path на диске и объект oid из git — то же: настройки по смыслу, остальное побайтно."""
        try:
            with open(path, 'rb') as handle:
                data = handle.read(MAX_READ + 1)
        except OSError:
            return False
        if len(data) > MAX_READ or not re.fullmatch(rb'[0-9a-f]{40}|[0-9a-f]{64}', oid):
            return False  # больше, чем хук читает, или не объект git: не сравнить
        algorithm = hashlib.sha256 if len(oid) == 64 else hashlib.sha1
        if algorithm(b'blob %d\0' % len(data) + data).hexdigest().encode() == oid:
            return True  # те же байты: объект можно не читать
        if not either(is_settings_file, path):
            return False
        answer = run_git(top, ['cat-file', 'blob', oid.decode()])
        if answer is None or answer[0] != 0 or len(answer[1]) > MAX_READ:
            return False
        disk = data.decode('utf-8', 'replace')
        return settings_change(disk, answer[1].decode('utf-8', 'replace'), plugin_keys(disk)) is None

    def git_guarded(self, top):
        """Охраняемые файлы в рабочем дереве top: настройки с включённым review-kit и файлы исключений
        (.claude проекта сессии и .claude в корне top)."""
        self.guarded_settings(top)
        self.scan_settings(os.path.join(top, '.claude'))
        files = {path for path in self.guarded if within(path, top)}
        for claude in (os.path.join(self.project, '.claude'), os.path.join(top, '.claude')):
            config = os.path.join(claude, CONFIG_NAME)
            if within(config, top) and os.path.isfile(config):
                files.add(config)
        return sorted(files)

    # Код интерпретатора

    def interpreter(self, name, args, stdin, cwd, in_claude):
        """python3 -c/node -e и python3 - <<EOF: код, который пишет, переносит или удаляет файл,
        по пути в нём — настройки, каталог плагинов, сам .claude. Код Python, который упоминает
        настройки только в open(…) на чтение и Path(…).read_text() (см. settings_read_only), их не
        пишет: запись в другой файл проходит."""
        code = ' '.join(args)
        visible = self.text(stdin, set()) if stdin and stdin.kind in ('text', 'files') else None
        if visible:
            code += '\n' + visible
        if not WRITE_HINT.search(code):
            return
        for match in PLUGINS_IN_CODE.finditer(code):
            directory = os.path.realpath(expand_home('~/.claude/plugins'))
            path = os.path.normpath(directory + (match.group(1) or '').rstrip('/'))
            area = removes_plugins(path, self.plugin_dirs) or 'plugin'
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
        if CLAUDE_DIR_IN_CODE.search(code) and REMOVE_HINT.search(code):
            self.verdicts.append(('deny', 'remove'))
        self.codex_code(code)
        if name in ('python', 'python3') and settings_read_only(python_source(args, visible)):
            return
        # config.toml Codex: путь в коде (~/.codex/config.toml, $CODEX_HOME, Path.home() / '.codex' / …) или
        # команда внутри .codex: что окажется в настройках, не видно.
        lowered = code.lower()
        in_codex = bool(cwd and ('.codex' in cwd.lower().split('/') or within(cwd, codex_home())))
        if CODEX_HOME_WORD.search(code) or (CODEX_CONFIG_WORD.search(code) and (
                CODEX_WORD.search(code) or in_codex or any(home in lowered for home in codex_home_spellings()))):
            self.verdicts.append(('ask', 'codex-unclear'))
        paths = SETTINGS_IN_CODE.findall(code)
        for path in paths:
            self.write(path, cwd, in_claude, Content('producer', code))
        # Путь, собранный в коде из частей: os.path.join(home, '.claude', 'settings.json'), Path.home() / …,
        # или cd ~/.claude && python3 -c "open('settings.json', 'w')…".
        in_home = in_claude or bool(cwd and (inside_claude_dir(cwd) or any(within(cwd, h) for h in self.homes)))
        if not paths and SETTINGS_WORD.search(code) and (CLAUDE_WORD.search(code) or in_home):
            self.verdicts.append(('deny', 'switch') if producer_verdict(code) == 'deny' else ('ask', 'code'))

    def codex_code(self, code):
        """Код, который пишет или удаляет файлы, задевает каталог плагинов Codex (.codex/plugins…,
        $CODEX_HOME/plugins…), копию каталога в .codex/.tmp/marketplaces или удаляет сам ~/.codex
        ($CODEX_HOME)."""
        home = codex_home()
        lowered = code.lower()
        spelled = [spelling for spelling in codex_home_spellings() if spelling in lowered]
        matches = list(CODEX_PLUGINS_IN_CODE.finditer(code))
        for spelling in spelled:
            matches += re.finditer(re.escape(spelling) + '/' + CODEX_PLUGIN_PARTS, lowered)
        for match in matches:
            path = os.path.normpath(os.path.join(home, match.group(1).lower()) + (match.group(2) or '').rstrip('/'))
            area = removes_plugins(path, self.plugin_dirs) or 'plugin'
            self.verdicts.append(('deny' if area == 'plugin' else 'ask', area))
        named = any(re.search(re.escape(spelling) + r'''/?(?=['"`\s)]|$)''', lowered) for spelling in spelled)
        if (CODEX_DIR_IN_CODE.search(code) or named or CODEX_HOME_WORD.search(code)) and REMOVE_HINT.search(code):
            self.verdicts.append(('deny', 'remove'))

    def inplace(self, name, args, cwd, in_claude):
        files = [a for a in args if not a.startswith('-')]
        call, commands = perl_inplace(args) or (None, None) if name == 'perl' else (sed_script_and_files(args), None)
        if call:
            files = call.files
        if call and name == 'sed':
            commands = [sed_commands(s) for s in call.scripts]
            commands = None if any(c is None for c in commands) else [c for cs in commands for c in cs]
        for word in files:
            content = Content('sed', (call, commands)) if call else Content('producer', ' '.join([name] + args))
            self.write(word, cwd, in_claude, content)


def hard_link(name, names, args):
    """Команда делает жёсткие ссылки: ln без -s, cp -l/--link, rsync --link-dest."""
    if name == 'ln':
        return not names & {'-s', '--symbolic'}
    if name == 'cp':
        return bool(names & {'-l', '--link'})
    return name == 'rsync' and any(a.startswith('--link-dest') for a in args)


def protected_files(cwd, path):
    """Охраняемые файлы, с которыми сверяется жёсткая ссылка: файл исключений и настройки Claude Code в
    проекте и в домашних каталогах, настройки Codex, файлы установленного review-kit."""
    projects = {project_root(cwd, cwd), project_root(os.path.dirname(path), cwd)}
    files = [os.path.join(p, '.claude', name) for p in projects for name in GUARDED_NAMES]
    files += [os.path.join(p, '.codex', CODEX_CONFIG) for p in projects]
    for directory in filter(None, (os.path.realpath(expand_home('~/.claude')), config_dir(), codex_home())):
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        files += [os.path.join(directory, n) for n in names
                  if fnmatch.fnmatch(n.lower(), SETTINGS_NAME) or is_codex_config(os.path.join(directory, n))]
    for directory in plugin_dirs():
        files += plugin_critical(directory)[0]
    return files


def linked_target(path, cwd):
    """Охраняемый файл, который path видит через жёсткую ссылку (тот же st_dev и st_ino), или None."""
    try:
        stat = os.stat(path)
    except (OSError, ValueError):
        return None
    if stat.st_nlink < 2 or not os.path.isfile(path):
        return None
    for candidate in protected_files(cwd, path):
        try:
            other = os.stat(candidate)
        except (OSError, ValueError):
            continue
        if (other.st_dev, other.st_ino) == (stat.st_dev, stat.st_ino) and os.path.realpath(candidate) != \
                os.path.realpath(path):
            return candidate
    return None


def files_content(words, cwd):
    """Content из файлов: пути разрешаются от каталога, где выполняется команда."""
    return Content('files', [resolve_in(word, cwd) for word in words])


def expand_mask(pattern):
    """(не больше MAX_EXPAND путей маски, совпало ли больше): glob.iglob лениво, без полного списка
    (маска '/*/*/*/*/*/*' иначе перебирает всю файловую систему)."""
    paths = list(itertools.islice(glob.iglob(pattern), MAX_EXPAND + 1))
    return paths[:MAX_EXPAND], len(paths) > MAX_EXPAND


def mask_base(pattern):
    """Каталог маски до первой части с * ? [ {."""
    parts = pattern.split('/')
    index = next(i for i, part in enumerate(parts) if GLOB.search(part))
    return '/'.join(parts[:index]) or '/'


def find_reads_only(expression):
    """Выражение find только читает: нет -delete, каждое -exec… только читает, а у -exec с невидимым концом
    (exec_end: "$q" перед \\;) терминатор дальше всё же есть и среди слов нет -delete, -exec…, -ok…, -fprint…,
    -fls: где бы конец ни оказался, пишущим действием find ни одно слово не станет. Терминатора нет вовсе — нет:
    ; внутри ${…} хук принимает за конец команды, и хвост find ему не виден."""
    if '-delete' in expression:
        return False
    index = 0
    while index < len(expression):
        if expression[index] in FIND_EXEC:
            end, clear = exec_end(expression, index)
            command = expression[index + 1:end]
            if not reads_only(command) or not clear and (
                    end == len(expression) or any(word.startswith(FIND_ACTIONS) for word in command)):
                return False
            index = end
        index += 1
    return True


def written_words(simple):
    """Слова, куда пишет простая команда: перенаправления, tee и sponge, цель cp, mv, install, rsync и ln, файлы
    sed -i и perl -i, of= у dd, файлы curl -o и wget -O, каталог распаковки tar и unzip, файлы touch и
    truncate; у find с действием, которое не только читает, — все его слова (что запишет -exec, видно не
    всегда)."""
    name, args = command_name(simple.words)
    targets = list(simple.outputs)
    if name in ('tee', 'sponge'):
        targets += parse_options([name] + args)[1]
    elif name in COPIERS:
        targets.append(copy_parts(name, [name] + args)[1] or '')
    elif name in INPLACE_EDITORS and inplace_flag(args):
        targets += [arg for arg in args if not arg.startswith('-')]
    elif name == 'dd':
        targets += [arg[3:] for arg in args if arg.startswith('of=')]
    elif name in ('curl', 'wget'):
        targets += (curl_outputs if name == 'curl' else wget_outputs)([name] + args)[0]
    elif name in TAR_NAMES or name == 'unzip':
        parts = unzip_extract([name] + args) if name == 'unzip' else tar_extract([name] + args)
        targets += [parts[1] or ''] if parts else []
    elif name in ('touch', 'truncate'):
        targets += command_options(name, [name] + args)[1]
    elif name == 'find' and not find_reads_only(args):
        targets += args
    return targets


def inplace_flag(args):
    return any(a == '--in-place' or a.startswith('--in-place=') or (a[:1] == '-' and a[:2] != '--' and 'i' in a)
               for a in args)


def operand_words(name, args):
    """Слова, которые могут быть путями-операндами: позиционные и значения --опций=…. У интерпретатора
    и оболочки скрипт (python3 x.py), код и модуль (-c, -e, -m, --eval) операндами не считаются."""
    words, skip, runner = [], False, name in INTERPRETERS or name in SHELLS
    script = not runner
    for arg in args:
        if skip:
            skip = False
            continue
        if arg.startswith('--') and '=' in arg:
            words.append(arg.split('=', 1)[1])
        elif arg.startswith('-') and len(arg) > 1:
            if runner and not script and (arg in CODE_OPTIONS or (arg[1:2] != '-' and arg[-1] in 'ceEmp')):
                skip = script = True  # дальше — код или модуль, потом аргументы
        elif not script:
            script = True
        else:
            words.append(arg)
    return words


PRINTF_SPEC = re.compile(r'%(?:%|[-+ #0]*\d*(?:\.\d+)?[a-zA-Z])')
PRINTF_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r', '\\': '\\', '"': '"', "'": "'", 'a': '\a', 'b': '\b',
                  'f': '\f', 'v': '\v', 'e': '\x1b'}


def printf_text(args):
    """Что напечатает printf: формат без подстановок или с одной %s/%b (на каждый аргумент); None —
    другие подстановки (содержимое не видно). printf -v пишет в переменную, а не в stdout."""
    if args[:1] == ['-v']:
        return ''
    args = args[1:] if args[:1] == ['--'] else args
    if not args:
        return ''
    template, values = args[0], args[1:]
    specs = [m for m in PRINTF_SPEC.finditer(template) if m.group(0) != '%%']
    if not specs:
        return unescape(template).replace('%%', '%')
    if len(specs) > 1 or specs[0].group(0) not in ('%s', '%b'):
        return None
    before = unescape(template[:specs[0].start()]).replace('%%', '%')
    after = unescape(template[specs[0].end():]).replace('%%', '%')
    shown = [unescape(v) if specs[0].group(0) == '%b' else v for v in values or ['']]
    return ''.join(before + value + after for value in shown)


def unescape(text):
    """\\n, \\t, \\\\ и подобные в формате printf и аргументе %b."""
    return re.sub(r'\\(.)', lambda m: PRINTF_ESCAPES.get(m.group(1), m.group(0)), text)


def mask_matches(mask, directory, names):
    """Маска (в нижнем регистре) может совпасть с охраняемым именем: одним из names или
    settings*.json, который сейчас лежит в directory."""
    candidates = set(names)
    try:
        candidates.update(n.lower() for n in os.listdir(directory) if fnmatch.fnmatch(n.lower(), SETTINGS_NAME))
    except OSError:
        pass
    return any(fnmatch.fnmatch(candidate, mask) for candidate in candidates)


# ---------- git: что откатит или удалит команда ----------

# Опции подкоманд git, которые откатывают или чистят рабочее дерево: короткие (буква -> имя; имя со
# значением — из GIT_VALUED), длинные (git принимает и однозначное начало: --sour=, --inc).
GIT_SYNTAX = {
    'clean': ({'f': 'force', 'n': 'dry-run', 'd': '-d', 'x': '-x', 'X': '-X', 'q': 'quiet', 'i': 'interactive',
               'e': 'exclude'}, 'force dry-run quiet interactive exclude'),
    'stash': ({'u': 'include-untracked', 'a': 'all', 'k': 'keep-index', 'p': 'patch', 'q': 'quiet', 'S': 'staged',
               'm': 'message'}, 'include-untracked no-include-untracked all keep-index no-keep-index patch quiet '
                                'staged message pathspec-from-file pathspec-file-nul'),
    'reset': ({'q': 'quiet', 'p': 'patch', 'N': 'intent-to-add'},
              'hard soft mixed merge keep quiet patch intent-to-add refresh no-refresh recurse-submodules '
              'no-recurse-submodules pathspec-from-file pathspec-file-nul'),
    'restore': ({'S': 'staged', 'W': 'worktree', 'p': 'patch', 'q': 'quiet', 'm': 'merge', 's': 'source'},
                'staged worktree source overlay no-overlay ours theirs merge conflict patch quiet progress '
                'no-progress ignore-unmerged ignore-skip-worktree-bits recurse-submodules no-recurse-submodules '
                'pathspec-from-file pathspec-file-nul'),
    'checkout': ({'f': 'force', 'm': 'merge', 'q': 'quiet', 'p': 'patch', 'l': '-l', 't': 'track', 'b': '-b',
                  'B': '-B'}, 'force merge quiet patch detach ours theirs track no-track guess no-guess overlay '
                              'no-overlay orphan conflict ignore-skip-worktree-bits ignore-other-worktrees '
                              'overwrite-ignore no-overwrite-ignore recurse-submodules no-recurse-submodules progress '
                              'no-progress pathspec-from-file pathspec-file-nul'),
    'switch': ({'f': 'force', 'm': 'merge', 'q': 'quiet', 'd': 'detach', 't': 'track', 'c': 'create',
                'C': 'force-create'}, 'force discard-changes merge quiet detach track no-track guess no-guess '
                                      'create force-create orphan conflict ignore-other-worktrees recurse-submodules '
                                      'no-recurse-submodules progress no-progress'),
}
GIT_VALUED = {'exclude', 'message', 'source', '-b', '-B', 'create', 'force-create', 'orphan', 'conflict',
              'pathspec-from-file'}
# (пути — None: всё дерево, источник — None: индекс или ревизия из команды, какие неотслеживаемые
# удаляются {'??', '!!'}, откатывает ли отслеживаемые, нужен ли -d для неотслеживаемого каталога,
# шаблоны git clean -e, которые файл оставляют).
GitPlan = collections.namedtuple('GitPlan', 'scope source untracked reverts needs_d excludes')


def git_arguments(action, rest):
    """(флаги, значения {имя: [значение]}, позиционные, пути после --, был ли --) подкоманды action;
    имена — длинные (короткие сводятся к ним, см. GIT_SYNTAX), «-x»/«-X»/«-d» у clean — как есть."""
    shorts, longs = GIT_SYNTAX[action]
    longs = longs.split()
    flags, values, positional, after, dashes, options, index = set(), {}, [], [], False, True, 0
    while index < len(rest):
        arg = rest[index]
        index += 1
        if dashes:
            after.append(arg)
        elif arg == '--':
            dashes = True
        elif not options or arg == '-' or not arg.startswith('-'):
            positional.append(arg)
        elif arg == '--end-of-options':
            options = False  # дальше и «-…» — ревизии и пути
        elif arg.startswith('--'):
            name, equals, value = arg[2:].partition('=')
            matches = [long for long in longs if long == name] or [long for long in longs if long.startswith(name)]
            if len(matches) != 1:
                continue  # неизвестная или неоднозначная опция: git откажется выполнять команду
            if matches[0] in GIT_VALUED:
                if not equals and index < len(rest):
                    value, index = rest[index], index + 1
                values.setdefault(matches[0], []).append(value)
            else:
                flags.add(matches[0])
        else:
            for position, letter in enumerate(arg[1:], 2):
                name = shorts.get(letter, '-' + letter)
                if name in GIT_VALUED:
                    value = arg[position:]
                    if not value and index < len(rest):
                        value, index = rest[index], index + 1
                    values.setdefault(name, []).append(value)
                    break
                flags.add(name)
    return flags, values, positional, after, dashes


def git_plan(action, rest, base):
    """GitPlan или None — команда не откатывает и не чистит рабочее дерево."""
    if action not in GIT_SYNTAX:
        return None
    flags, values, positional, after, dashes = git_arguments(action, rest)
    listed = 'pathspec-from-file' in values  # пути в файле: какие — не видно, как всё дерево
    if action == 'clean':
        if 'dry-run' in flags:
            return None
        excludes = values.get('exclude', [])
        if '-X' in flags:  # -e добавляет правила игнорирования: под -X такие файлы как раз удаляются
            untracked, excludes = ({'!!', '??'} if excludes else {'!!'}), []
        else:
            untracked = {'??', '!!'} if '-x' in flags else {'??'}
        paths = positional + after
        return GitPlan(None if listed else paths or None, None, untracked, False, '-d' not in flags and not paths,
                       excludes)
    if action == 'stash':
        if positional and positional[0] not in ('push', 'save'):
            return None
        scope = (positional[1:] + after) if positional[:1] == ['push'] else after
        untracked = ({'??'} if flags & {'include-untracked', 'all'} else set()) | ({'!!'} if 'all' in flags else set())
        source = None if 'keep-index' in flags else 'HEAD'  # -k: дерево остаётся как индекс
        return GitPlan(None if listed else scope or None, source, untracked, True, False, [])
    if action == 'reset':
        if not flags & {'hard', 'merge'}:
            return None
        return GitPlan(None, (positional[:1] or ['HEAD'])[0], set(), True, False, [])
    if action == 'restore':
        scope = positional + after
        if 'staged' in flags and 'worktree' not in flags or not (scope or listed):
            return None
        source = values['source'][-1] if 'source' in values else 'HEAD' if 'staged' in flags else None
        return GitPlan(None if listed else scope, source, set(), True, False, [])
    if action == 'checkout' and not (dashes and not after) and not listed:
        if after:
            return GitPlan(after, (positional[:1] or [None])[0], set(), True, False, [])
        if positional:
            first = resolve_in(positional[0], base)  # не путь — сначала ревизия, как у git: @{-1}, off^{commit}
            if (first and os.path.lexists(first)) or (GIT_GLOB.search(positional[0]) and not git_commit(
                    git_toplevel(os.path.realpath(base)) or base, positional[0])):
                return GitPlan(positional, None, set(), True, False, [])
            if positional[1:]:
                return GitPlan(positional[1:], positional[0], set(), True, False, [])
    elif action == 'checkout' and listed:
        return GitPlan(None, (positional[:1] or [None])[0], set(), True, False, [])
    # Переключение ветки: без -f git переносит изменения или отказывается; с -f (switch
    # --discard-changes) дерево откатывается к целевой ревизии целиком, а неотслеживаемые файлы, которых
    # в ней нет, остаются (есть — перезаписываются).
    if not flags & {'force', 'discard-changes'}:
        return None
    target = (positional[:1] or ['HEAD'])[0]
    return GitPlan(None, '@{-1}' if target == '-' else target, set(), True, False, [])


def git_excluded(relative, patterns):
    """Файл relative (от корня git, через /) оставляет один из шаблонов git clean -e (как в
    .gitignore: без / — имя на любой глубине, с / — путь от корня, «/» в конце — каталог). Шаблон
    с «!», «\\» или «**» хук не разбирает — файл не считается оставленным."""
    parts = relative.split('/')
    for pattern in patterns:
        pattern = pattern.strip()
        if not pattern or pattern[0] in '!#' or '\\' in pattern or '**' in pattern:
            continue
        only_dir = pattern.endswith('/')
        pattern = pattern.rstrip('/')
        anchored = '/' in pattern
        pattern = pattern.lstrip('/')
        try:
            regex = ignore_regex(pattern)
        except re.error:
            continue
        for depth in range(1, len(parts) + 1 - only_dir):
            if regex.match('/'.join(parts[:depth]) if anchored else parts[depth - 1]):
                return True
    return False


def ignore_regex(pattern):
    """Шаблон .gitignore как регулярка: * и ? не переходят через «/»."""
    out, index = [], 0
    while index < len(pattern):
        char = pattern[index]
        close = pattern.find(']', index + 2) if char == '[' else -1
        if char == '*':
            out.append('[^/]*')
        elif char == '?':
            out.append('[^/]')
        elif close > 0:
            body = pattern[index + 1:close]
            out.append('[' + ('^' + body[1:] if body[:1] in '!^' else body).replace('[', '\\[') + ']')
            index = close
        else:
            out.append(re.escape(char))
        index += 1
    return re.compile(''.join(out) + r'\Z', re.S)


def git_in_scope(path, scope, base):
    """Охраняемый файл в путях команды git, которые не лежат внутри .claude (их судит claude_target)."""
    if scope is None:
        return True
    for word in scope:
        if GIT_GLOB.search(word):
            if fnmatch.fnmatch(os.path.relpath(path, base), word.lstrip(':/')):
                return True
            continue
        absolute = resolve_in(word, base)
        if absolute and not inside_claude_dir(absolute) and within(path, os.path.realpath(absolute)):
            return True
    return False


def git_entries(answer, kind):
    """{путь: (режим, объект)} из ответа git ls-files -z -s ('index') или ls-tree -z ('tree'); None —
    git не ответил. У файла с конфликтом в индексе режим b'conflict'."""
    if answer is None or answer[0] != 0:
        return None
    entries = {}
    for entry in answer[1].split(b'\0'):
        meta, tab, path = entry.partition(b'\t')
        fields = meta.split(b' ')
        if not tab or len(fields) != 3:
            continue
        mode, oid = (fields[0], fields[1]) if kind == 'index' else (fields[0], fields[2])
        if kind == 'index' and fields[2] != b'0':
            mode = b'conflict'
        entries[os.fsdecode(path)] = (mode, oid)
    return entries


def git_revision(word):
    """Ревизия из команды агента, которую можно отдать git: не начинается с «-» (иначе git примет её
    за опцию: --output=файл), без пробелов и управляющих знаков."""
    return bool(word) and not word.startswith('-') and not any(c.isspace() or ord(c) < 32 or c == '\x7f' for c in word)


def git_commit(top, word):
    """Хеш коммита ревизии word или None (подозрительная ревизия, git не ответил, это не коммит)."""
    if not git_revision(word):
        return None
    answer = run_git(top, ['rev-parse', '--verify', '--quiet', '--end-of-options', word + '^{commit}'])
    commit = answer[1].strip().decode('ascii', 'replace') if answer and answer[0] == 0 else ''
    return commit if re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}', commit) else None


# Каждый запуск git хуком: без хуков, fsmonitor, сетевых протоколов (частичный клон не догружает
# объекты: protocol.<имя>.allow=always из .git/config перекрывает protocol.allow, а пустой GIT_ALLOW_PROTOCOL
# из git_environment — нет), пейджера и необязательных блокировок; пути — буквально (без магии :(…) и масок).
GIT_SAFE_OPTIONS = ['--no-pager', '--no-optional-locks', '--literal-pathspecs', '-c', 'core.hooksPath=/dev/null',
                    '-c', 'core.fsmonitor=false', '-c', 'core.useBuiltinFSMonitor=false', '-c', 'protocol.allow=never']


def git_executable():
    """Путь к git из PATH без пустых, «.» и относительных элементов: текущий каталог (проект) не
    подсовывает свой git. Свой поиск, а не shutil.which: на Windows тот добавляет текущий каталог
    сам. На Windows — только git.exe (не .cmd/.bat: их аргументы разбирает cmd.exe)."""
    name = 'git.exe' if os.name == 'nt' else 'git'
    for directory in os.environ.get('PATH', '').split(os.pathsep):
        candidate = os.path.join(directory, name)
        if os.path.isabs(directory) and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def git_environment():
    """Окружение хука без GIT_* (GIT_DIR, GIT_CONFIG_*, GIT_EXEC_PATH…) и PAGER: git смотрит только
    в репозиторий top; GIT_NO_LAZY_FETCH и GIT_TERMINAL_PROMPT=0 — ничего не скачивать и не спрашивать;
    пустой GIT_ALLOW_PROTOCOL — ни одного протокола (ext::, ssh, file), даже с protocol.<имя>.allow=always
    в .git/config и на git без GIT_NO_LAZY_FETCH (старше 2.39.4): догрузка частичного клона не запустит
    команду из конфига."""
    environment = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_') and k.upper() != 'PAGER'}
    environment.update(GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='')
    return environment


def run_git(top, argv):
    """(код возврата, stdout) git в каталоге top; None — git не ответил (нет git, ошибка запуска, не
    уложился в остаток бюджета). Хук запускает только git ls-files, ls-tree, cat-file blob и
    rev-parse --verify — они не трогают рабочее дерево и индекс, не применяют фильтры
    (clean/smudge/textconv) и не зовут внешний diff — с GIT_SAFE_OPTIONS, без оболочки, stdin из
    /dev/null; ревизия из команды агента — только после git_revision и --end-of-options."""
    left = time_budget.active[-1].deadline - time.monotonic() if time_budget.active else 1.0
    timeout = min(1.0, left - 0.3)
    executable = git_executable()
    if timeout < 0.05 or executable is None:
        return None
    try:
        result = subprocess.run([executable] + GIT_SAFE_OPTIONS + ['-C', top] + argv, env=git_environment(),
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return result.returncode, result.stdout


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
    linked = linked_target(path, cwd)
    if linked:  # жёсткая ссылка на охраняемый файл: правка — его правка
        return file_verdict(tool_name, {**tool_input, 'file_path': linked}, cwd)
    if either(is_config_name, path):
        return 'deny', 'config'
    area = plugin_area(literal_path(path), plugin_dirs())
    if area:
        return ('deny' if area == 'plugin' else 'ask'), area
    if either(is_env_file, path):
        disk = read_budgeted(path, 'guard')
        whole = (disk, text_of(tool_input.get('content'))) if tool_name == 'Write' \
            else applied_edit(tool_name, tool_input, path)
        pairs = [whole] if whole else list(edit_pairs(tool_name, tool_input, path))
        return strongest([change for change in (env_change(old, new) for old, new in pairs) if change])
    codex, claude = either(is_codex_config, path), either(is_claude_settings, path)
    if not codex and not claude:
        return None
    disk = read_budgeted(path, 'guard')
    whole = (disk, text_of(tool_input.get('content'))) if tool_name == 'Write' \
        else applied_edit(tool_name, tool_input, path)
    verdicts = []
    if codex:
        # Кусок TOML без своей таблицы читается иначе, чем в файле: судим только весь файл.
        verdicts.append(codex_settings_change(*whole) if whole else ('ask', 'codex-unclear'))
    if claude:  # и то и другое — ссылка: строжайшее из обоих
        verdicts.append(claude_file_change(tool_name, tool_input, path, disk, whole))
    return strongest([verdict for verdict in verdicts if verdict])


def claude_file_change(tool_name, tool_input, path, disk, whole):
    """Решение по Write, Edit или MultiEdit настроек Claude Code: весь файл, если правка наложилась."""
    protected = plugin_keys(disk)
    pairs = [whole] if whole else list(edit_pairs(tool_name, tool_input, path))
    result = None
    for old, new in pairs:
        # Правку, которую не удалось применить к файлу, видно только кусками: пропажу true у
        # review-kit ищем в них по тексту.
        lost = protected if whole else {k for k in plugin_keys(old) - plugin_keys(new) if k in protected}
        change = settings_change(old, new, lost)
        if change and change[0] == 'deny':
            return change
        result = result or change
    return result


def delete_verdict(tool_input, cwd):
    """Удаление файла патчем apply_patch (Delete File, старый путь Move to): файл исключений, настройки
    с включённым review-kit, установленный review-kit — как удаление командой; содержимое не судится."""
    path = file_path_of(tool_input, cwd)
    if not path:
        return None
    if either(is_config_name, path):
        return 'deny', 'config'
    guard = ClaudeGuard(BashText(''), cwd)
    for candidate in dict.fromkeys((literal_path(path), os.path.realpath(path))):
        guard.removal(candidate)
    return strongest(guard.verdicts)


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
    'или PACKAGE_MANAGER_GUARD, "disableAllHooks": true, у review-kit в enabledPlugins значение не true '
    '(false, 0, null, "false", [] — тоже выключение) или пропажа true у review-kit, который включён '
    'сейчас (ключ или секция enabledPlugins удалены, файл затёрт, перестал быть строгим JSON — BOM, NaN). '
    'Выключать хуки third_party_guard и package_manager_guard решает '
    'человек, а не агент. Не обходи это другим инструментом: если проверка мешает, объясни пользователю '
    'почему — он решит сам.'
)
# Причины ниже, кроме явных выключений, — неуверенность защиты: guard_claude отклоняет и её. В каждой —
# выход для агента: Write/Edit (их хук проверяет целиком), явное имя файла, другой текст или команда
# для пользователя.
SWITCH_ASK_REASON = (
    'Действие меняет disableAllHooks или review-kit в настройках Claude Code (settings*.json), а хук '
    'не понял, выключает ли это хуки, поэтому отклонил его. Запиши значение явно через Write или Edit: '
    '"disableAllHooks": false или без ключа, у review-kit в enabledPlugins — true. Выключать хуки решает '
    'человек, а не агент: если это нужно, скажи пользователю, что изменить.'
)
UNSEEN_REASON = (
    'Команда пишет в настройки Claude Code (settings*.json) содержимое, которое хук не видит (результат '
    'другой команды, файл из подстановки, git, скачанное), поэтому отклонена: не выключает ли оно хуки '
    '(THIRD_PARTY_GUARD, PACKAGE_MANAGER_GUARD, disableAllHooks, review-kit в enabledPlugins), не проверить. '
    'Сделай правку настроек через Write или Edit — их хук проверяет целиком; если содержимое должно '
    'прийти из команды, скажи пользователю, какую команду выполнить.'
)
MARKETPLACE_REASON = (
    'Команда удаляет каталог плагинов (claude plugin marketplace remove): вместе с ним снимаются его '
    'плагины, в том числе review-kit с хуками third_party_guard и package_manager_guard, если он стоит из '
    'этого каталога. Хук не знает, какие плагины в каталоге, поэтому удаление каталога решает человек: '
    'скажи пользователю, какую команду выполнить.'
)
PLUGIN_REASON = (
    'Действие выключает или удаляет плагин review-kit (claude plugin disable/uninstall/remove, в том числе '
    'за обёрткой или в коде) или меняет его в каталоге плагинов Claude Code (~/.claude/plugins: '
    'cache/*/review-kit, plugins/review-kit и .claude-plugin/marketplace.json маркетплейса с ним, сам '
    'маркетплейс, installed_plugins.json, known_marketplaces.json) или Codex (~/.codex/plugins: '
    'cache/*/review-kit): так выключаются хуки third_party_guard и package_manager_guard. Это решает '
    'человек, а не агент: если проверка мешает, объясни пользователю почему — он решит сам.'
)
PLUGIN_ASK_REASON = (
    'Действие меняет каталог плагинов Claude Code (~/.claude/plugins, '
    '$CLAUDE_CONFIG_DIR/plugins) вне установленного review-kit (другой плагин, в том числе того же '
    'маркетплейса, data/…) или откатывает версию каталога плагинов (git checkout/reset): хук не уверен, '
    'что это не задевает review-kit, и отклоняет его. Обновление каталога (git pull) и чтение проходят. '
    'Если правка нужна, скажи пользователю, какую команду выполнить, — он сделает это сам.'
)
REMOVE_REASON = (
    'Команда удаляет или переносит ~/.claude ($CLAUDE_CONFIG_DIR) или ~/.codex ($CODEX_HOME), каталог над '
    'ним, файлы в нём по маске или подстановке, каталог плагинов или настройки Claude Code и Codex, где '
    'включён review-kit: так '
    'выключаются хуки third_party_guard и package_manager_guard и пропадает файл исключений '
    '(исключения вносит человек, а не агент). Это решает человек: если нужно, скажи пользователю, какую '
    'команду выполнить.'
)
REMOVE_PROJECT_REASON = (
    'Команда удаляет или переносит .claude проекта, файлы в нём по маске или подстановке или настройки '
    'Claude Code в нём, где включён review-kit: так выключаются хуки third_party_guard и '
    'package_manager_guard и пропадает файл исключений (исключения вносит человек, а не агент). Это решает '
    'человек: если нужно, скажи пользователю, какую команду выполнить.'
)
FIND_REASON = (
    'find может удалить или изменить настройки Claude Code, где включён review-kit, файл исключений, '
    '.claude или установленный review-kit: до действия (-delete, -exec) он доходит через условие, которое '
    'хук не вычисляет (-mtime, -size, -newer, -regex…), поэтому команда отклонена. Исключи эти файлы '
    '(-not -path \'./.claude/*\') или назови удаляемые файлы явно.'
)
PLUGIN_TEXT_REASON = (
    'Похоже, команда выключает или удаляет плагины Claude Code (plugin disable|uninstall|remove или plugin '
    'marketplace remove рядом с claude за обёрткой, которую хук не разбирает, или в коде): с --all, без имени '
    'или с именем, которого хук не знает. Если это затронет review-kit, выключатся хуки third_party_guard '
    'и package_manager_guard, поэтому команда отклонена. Если это только текст (документация, сообщение '
    'коммита, описание PR), перефразируй его или запиши файл через Write/Edit и передай путь; если плагин '
    'действительно нужно выключить, скажи пользователю, какую команду выполнить.'
)
REMOVE_ASK_REASON = (
    'Команда удаляет или переносит путь из подстановки в каталоге над ~/.claude ($HOME/$X): хук не видит, '
    'не окажется ли это ~/.claude с настройками и плагинами Claude Code, и отклоняет её. Назови путь явно '
    'или скажи пользователю, какую команду выполнить.'
)
ENV_REASON = (
    'Запись добавляет или меняет в env настроек Claude Code PATH, PYTHON* (PYTHONPATH, PYTHONUSERBASE…), '
    'LD_*/DYLD_* (LD_PRELOAD) (с ними python3 хуков third_party_guard и package_manager_guard может не '
    'запуститься или исполнить чужой код, и '
    'Claude Code пропустит действие без проверки), HOME или CLAUDE_CONFIG_DIR (другой ~/.claude с '
    'настройками и плагинами), GIT_DIR, GIT_WORK_TREE, GIT_CONFIG*, GIT_EXEC_PATH (git команды агента '
    'смотрит в другой репозиторий или с другими настройками), поэтому запись отклонена: менять окружение '
    'хуков решает человек. Если это нужно, скажи пользователю, что добавить в env настроек, — он внесёт '
    'сам.'
)
UNMODELED_REASON = (
    'Команда может изменить настройки Claude Code, где включён review-kit, файл исключений '
    '.claude/third-party-guard.json, установленный review-kit или каталог над ними (~/.claude, .claude, '
    'каталог плагинов), а хук её не разбирает (gawk -i inplace, yq -i, ed, vim -es, chmod, rename, '
    'tar --remove-files, zip -m, свой скрипт…), поэтому отклоняет её. Сделай правку настроек через '
    'Write или Edit — их хук проверяет целиком; если скрипт только читает, передай файл через stdin или '
    'копию; иначе скажи пользователю, какую команду выполнить.'
)
GIT_REASON = (
    'Команда git откатит настройки Claude Code, где включён review-kit, или файл исключений к другой '
    'версии (git reset --hard/checkout/restore/stash/checkout -f/switch -f): у настроек там review-kit не '
    'включён или они выключают хуки, файл исключений отличается, либо файла нет в целевой ревизии и git '
    'его удалит (git не ответил или ревизия в команде начинается с «-» или содержит пробелы — тоже). '
    'Поэтому команда отклонена: выключать хуки и менять исключения решает человек. Назови нужные пути '
    'явно, не задевая эти файлы, или скажи пользователю, какую команду выполнить.'
)
GIT_UNTRACKED_REASON = (
    'Команда git удалит неотслеживаемый файл: настройки Claude Code, где включён review-kit, или файл '
    'исключений не отслеживаются и попадают под git clean/stash -u/--all. Поэтому команда отклонена: '
    'выключать хуки и менять исключения решает человек. Назови нужные пути явно или скажи пользователю, '
    'какую команду выполнить. Чтобы git clean -fd и git stash -u не задевали локальные настройки, добавь '
    '.claude/settings.local.json в .gitignore.'
)
CODE_REASON = (
    'Код интерпретатора пишет в файл и упоминает настройки Claude Code (settings…, путь из частей с '
    '.claude или CLAUDE_CONFIG_DIR, либо команда идёт внутри .claude): хук не видит, что окажется в '
    'настройках, и отклоняет команду. Правку настроек делай через Write или Edit — их хук проверяет '
    'целиком; если код пишет только текст (описание PR, документацию), запиши его файлом через Write.'
)
CODEX_SWITCH_REASON = (
    'Действие выключает хуки review-kit в настройках Codex (config.toml в ~/.codex, $CODEX_HOME или .codex '
    'проекта): функция в features с hook или plugin в имени (hooks, plugins, codex_hooks) не true, у '
    'plugins."review-kit@…" (или plugins._default) enabled не true, его включённая запись пропала, или '
    'добавлена, изменена либо убрана запись hooks.state хуков review-kit (enabled, trusted_hash, '
    'trusted_content_hash: Codex не запускает хук, которому не доверяют, а запись в .codex проекта '
    'перекрывает доверие пользователя). Выключать хуки и менять доверие к ним решает человек, а не агент: '
    'если проверка мешает, скажи пользователю, что изменить.'
)
CODEX_UNCLEAR_REASON = (
    'Действие меняет настройки Codex (config.toml), а хук не смог разобрать, что в них окажется: содержимое '
    'не видно (результат другой команды, подстановка), TOML не читается или правку не удалось наложить на '
    'файл. В них хуки, плагины или review-kit, поэтому действие отклонено. Правь config.toml через Write или '
    'Edit с явными значениями, не трогая функции hooks и plugins в features, review-kit в plugins и его '
    'хуки в hooks.state; выключать хуки решает человек.'
)
CODEX_PLUGIN_REASON = (
    'Команда выключает или удаляет review-kit в Codex (codex plugin remove review-kit, codex plugin '
    'marketplace remove, codex features disable hooks, plugins, codex_hooks и другие функции с hook или '
    'plugin в имени): так выключаются хуки third_party_guard и '
    'package_manager_guard. Это решает человек, а не агент: если проверка мешает, объясни пользователю '
    'почему — он решит сам.'
)
HEREDOC_REASON = (
    'В команде есть heredoc с меткой, которую хук не разбирает, без строки-метки до конца команды или с '
    'подстановкой $(…) или `…` в теле под меткой без кавычек (её выполнит bash). Хук понимает только '
    "простую метку из букв, цифр и _ (<<EOF) или слово без пробелов в кавычках (<<'EOF', <<'MSG-END') и "
    "тело до строки, равной ей; <<\\EOF, <<E'O'P, <<E-P, << в ${…} он не разбирает. Что получит команда, "
    'не видно, а она называет .claude, настройки или плагины. Поэтому команда отклонена: возьми простую '
    "метку (для текста с $ — в кавычках, <<'EOF') и закрой heredoc или запиши файл через Write или Edit."
)
JOIN_REASON = (
    'В команде строка кончается на \\ (продолжение на следующей строке), а раньше в ней стоит #: если это '
    'комментарий, bash следующую строку не приклеит, а если # в кавычках — приклеит. Хук этого не различает, '
    'а команда называет .claude, настройки, плагины, выключатель хуков или пишет в файл окружения. Поэтому '
    'команда отклонена: убери # или \\ в конце строки или запиши файл через Write или Edit.'
)
WORDS_REASON = (
    'Хук не смог разобрать слова команды ни с комментариями, ни без них: незакрытая кавычка, \\ в самом '
    'конце, $\'…\' с \\\' внутри. Кавычки bash может прочесть иначе, чем хук, а команда называет .claude, '
    'настройки, плагины, выключатель хуков или пишет в файл окружения. Поэтому команда отклонена: закрой '
    'кавычки или запиши файл через Write или Edit.'
)
SEPARATOR_REASON = (
    'У find не виден конец аргументов -exec (-execdir, -ok, -okdir): вместо \\; или {} + там подстановка, '
    'переменная или $\'…\', которые bash может раскрыть в ;, или конца нет вовсе. Тогда действия после него '
    '(-delete, ещё -exec) относятся к find, а хук этого не видит. Команда называет .claude, настройки, '
    'плагины, выключатель хуков или пишет в файл окружения, поэтому отклонена: закончи -exec словом \\; или {} +.'
)
CODEX_MASK_REASON = (
    'Команда меняет или удаляет файл в .codex проекта или в ~/.codex ($CODEX_HOME), имя которого задано '
    'маской или подстановкой и может оказаться настройками Codex (config.toml или профиль '
    '<имя>.config.toml): так можно выключить хуки review-kit. Назови файл явно или правь его через Write '
    'или Edit.'
)
UNKNOWN_PATH_REASON = (
    'Команда пишет или удаляет путь из подстановки или переменной ($(…), `…`, $X, ${X:-…}), а он может '
    'оказаться настройками Claude Code или Codex или файлом исключений: имя из подстановки в .codex или '
    '$CODEX_HOME, config.toml, <имя>.config.toml, settings*.json или third-party-guard.json в каталоге из '
    'подстановки или путь целиком из подстановки, когда команда упоминает .claude, .codex, $CODEX_HOME или '
    '$CLAUDE_CONFIG_DIR, либо $CODEX_HOME, который в окружении хука не задан. Хук не видит, куда уйдёт '
    'запись, поэтому команда отклонена. Назови путь явно или правь файл через Write или Edit.'
)
LINK_REASON = (
    'Команда делает жёсткую ссылку (ln без -s, cp -l, rsync --link-dest) на файл исключений, настройки '
    'Claude Code или Codex или файл установленного review-kit: правка ссылки меняет сам файл в обход '
    'проверки. Поэтому команда отклонена; если нужна копия, сделай обычную (cp без -l).'
)
ENV_SWITCH_REASON = (
    'Действие записывает выключатель хуков (THIRD_PARTY_GUARD=off или PACKAGE_MANAGER_GUARD=off) в файл '
    'запуска оболочки или окружения (~/.bashrc, ~/.profile, ~/.zshrc и другие файлы запуска в домашнем '
    'каталоге, /etc/profile, /etc/profile.d, /etc/environment, .env, .env.*, .envrc): он выключит хуки '
    'third_party_guard и package_manager_guard в следующих сессиях. Выключать хуки решает человек, а не '
    'агент. Не обходи это другим инструментом: если проверка мешает, объясни пользователю почему — он '
    'решит сам.'
)
REASONS = {'heredoc': HEREDOC_REASON, 'join': JOIN_REASON, 'env-switch': ENV_SWITCH_REASON,
           'words': WORDS_REASON, 'separator': SEPARATOR_REASON,
           'codex-mask': CODEX_MASK_REASON, 'link': LINK_REASON,
           'unknown-path': UNKNOWN_PATH_REASON,
           'dir': DIR_REASON, 'mask': MASK_REASON, 'switch': SWITCH_REASON, 'unclear': SWITCH_ASK_REASON,
           'codex-switch': CODEX_SWITCH_REASON, 'codex-unclear': CODEX_UNCLEAR_REASON,
           'codex-plugin': CODEX_PLUGIN_REASON,
           'unseen': UNSEEN_REASON, 'plugin': PLUGIN_REASON, 'plugin-other': PLUGIN_ASK_REASON,
           'marketplace': MARKETPLACE_REASON, 'remove': REMOVE_REASON, 'remove-unseen': REMOVE_ASK_REASON,
           'remove-project': REMOVE_PROJECT_REASON, 'find': FIND_REASON, 'plugin-text': PLUGIN_TEXT_REASON,
           'env': ENV_REASON, 'unmodeled': UNMODELED_REASON, 'git': GIT_REASON,
           'git-untracked': GIT_UNTRACKED_REASON, 'code': CODE_REASON}


def bash_verdict(bash, cwd):
    """Решение по Bash-команде в каждом прочтении (BashText.readings: # — комментарий и нет) — строжайшее.
    Отказ words — только если слова не разобрались ни в одном прочтении."""
    readings = bash.readings
    unparsed = all(reading.unparsed_words for reading in readings)
    verdicts = []
    for reading in readings:
        verdict = ClaudeGuard(reading, cwd, unparsed).verdict()
        if verdict and verdict[0] == 'deny':
            return verdict
        verdicts.append(verdict)
    return strongest([verdict for verdict in verdicts if verdict])


def guard_claude(tool_name, tool_input, cwd, bash=None):
    """Файл исключений, каталог .claude, выключение хуков и плагина: ('deny', причина) или None.

    Внутренний вердикт ask («не уверен») — тоже отказ: правку .claude и ~/.claude ревью не видит,
    а пропуск без человека её бы не остановил. Вид неуверенности и выход для агента — в причине.
    """
    if tool_name == 'Bash':
        verdict = bash_verdict(bash or BashText(text_of(tool_input.get('command'))), cwd)
    elif tool_name == 'Delete':
        verdict = delete_verdict(tool_input, cwd)
    else:
        verdict = file_verdict(tool_name, tool_input, cwd)
    if not verdict:
        return None
    kind = verdict[1]
    if kind == 'config':
        if tool_name == 'Bash':
            return 'deny', 'Команда может изменить ' + CONFIG_REASON + BASH_CONFIG_HINT
        return 'deny', 'Действие меняет ' + CONFIG_REASON
    return 'deny', REASONS[kind]
