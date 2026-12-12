"""Защита файла исключений, каталога .claude, настроек и плагинов Claude Code для third_party_guard.

Исключения (.claude/third-party-guard.json) вносит человек, и выключать хуки решает он же:
агент не правит этот файл, не подменяет каталог .claude, не выключает хуки через
.claude/settings*.json, не выключает и не удаляет плагин review-kit и не пишет в каталог
плагинов. Проверка — страховка от небрежности, а не граница защиты.

Настройки проверяются по тому, что команда в них записывает: текст (echo, heredoc), источник
копии, результат sed. Если содержимое не видно (файл из подстановки, git show, curl), хук
спрашивает человека; отказ «выключает хуки» — только когда выключение найдено.
"""
import collections
import fnmatch
import json
import os
import re

from _common import (
    CONFIG_NAME, COPIERS, FILE_TOOLS, INTERPRETERS, SHELL_KEYWORDS, TAR_NAMES, VALUE_OPTIONS, WRITE_HINT, BashText,
    changed_texts, command_name, command_options, copy_parts, curl_outputs, expand_home, file_path_of,
    git_subcommand, option_values, parse_options, project_root, read_budgeted, resolve_in, tar_extract, text_of,
    unzip_extract, walk, within, wget_outputs,
)
from _sed import apply_sed, sed_commands, sed_reads_only, sed_script_and_files

# Файл исключений в Bash: с его именем допустимы только читающие и нейтральные команды, без
# записи в файл (кроме /dev/null); операторы ;, &&, ||, | между ними — любые.
READERS = {'cat', 'less', 'head', 'tail', 'jq', 'grep', 'rg', 'wc', 'ls', 'stat', 'file', 'diff',
           'sort', 'uniq', 'tr', 'cut', 'sed', 'find', 'python', 'python3', 'git', 'xargs'}
NEUTRAL_COMMANDS = {'echo', 'printf', 'true', 'false', 'test', '[', '[[', ':', 'cd', 'pushd', 'popd', 'pwd',
                    'read', 'done', 'fi', 'esac', '}'}
# git add и git commit файл не меняют: они только берут его в индекс и коммит.
GIT_READERS = {'grep', 'ls-files', 'check-ignore', 'diff', 'log', 'show', 'blame', 'status', 'add', 'commit'}
# Опции читающих команд, которые пишут в файл или запускают команду.
READER_WRITE_OPTIONS = {
    'less': ('-o', '-O', '--log-file', '--LOG-FILE', '+'), 'rg': ('--pre',), 'file': ('-C', '--compile'),
}
SORT_WRITE_OPTIONS = {'-o', '--output', '--compress-program'}
FIND_ACTIONS = ('-exec', '-execdir', '-ok', '-okdir', '-delete', '-fls', '-fprint')  # -fprint0, -fprintf тоже
INPLACE_EDITORS = {'sed', 'perl'}
GIT_RESTORERS = {'checkout', 'restore', 'apply', 'stash', 'reset'}
REMOVERS = {'rm', 'rmdir', 'unlink', 'shred', 'truncate'}
UNKNOWN_NAME = set('*?[{$`')  # имя в .claude по маске или из подстановки: может оказаться файлом исключений
SETTINGS_NAME = 'settings*.json'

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
# Путь к настройкам в коде интерпретатора (python3 -c "open('.claude/settings.json', 'w')…").
SETTINGS_IN_CODE = re.compile(r'''\.claude/settings[^'"\s/]{0,40}\.json''', re.I)
PLUGINS_IN_CODE = re.compile(r'''\.claude/plugins(?:/|['"\s]|$)''', re.I)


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
    name, args = command_name(words[index:])
    if os.path.basename(words[index]) != name:
        return False
    if name in NEUTRAL_COMMANDS:
        return True
    if name not in READERS:
        return False
    if name == 'xargs':
        _, _, rest = parse_options(['xargs'] + args, *VALUE_OPTIONS['xargs'], stop_at_positional=True)
        return reads_only(args[rest - 1:]) if rest - 1 < len(args) else True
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


def disables_plugin(name, args):
    """claude plugin disable|uninstall|remove review-kit[@каталог] или --all/-a: 'plugin';
    claude plugin marketplace remove|rm <каталог>: 'marketplace' — какие плагины в каталоге, хук не
    знает, а review-kit ставится из каталога плагинов; None — команда плагин не выключает."""
    if name != 'claude' or args[:1] not in (['plugin'], ['plugins']) or len(args) < 2:
        return None
    action, rest = args[1], args[2:]
    if action == 'marketplace':
        return 'marketplace' if rest[:1] and rest[0] in MARKETPLACE_ACTIONS else None
    if action in PLUGIN_ACTIONS and any(
            a in ('--all', '-a') or a.lower() == PLUGIN_NAME or a.lower().startswith(PLUGIN_NAME + '@') for a in rest):
        return 'plugin'
    return None


# ---------- пути .claude, настроек и плагинов ----------

def is_claude_dir(word):
    """Каталог .claude (в любом регистре) сам по себе: .claude, ./.claude/, x/.claude, .claude/."""
    return os.path.basename(os.path.normpath(word)).lower() == '.claude'


def inside_claude_dir(word):
    return '.claude' in os.path.normpath(word).lower().split('/')


def is_relative(word):
    return not word.startswith(('/', '~', '$'))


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


def in_plugin_dir(path, dirs=None):
    real = os.path.realpath(path)
    return any(within(real, d) for d in (dirs or plugin_dirs()))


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
    try:
        data = json.loads(text.lstrip('﻿'))
    except (ValueError, RecursionError):
        data = None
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


def settings_change(before, after):
    """'deny' — запись выключает хуки, 'ask' — непонятное значение, None — проходит."""
    old, _ = disabling_settings(before)
    new, understood = disabling_settings(after)
    if new - old:
        return 'deny'
    return None if understood else 'ask'


def producer_verdict(text):
    """Содержимое не видно, виден только текст команды, которая его делает (jq …, sed …):
    'deny', если в нём выключение хуков, иначе 'unseen'."""
    lowered = text.lower()
    words = set(re.findall(r'[a-z]+', lowered))
    if GUARD_SWITCH.search(text) or ('disableallhooks' in lowered and 'true' in words) \
            or (PLUGIN_NAME in lowered and 'false' in words):
        return 'deny'
    return 'unseen'


# Источник содержимого записи: ('text', текст), ('files', [абсолютные пути; None — путь неизвестен]),
# ('sed', (вызов sed, команды)), ('producer', текст команды) — содержимое не видно, виден текст команды.
Content = collections.namedtuple('Content', 'kind value')


class ClaudeGuard:
    """Что Bash-команда делает с .claude, настройками, файлом исключений и плагинами."""

    def __init__(self, bash, cwd):
        self.bash, self.cwd = bash, os.path.realpath(cwd)
        self.project = project_root(self.cwd, self.cwd)
        self.plugin_dirs, self.config_dir = plugin_dirs(), config_dir()
        self.user_dir = os.path.realpath(expand_home('~/.claude'))
        self.written = {}  # путь -> Content: что команда записала раньше (для cp/mv этого файла)
        self.verdicts = []  # (решение, вид): config, dir, mask, plugin, marketplace, switch, unseen, unclear

    def verdict(self):
        command = self.bash.command
        lowered = command.lower()
        if not any(word in lowered for word in ('claude', 'settings', 'plugins', CONFIG_NAME)) \
                and not inside_claude_dir(self.cwd):
            return None  # ни .claude, ни настроек, ни плагинов, ни файла исключений в команде нет
        commands = self.bash.with_shell_bodies
        if CONFIG_NAME in lowered and not all(reads_only(c.words) and not c.outputs for c in commands):
            self.verdicts.append(('deny', 'config'))
        in_claude, previous, stack, inherited = False, False, [], None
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
        return strongest(self.verdicts)

    # Одна простая команда: её записи и что она отдаёт дальше по конвейеру.

    def command(self, simple, name, args, cwd, in_claude, inherited):
        disabled = disables_plugin(name, args)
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
        elif name in REMOVERS or (name == 'find' and any(a.startswith(FIND_ACTIONS) for a in args)):
            for arg in args:
                if not arg.startswith('-') and self.plugins(arg, cwd, in_claude):
                    self.verdicts.append(('deny', 'plugin'))
        elif name in INTERPRETERS and WRITE_HINT.search(' '.join(args)):
            code = ' '.join(args)
            if PLUGINS_IN_CODE.search(code):
                self.verdicts.append(('deny', 'plugin'))
            for match in SETTINGS_IN_CODE.finditer(code):
                self.write(match.group(0), cwd, in_claude, Content('producer', code))
        return output

    def output(self, name, args, stdin, simple, cwd):
        """Что команда пишет в stdout: Content или None (ничего важного)."""
        if name in ('echo', 'printf'):
            text = ' '.join(a for a in args if not (name == 'echo' and a in ('-n', '-e', '-E')))
            return Content('producer', text) if '$' in text or '`' in text else Content('text', text)
        if name in ('cat', 'head', 'tail', 'tee', 'sponge'):
            files = [f for f in parse_options([name] + args, *VALUE_OPTIONS.get(name, ('', ())))[1] if f != '-']
            if name in ('cat', 'head', 'tail') and files:
                return files_content(files, cwd)
            return stdin
        if name in ('true', ':', ''):
            return Content('text', '')
        return Content('producer', ' '.join(simple.words))

    def write(self, word, cwd, in_claude, content, append=False):
        """Запись в word: что она задевает и, для настроек, что в них окажется."""
        absolute = resolve_in(word, cwd)
        if self.plugins(word, cwd, in_claude):
            self.verdicts.append(('deny', 'plugin'))
            return
        kind = self.claude_target(word, absolute, in_claude)
        if kind == 'settings':
            self.verdicts.append(self.settings(absolute or word, content, append))
        elif kind:
            self.verdicts.append(('deny', kind))
        if absolute:
            self.written[absolute] = content

    def claude_target(self, word, absolute, in_claude):
        """Что в .claude задевает запись: config, settings, mask, dir или None.

        mask — имя по маске или из подстановки внутри .claude: может оказаться файлом исключений
        или настройками. dir — сам каталог .claude (копия в него, перенос, распаковка).
        """
        path = absolute or word
        inside = inside_claude_dir(path) or (absolute is None and in_claude and is_relative(word))
        if absolute and not inside and either(is_settings_file, absolute):
            return 'settings'  # $CLAUDE_CONFIG_DIR/settings.json
        if not inside:
            return None
        if UNKNOWN_NAME & set(word):
            return 'mask'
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
        """Каталог .claude, подмена которого задевает проект или пользователя: в проекте сессии,
        ~/.claude или $CLAUDE_CONFIG_DIR. Неизвестный путь — защищённый."""
        if not os.path.isabs(claude_dir):
            return True
        real = os.path.realpath(claude_dir)
        return within(real, self.project) or real in (self.user_dir, self.config_dir)

    def plugins(self, word, cwd, in_claude):
        """Путь в каталоге плагинов (~/.claude/plugins, $CLAUDE_CONFIG_DIR/plugins)."""
        absolute = resolve_in(word, cwd)
        if absolute:
            return in_plugin_dir(absolute, self.plugin_dirs)
        normal = os.path.normpath(word).lower().split('/')
        return any(a == '.claude' and b == 'plugins' for a, b in zip(normal, normal[1:])) \
            or (in_claude and is_relative(word) and normal[0] == 'plugins')

    def settings(self, path, content, append):
        """(решение, вид) для записи content в настройки path."""
        before = read_budgeted(path) if os.path.isabs(path) else ''
        if content and content.kind == 'sed':
            return self.sed_settings(before, *content.value)
        text = self.text(content, set())
        if text is None:
            verdict = producer_verdict(self.producer_text(content))
            return ('deny', 'switch') if verdict == 'deny' else ('ask', 'unseen')
        change = settings_change(before, before + text if append else text)
        return (change, 'switch' if change == 'deny' else 'unclear') if change else (None, None)

    def sed_settings(self, before, call, commands):
        after = apply_sed(before, commands, call.extended) if commands is not None and not call.unmodeled else None
        if after is None:
            verdict = producer_verdict(' '.join(call.scripts))
            return ('deny', 'switch') if verdict == 'deny' else ('ask', 'unseen')
        change = settings_change(before, after)
        return (change, 'switch' if change == 'deny' else 'unclear') if change else (None, None)

    def text(self, content, seen):
        """Текст содержимого или None, если его не видно."""
        if content is None:
            return None
        if content.kind == 'text':
            return content.value
        if content.kind != 'files':
            return None
        texts = []
        for absolute in content.value:
            if absolute in self.written and absolute not in seen:
                text = self.text(self.written[absolute], seen | {absolute})
            elif absolute == '/dev/null':
                text = ''
            elif absolute and os.path.isfile(absolute) and os.access(absolute, os.R_OK):
                text = read_budgeted(absolute)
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
        if content.kind == 'files':
            return ' '.join(self.producer_text(self.written.get(path), depth + 1) for path in content.value)
        return ''

    def inplace(self, name, args, cwd, in_claude):
        files = [a for a in args if not a.startswith('-')]
        call = sed_script_and_files(args) if name == 'sed' else None
        if call:
            files = call.files
            commands = [sed_commands(s) for s in call.scripts]
            commands = None if any(c is None for c in commands) else [c for cs in commands for c in cs]
        for word in files:
            content = Content('sed', (call, commands)) if call else Content('producer', ' '.join([name] + args))
            self.write(word, cwd, in_claude, content)

    def copy(self, name, args, cwd, in_claude):
        sources, target, _, into_dir = copy_parts(name, [name] + args)
        if not target:
            return
        if name == 'mv':
            for source in sources:
                absolute = resolve_in(source, cwd)
                if self.plugins(source, cwd, in_claude):
                    self.verdicts.append(('deny', 'plugin'))
                elif is_claude_dir(absolute or source) and self.protected(absolute or source):
                    self.verdicts.append(('deny', 'dir'))  # mv .claude x: каталог .claude уходит целиком
        destination = resolve_in(target, cwd)
        into_dir = into_dir or target.endswith('/') or bool(destination and os.path.isdir(destination))
        if into_dir:
            if self.claude_target(target, destination, in_claude) == 'dir' or self.plugins(target, cwd, in_claude):
                self.write(target, cwd, in_claude, files_content(sources, cwd))  # копия в сам .claude
            for source in sources:
                self.write(os.path.join(target, os.path.basename(source.rstrip('/'))), cwd, in_claude,
                           files_content([source], cwd))
        else:
            self.write(target, cwd, in_claude, files_content(sources, cwd))

    def directory(self, word, cwd, in_claude):
        """Распаковка в каталог word: в .claude или в каталог плагинов — подмена."""
        absolute = resolve_in(word, cwd)
        if self.plugins(word, cwd, in_claude):
            self.verdicts.append(('deny', 'plugin'))
        elif inside_claude_dir(absolute or word) or (absolute is None and in_claude and is_relative(word)):
            if self.protected(absolute or word):
                self.verdicts.append(('deny', 'dir'))

    def git(self, args, cwd, in_claude):
        """git checkout/restore/reset/stash/apply: каталог .claude целиком, маска, файл исключений — deny;
        настройки — ask (что окажется в файле, не видно); другие файлы и git restore --staged — проходят."""
        options, sub = git_subcommand(['git'] + args)
        if not sub or sub[0] not in GIT_RESTORERS:
            return
        flags = set(sub[1:])
        if sub[0] == 'restore' and flags & {'--staged', '-S'} and not flags & {'--worktree', '-W'}:
            return  # только индекс: файлы в рабочем каталоге не меняются
        directories = option_values(options, '-C')
        base = resolve_in(directories[-1], cwd) if directories else cwd
        base_in_claude = in_claude if not directories else inside_claude_dir(directories[-1]) or (
            in_claude and is_relative(directories[-1]))
        paths = [a for a in sub[1:] if not a.startswith('-')]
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
    if in_plugin_dir(path):
        return 'deny', 'plugin'
    if not either(is_settings_file, path):
        return None
    result = None
    for old, new in changed_texts(tool_name, tool_input, path):
        change = settings_change(old, new)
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
    'git add/commit и т. п.) без записи в файл; если имя попало в текст другой команды (описание PR), '
    'перефразируй.'
)
DIR_REASON = (
    'Команда может изменить каталог .claude целиком (переносит его, копирует или распаковывает в него, '
    'восстанавливает из git): в нём файл исключений хуков third_party_guard и package_manager_guard '
    '(исключения вносит человек, а не агент) и настройки Claude Code (выключать хуки решает человек). '
    'Отдельный файл в .claude, кроме third-party-guard.json и settings*.json, правь по имени.'
)
MASK_REASON = (
    'Команда может изменить файл в .claude, имя которого задано маской или подстановкой: так можно '
    'задеть файл исключений .claude/third-party-guard.json (исключения вносит человек, а не агент) или '
    'настройки settings*.json. Назови файл явно.'
)
SWITCH_REASON = (
    'Действие выключает хуки через настройки Claude Code (settings*.json): переключатель THIRD_PARTY_GUARD '
    'или PACKAGE_MANAGER_GUARD, "disableAllHooks": true или false у review-kit в enabledPlugins. '
    'Выключать хуки third_party_guard и package_manager_guard решает человек, а не агент. Не обходи это '
    'другим инструментом: если проверка мешает, объясни пользователю почему — он решит сам.'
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
    'меняет каталог плагинов Claude Code (~/.claude/plugins): так выключаются хуки third_party_guard и '
    'package_manager_guard. Это решает человек, а не агент: если проверка мешает, объясни пользователю '
    'почему — он решит сам.'
)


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
    reason = {'dir': DIR_REASON, 'mask': MASK_REASON, 'switch': SWITCH_REASON, 'unclear': SWITCH_ASK_REASON,
              'unseen': UNSEEN_REASON, 'plugin': PLUGIN_REASON, 'marketplace': MARKETPLACE_REASON}[kind]
    return decision, reason
