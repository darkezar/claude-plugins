"""Движок sed для хука third_party_guard: что sed-скрипт пишет и что он вставит в файл.

Разбирает скрипт (s, a/i/c, адреса), переводит образцы BRE/ERE в регулярки Python и моделирует
построчную замену на тексте файла. Чего не моделирует — возвращает None: тогда хук спрашивает
человека, а не пропускает команду.
"""
import collections
import re

from _common import MAX_SCAN, OverBudget, TooLarge, command_options, option_values

SED_ADDRESS = re.compile(r'''\s*(?:\d+(?:~\d+)?|\$|/(?:\\.|[^/\\\n])*/[IM]{0,2}|\\(.)(?:\\.|(?!\1).)*\1[IM]{0,2})''')
SED_STEP = re.compile(r'\s*[+~]\d+')
SED_FLAGS = re.compile(r'[^;\n}]*')
SED_LABEL = re.compile(r'[^;\n]*')
SED_SIMPLE = 'dDpPnNgGhHxlqQ=zF'
# Команды, после которых моделирование построчной замены остаётся верным: они только удаляют
# или печатают строки. N, D, G, H, x, n и переходы меняют, к чему применится s, — тогда ask.
SED_HARMLESS = 'dpl=qQzF'
# Перебор регулярки при неудаче растёт как длина строки в степени (число неограниченных повторов
# *, +, {n,} плюс один). Замер на Python 3.12: (.*)(.*)Z — 1 с на строке в 1000 знаков и больше 5 с
# на 2000, .*Z — 0,02 с на 8000. Если оценка суммы по строкам больше MAX_SED_COST (порядка
# секунды и больше), замена не запускается: это тот же исход, что и у бюджета времени (OverBudget,
# ask), только без ожидания.
MAX_SED_COST = 10 ** 9
# -z/--null-data и -s/--separate меняют, что sed считает строкой: построчная модель им не верна.
UNMODELED_OPTIONS = {'-z', '--null-data', '-s', '--separate'}
MODELED_FLAGS = re.compile(r'[gpIi]*')
# Образец без особых знаков BRE и ERE — просто строка: если её нет в файле, замена ничего не меняет.
PLAIN_PATTERN = re.compile(r'[^\\.\[\]*^$+?(){}|]*')
POSIX_CLASSES = {'alpha': 'a-zA-Z', 'digit': '0-9', 'alnum': 'a-zA-Z0-9', 'upper': 'A-Z', 'lower': 'a-z',
                 'space': r' \t\n\r\f\v', 'blank': r' \t', 'xdigit': '0-9A-Fa-f'}


# ---------- пишет ли sed в файл (для читающих команд) ----------

def skip_delimited(script, start, delimiter):
    """Индекс после закрывающего delimiter (с учётом \\-экранирования), начиная со start."""
    i = start
    while i < len(script) and script[i] != delimiter:
        i += 2 if script[i] == '\\' else 1
    return i + 1


def sed_script_writes(script):
    """В скрипте sed есть запись в файл или запуск команды: w, W, e или флаг w/e у s///."""
    i, size = 0, len(script)
    while i < size:
        char = script[i]
        if char == '/' or (char == '\\' and i + 1 < size):  # адрес /re/ или \%re%
            i = skip_delimited(script, i + 1, '/') if char == '/' else skip_delimited(script, i + 2, script[i + 1])
        elif char in 'wWe':
            return True
        elif char in 'sy' and i + 1 < size:
            delimiter = script[i + 1]
            i = skip_delimited(script, skip_delimited(script, i + 2, delimiter), delimiter)
            while i < size and script[i] not in ';\n}':
                if char == 's' and script[i] in 'we':
                    return True
                i += 1
        elif char in 'aic':  # текст до конца строки
            newline = script.find('\n', i)
            i = size if newline < 0 else newline + 1
        elif char in 'rRbtTv:':  # имя файла или метка
            while i < size and script[i] not in ';\n':
                i += 1
        else:
            i += 1
    return False


def sed_reads_only(args):
    options, positional, _ = command_options('sed', ['sed'] + args)
    names = {name for name, _ in options}
    if names & {'-i', '--in-place'}:
        return False
    if '--sandbox' in names:
        return True  # sed сам запрещает w, e и r
    if names & {'-f', '--file'}:
        return False  # скрипт из файла не видно
    scripts = option_values(options, '-e', '--expression') or positional[:1]
    return not any(sed_script_writes(script) for script in scripts)


# ---------- разбор скрипта ----------

def sed_split(script, position, delimiter):
    """Часть s-команды до неэкранированного разделителя: (текст, позиция после) или None."""
    part = []
    while position < len(script):
        char = script[position]
        if char == '\\' and position + 1 < len(script):
            following = script[position + 1]
            part.append(following if following in (delimiter, '/') else '\\' + following)
            position += 2
            continue
        if char == delimiter:
            return ''.join(part), position + 1
        if char == '\n':
            return None
        part.append(char)
        position += 1
    return None


def sed_commands(script):
    """Команды sed-скрипта: ('s', образец, замена, флаги, адрес), ('text', текст), (буква, адрес).

    Адрес — текст адреса ('' — все строки). None — в скрипте есть то, что хук не разбирает
    (r/w/e/y, неизвестная команда): содержимое не видно.
    """
    result, position, size = [], 0, len(script)
    while position < size:
        if script[position] in ' \t\n;{}':
            position += 1
            continue
        start = position
        for _ in range(2):
            match = SED_ADDRESS.match(script, position)
            if not match or not match.group(0).strip():
                break
            position = match.end()
            if script[position:position + 1] == ',':
                position += 1
                step = SED_STEP.match(script, position)
                if step:
                    position = step.end()
                    break
            else:
                break
        while position < size and script[position] in ' \t!':
            position += 1
        address = script[start:position].strip()
        if position >= size:
            break
        command = script[position]
        if command == 's' and position + 1 < size:
            delimiter = script[position + 1]
            pattern = sed_split(script, position + 2, delimiter)
            replacement = pattern and sed_split(script, pattern[1], delimiter)
            if not replacement:
                return None
            flags = SED_FLAGS.match(script, replacement[1])
            result.append(('s', pattern[0], replacement[0], flags.group(0).strip(), address))
            position = flags.end()
        elif command in 'aic':
            end = position + 1
            while True:
                newline = script.find('\n', end)
                if newline < 0 or script[newline - 1] != '\\':
                    break
                end = newline + 1
            end = size if newline < 0 else newline
            text = script[position + 1:end].lstrip()
            result.append(('text', (text[1:] if text.startswith('\\') else text).replace('\\\n', '\n')))
            position = end
        elif command in SED_SIMPLE or command in 'btT:':
            result.append((command, address))
            position = SED_LABEL.match(script, position + 1).end() if command in 'btT:' else position + 1
        else:
            return None  # r, w, e, y и прочее: содержимое не видно
    return result


SedCall = collections.namedtuple('SedCall', 'scripts files extended unmodeled')


def sed_script_and_files(args):
    """SedCall: скрипты, файлы, ERE ли и опция, с которой модель неверна (-z, -s; '' — нет).

    None — скрипт из файла (-f). BSD-форма sed -i '' 's/…/' файл: пустой суффикс — не скрипт.
    """
    args = [a for k, a in enumerate(args) if not (a == '' and k and args[k - 1] == '-i')]
    options, positional, _ = command_options('sed', ['sed'] + args)
    names = {name for name, _ in options}
    if names & {'-f', '--file'}:
        return None
    scripts = option_values(options, '-e', '--expression')
    files = positional if scripts else positional[1:]
    unmodeled = next(iter(sorted(names & UNMODELED_OPTIONS)), '')
    return SedCall(scripts or positional[:1], files, bool(names & {'-E', '-r', '--regexp-extended'}), unmodeled)


# ---------- модель замены ----------

def sed_bracket(pattern, start):
    """Скобочное выражение [...] с позиции start: (регулярка Python, позиция после) или None."""
    position = start + 1
    if pattern[position:position + 1] == '^':
        position += 1
    if pattern[position:position + 1] == ']':
        position += 1
    while position < len(pattern) and pattern[position] != ']':
        if pattern.startswith('[:', position):
            close = pattern.find(':]', position)
            if close < 0:
                return None
            position = close + 2
        else:
            position += 1
    if position >= len(pattern):
        return None
    body, parts, cursor = pattern[start + 1:position], [], 0
    for match in re.finditer(r'\[:(\w+):\]', body):
        if match.group(1) not in POSIX_CLASSES:
            return None
        parts.append(body[cursor:match.start()].replace('\\', '\\\\').replace('[', '\\['))
        parts.append(POSIX_CLASSES[match.group(1)])
        cursor = match.end()
    parts.append(body[cursor:].replace('\\', '\\\\').replace('[', '\\['))
    return '[' + ''.join(parts) + ']', position + 1


def sed_regex(pattern, extended, ignore_case=False):
    """Образец sed (BRE или ERE) как регулярка Python; None — перевести нельзя.

    Квантификатор после группы и обратные ссылки в образце не моделируем: в Python нет таймаута
    регулярки, а катастрофический перебор уронил бы хук по таймауту, то есть пропустил бы команду.
    """
    if re.search(r'\)[*+?{]|\\\)\\?[*+?{]|\\[1-9]', pattern):
        return None
    out, position, size = [], 0, len(pattern)
    while position < size:
        char = pattern[position]
        if char == '\\' and position + 1 < size:
            following = pattern[position + 1]
            if following in '(){}+?|':
                out.append(following if not extended else '\\' + following)
            elif following.isdigit() or following in 'wWsSbB':
                out.append('\\' + following)
            elif following in 'nt':
                out.append({'n': '\n', 't': '\t'}[following])
            elif following in '<>':
                out.append(r'\b')
            elif following.isalpha():
                return None  # \U, \x41 и прочее GNU: не моделируем
            else:
                out.append(re.escape(following))
            position += 2
            continue
        if char == '[':
            bracket = sed_bracket(pattern, position)
            if bracket is None:
                return None
            out.append(bracket[0])
            position = bracket[1]
            continue
        if not extended and char in '(){}+?|':
            out.append('\\' + char)
        elif char == '*' and not extended and (not out or out[-1] in ('^', '\\(')):
            out.append(r'\*')
        else:
            out.append(char)
        position += 1
    try:
        return re.compile(''.join(out), re.I if ignore_case else 0)
    except (re.error, OverflowError, RecursionError):
        return None


def check_cost(regex, lines):
    """Оценка перебора регулярки по строкам больше MAX_SED_COST — OverBudget: не уложится в бюджет."""
    power = unbounded_repeats(regex.pattern) + 1
    if power > 1 and sum(len(line) ** power for line in lines) > MAX_SED_COST:
        raise OverBudget(f'перебор регулярки sed {regex.pattern[:60]!r} на длинных строках')


def unbounded_repeats(regex):
    """Число неограниченных повторов (*, +, {n,}) в регулярке Python вне скобочных выражений."""
    count, position, size = 0, 0, len(regex)
    while position < size:
        char = regex[position]
        if char == '\\':
            position += 2
            continue
        if char == '[':
            position += 1
            if regex[position:position + 1] == '^':
                position += 1
            if regex[position:position + 1] == ']':
                position += 1
            while position < size and regex[position] != ']':
                position += 2 if regex[position] == '\\' else 1
        elif char in '*+' or (char == '{' and re.match(r'\{\d*,\}', regex[position:position + 12])):
            count += 1
        position += 1
    return count


def sed_replacement(replacement):
    """Замена sed как функция для re.sub; None — в ней то, что хук не моделирует (\\U, \\L…)."""
    parts, position = [], 0  # строка — текст, число — группа (0 — всё совпадение, &)
    while position < len(replacement):
        char = replacement[position]
        if char == '&':
            parts.append(0)
        elif char == '\\' and position + 1 < len(replacement):
            following = replacement[position + 1]
            position += 1
            if following.isdigit():
                parts.append(int(following))
            elif following in 'nt':
                parts.append({'n': '\n', 't': '\t'}[following])
            elif following in 'ULulE':
                return None
            else:
                parts.append(following)
        else:
            parts.append(char)
        position += 1
    return lambda match: ''.join(match.group(p) or '' if isinstance(p, int) else p for p in parts)


def sed_line_filter(address, extended, lines):
    """Номера строк (с 0), к которым применится команда; None — адрес не моделируем."""
    if not address:
        return lambda index, line: True
    if re.fullmatch(r'\d+', address):
        return lambda index, line: index == int(address) - 1
    if address == '$':
        return lambda index, line: index == len(lines) - 1
    match = re.fullmatch(r'/((?:\\.|[^/\\])*)/(I?)', address)
    regex = match and sed_regex(match.group(1).replace('\\/', '/'), extended, bool(match.group(2)))
    if not regex:
        return None
    check_cost(regex, lines)
    return lambda index, line: bool(regex.search(line))


def apply_sed(text, commands, extended):
    """Текст после sed-скрипта: построчные замены s; None — смоделировать нельзя.

    Замену, перебор которой на этом файле заведомо не уложится в бюджет времени (MAX_SED_COST),
    хук не запускает: OverBudget, как при исчерпании бюджета.
    """
    if len(text) > MAX_SCAN:
        raise TooLarge(len(text))
    lines = text.split('\n')
    for command in commands:
        if command[0] == 'text':
            continue
        if command[0] != 's':
            if command[0] not in SED_HARMLESS:
                return None
            continue
        _, pattern, replacement, flags, address = command
        if not MODELED_FLAGS.fullmatch(flags):
            return None  # N-е вхождение, w файл, e, m — не моделируем
        ignore_case = 'I' in flags or 'i' in flags
        if pattern and not ignore_case and PLAIN_PATTERN.fullmatch(pattern) and pattern not in text:
            continue  # строки нет в файле: замена ничего не меняет, регулярку не собираем
        regex = sed_regex(pattern, extended, ignore_case)
        replace = sed_replacement(replacement)
        selected = sed_line_filter(address, extended, lines)
        if regex is None or replace is None or selected is None:
            return None
        check_cost(regex, lines)
        count = 0 if 'g' in flags else 1
        lines = [regex.sub(replace, line, count=count) if selected(index, line) else line
                 for index, line in enumerate(lines)]
    return '\n'.join(lines)
