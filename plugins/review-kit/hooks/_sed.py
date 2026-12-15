"""Движок sed для хуков review-kit: что sed-скрипт пишет и что окажется в файле после sed -i.

Разбирает скрипт (s, a/i/c, d, p, q, адреса), переводит образцы BRE/ERE (и perl для perl -pi) в
регулярки Python и моделирует sed построчно на тексте файла (perl — по записям $_ вместе с \\n).
Чего не моделирует — возвращает None: тогда хук спрашивает человека, а не пропускает команду.
"""
import collections
import re

from _common import MAX_SCAN, SlowRegex, TooLarge, alarm_usable, command_options, option_values, time_budget

SED_ADDRESS = re.compile(r'''\s*(?:\d+(?:~\d+)?|\$|/(?:\\.|[^/\\\n])*/[IM]{0,2}|\\(.)(?:\\.|(?!\1).)*\1[IM]{0,2})''')
SED_STEP = re.compile(r'\s*[+~]\d+')
SED_FLAGS = re.compile(r'[^;\n}]*')
SED_LABEL = re.compile(r'[^;\n]*')
SED_SIMPLE = 'dDpPnNgGhHxlqQ=zF'
# Команды, которые модель повторяет: d, p, q, Q, z, = (и s, a, i, c). N, D, G, H, x, n, l, F и
# переходы меняют, к чему применится s, или что выйдет в файл, — тогда ask.
SED_MODELED = 'dpqQz='
# Перебор регулярки при неудаче растёт как длина строки в степени (число неограниченных повторов
# «любого знака» .*, .+, .{n,} плюс один). Замер на Python 3.12: (.*)(.*)Z — 1 с на строке в 1000
# знаков и больше 5 с на 2000, .*Z — 0,02 с на 8000. Повторы класса ([a-z]+, [^"]*, \s*) и литерала
# ( +) в обычной замене линейны и в оценку не входят. Если оценка суммы по строкам под адресом
# больше MAX_SED_COST (порядка секунды и больше), замена не запускается (SlowRegex, ask). Строки без
# литерального начала образца (<script в <script.*</script>) перебор проходит за линейное время и в
# оценку не входят. Всё остальное, что всё же окажется долгим, останавливает внутренний бюджет
# SED_SECONDS; без SIGALRM (Windows, не главный поток) его нет, и поток-сторож не прервёт re, который
# держит GIL: тогда регулярка с ненулевой оценкой не запускается вовсе.
MAX_SED_COST = 10 ** 9
SED_SECONDS = 1.0  # одна модель sed (из общего бюджета хука 2,5 с): дольше — ask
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
    """Команды sed-скрипта: ('s', образец, замена, флаги, адрес), ('text', текст, a|i|c, адрес),
    (буква, адрес).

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
            result.append(('text', (text[1:] if text.startswith('\\') else text).replace('\\\n', '\n'),
                           command, address))
            position = end
        elif command in SED_SIMPLE or command in 'btT:':
            result.append((command, address))
            position = SED_LABEL.match(script, position + 1).end() if command in 'btT:' else position + 1
        else:
            return None  # r, w, e, y и прочее: содержимое не видно
    return result


# records — как perl делит текст на записи: None — sed (строка без \n), 'newline' — perl -p ($_ вместе
# с \n), 'chomp' — perl -pl (\n снят, при выводе добавляется к каждой записи).
SedCall = collections.namedtuple('SedCall', 'scripts files extended unmodeled quiet records', defaults=(None,))
# Скрипт только отбирает строки (d, p, q, Q, =; без s, a/i/c, w, r, e, y): в файл он ничего не добавляет.
SELECTING = 'dpqQ='


def only_selects(commands):
    """Скрипт sed (список команд sed_commands) только удаляет или печатает строки."""
    return bool(commands) and all(command[0] in SELECTING for command in commands)


def sed_script_and_files(args):
    """SedCall: скрипты, файлы, ERE ли, опция, с которой модель неверна (-z, -s; '' — нет), и
    -n (или #n в начале скрипта): в файл идёт только напечатанное p.

    None — скрипт из файла (-f). BSD-форма sed -i '' 's/…/' файл: пустой суффикс — не скрипт.
    """
    args = [a for k, a in enumerate(args) if not (a == '' and k and args[k - 1] == '-i')]
    options, positional, _ = command_options('sed', ['sed'] + args)
    names = {name for name, _ in options}
    if names & {'-f', '--file'}:
        return None
    expressions = option_values(options, '-e', '--expression')
    scripts = expressions or positional[:1]
    files = positional if expressions else positional[1:]
    unmodeled = next(iter(sorted(names & UNMODELED_OPTIONS)), '')
    quiet = bool(names & {'-n', '--quiet', '--silent'}) or bool(scripts and re.match(r'#n(?:\n|$)', scripts[0]))
    return SedCall(scripts, files, bool(names & {'-E', '-r', '--regexp-extended'}), unmodeled, quiet)


# ---------- perl -pi -e 's/…/…/' ----------
# Простые замены perl моделируются тем же движком, что sed, в диалекте perl (sed_regex и
# sed_replacement с perl=True): запись $_ — строка вместе с \n (с -l — без него). Флаги e/ee/x/s/m,
# переменные в образце или замене, \U/\L, другие опции (-0, -n, -a, -l с числом) и любой другой
# код — None: хук спрашивает человека.

PERL_FLAGS = re.compile(r'[gi]*')
PERL_DELIMITER = re.compile(r'[^\w\s{}()\[\]<>\\]')


def perl_inplace(args):
    """(SedCall, команды) для perl -pi -e 's/a/b/g; s#c#d#' файлы…; None — не только такие замены."""
    code, files, printing, inplace, chomp, index = [], [], False, False, False, 0
    while index < len(args):
        arg = args[index]
        index += 1
        if arg == '--':
            files += args[index:]
            break
        if not arg.startswith('-') or arg == '-':
            if not code:
                return None  # perl скрипт.pl: код в файле
            files.append(arg)
            continue
        for position, letter in enumerate(arg[1:], 1):
            if letter == 'i':
                inplace = True
                break  # -i.bak: дальше — суффикс копии
            if letter in 'eE':
                value = arg[position + 1:] or (args[index] if index < len(args) else None)
                if value is None:
                    return None
                index += 0 if arg[position + 1:] else 1
                code.append(value)
                break
            if letter == 'p':
                printing = True
            elif letter == 'l':
                chomp = True  # -l без числа: \n снимается и добавляется при выводе; -l0 — ниже None
            elif letter != 'w':
                return None  # -n, -0, -a, -F, -M, -s, -x…: построчной модели не соответствует
    if not (printing and inplace and code and files):
        return None
    commands = []
    for script in code:
        parsed = perl_substitutions(script)
        if parsed is None:
            return None
        commands += parsed
    return SedCall(code, files, True, '', False, 'chomp' if chomp else 'newline'), commands


def perl_substitutions(script):
    """Команды ('s', образец, замена, флаги, '') из кода perl, где только s/…/…/[gi] через «;»:
    образец и замена — как в коде (диалект perl), но только те, что модель переводит."""
    result, position, size = [], 0, len(script)
    while position < size:
        if script[position] in ' \t\n;':
            position += 1
            continue
        if script[position] != 's' or position + 1 >= size or not PERL_DELIMITER.match(script[position + 1]):
            return None
        delimiter = script[position + 1]
        pattern = sed_split(script, position + 2, delimiter)
        replacement = pattern and sed_split(script, pattern[1], delimiter)
        if not replacement:
            return None
        flags = PERL_FLAGS.match(script, replacement[1])
        position = flags.end()
        if position < size and script[position] not in ' \t\n;':
            return None  # флаги e, x, s, m, r… или код после замены
        regex = sed_regex(pattern[0], True, perl=True)
        if regex is None or sed_replacement(replacement[0], regex.groups, perl=True) is None:
            return None
        result.append(('s', pattern[0], replacement[0], flags.group(0).replace('i', 'I'), ''))
    return result


def perl_variable(text, position):
    """В образце perl с position — переменная ($x, ${x}, @x), а не якорь $ или литерал @."""
    char, following = text[position], text[position + 1:position + 2]
    if char == '$':
        return bool(following) and following not in ')|'
    return char == '@' and bool(following) and (following.isalnum() or following in '_{')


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


# Экранирования perl, у которых в Python тот же смысл (вне и внутри [...]).
PERL_ESCAPES = 'dDwWsSbBntrf'


def perl_bracket(pattern, start):
    """Класс perl [...] с позиции start: (регулярка Python, позиция после) или None. В отличие от
    POSIX, внутри класса perl действуют экранирования (\\d, \\], \\-): они переходят в Python как есть."""
    out, position = ['['], start + 1
    if pattern[position:position + 1] == '^':
        out.append('^')
        position += 1
    if pattern[position:position + 1] == ']':
        out.append('\\]')
        position += 1
    while position < len(pattern) and pattern[position] != ']':
        char = pattern[position]
        if char == '\\':
            following = pattern[position + 1:position + 2]
            if not following or (following.isalpha() and following not in PERL_ESCAPES):
                return None  # \h, \v, \p{…}, \x41: не моделируем
            out.append(char + following)
            position += 2
            continue
        if pattern.startswith('[:', position):
            close = pattern.find(':]', position)
            name = pattern[position + 2:close] if close > 0 else ''
            if name not in POSIX_CLASSES:
                return None
            out.append(POSIX_CLASSES[name])
            position = close + 2
            continue
        out.append('\\' + char if char in '[&~|' else char)  # литерал и в Python, без FutureWarning
        position += 1
    if position >= len(pattern):
        return None
    return ''.join(out) + ']', position + 1


def sed_regex(pattern, extended, ignore_case=False, perl=False):
    """Образец sed (BRE или ERE) или perl (perl=True) как регулярка Python; None — перевести нельзя.

    Квантификатор после группы и обратные ссылки в образце не моделируем: в Python нет таймаута
    регулярки, а катастрофический перебор уронил бы хук по таймауту, то есть пропустил бы команду.
    """
    if re.search(r'\)[*+?{]|\\\)\\?[*+?{]|\\[1-9]', pattern):
        return None
    out, position, size = [], 0, len(pattern)
    while position < size:
        char = pattern[position]
        if perl and char in '$@' and perl_variable(pattern, position):
            return None
        if char == '\\' and position + 1 < size:
            following = pattern[position + 1]
            if perl and following.isalpha():
                if following not in PERL_ESCAPES:
                    return None  # \A, \z, \h, \K, \x41…: не моделируем
                out.append('\\' + following)
            elif following in '(){}+?|':
                out.append(following if not extended else '\\' + following)
            elif following.isdigit() or following in 'wWsSbB':
                out.append('\\' + following)
            elif following in 'nt':
                out.append({'n': '\n', 't': '\t'}[following])
            elif following in '<>' and not perl:
                out.append(r'\b')
            elif following.isalpha():
                return None  # \U, \x41 и прочее GNU: не моделируем
            else:
                out.append(re.escape(following))
            position += 2
            continue
        if char == '[':
            bracket = perl_bracket(pattern, position) if perl else sed_bracket(pattern, position)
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
    """Оценка перебора регулярки по строкам больше MAX_SED_COST — SlowRegex: не уложится в бюджет.
    Без SIGALRM ненулевая оценка — тоже SlowRegex: прервать долгий re там нечем."""
    power = any_char_repeats(regex.pattern) + 1
    if power == 1:
        return
    prefix = literal_prefix(regex)
    cost = sum(len(line) ** power for line in lines if not prefix or prefix in line.lower())
    if cost > MAX_SED_COST:
        raise SlowRegex(f'перебор регулярки sed {regex.pattern[:60]!r} на длинных строках')
    if cost and not alarm_usable():
        raise SlowRegex(f'регулярка sed {regex.pattern[:60]!r} без SIGALRM: прервать долгий перебор нечем')


def literal_prefix(regex):
    """Литеральное начало регулярки Python в нижнем регистре ('' — его нет): <script в <script.*x.
    Строка без него не совпадёт ни в одной позиции быстрее, чем за проход по строке."""
    pattern, out = regex.pattern, []
    position = 1 if pattern.startswith('^') else 0
    while position < len(pattern):
        char = pattern[position]
        if char == '\\' and position + 1 < len(pattern) and not pattern[position + 1].isalnum():
            out.append(pattern[position + 1])
            position += 2
        elif char in '.^$*+?{}[]|()\\':
            break
        else:
            out.append(char)
            position += 1
    if pattern[position:position + 1] in ('*', '?', '{') and out:
        out.pop()  # a* — буква необязательна
    return '' if '|' in pattern else ''.join(out).lower()


UNBOUNDED = re.compile(r'[*+]|\{\d*,\}')


def any_char_repeats(regex):
    """Число неограниченных повторов «любого знака» (.*, .+, .{n,}) в регулярке Python вне
    скобочных выражений: [^"]*, [a-z]+, \\s* и литерал с повтором в оценку перебора не входят."""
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
        elif char == '.' and UNBOUNDED.match(regex, position + 1):
            count += 1
        position += 1
    return count


PERL_GROUP = re.compile(r'\$(?:(\d)(?!\d)|\{(\d)\}|(&))')


def sed_replacement(replacement, groups, perl=False):
    """Замена sed (или perl: $1, ${1}, $&, & — литерал) как функция для re.sub; None — в ней то, что
    хук не моделирует (\\U, \\L…, переменная perl), или ссылка на группу, которой в образце нет
    (s/a/\\1/: sed отвергает такую команду)."""
    parts, position = [], 0  # строка — текст, число — группа (0 — всё совпадение, &)
    while position < len(replacement):
        char = replacement[position]
        if perl and char == '$':
            group = PERL_GROUP.match(replacement, position)
            if not group:
                return None  # $x, ${x}, $10: переменная или группа, которую не моделируем
            parts.append(0 if group.group(3) else int(group.group(1) or group.group(2)))
            position = group.end()
            continue
        if perl and char == '@' and replacement[position + 1:position + 2].isalpha():
            return None
        if char == '&' and not perl:
            parts.append(0)
        elif char == '\\' and position + 1 < len(replacement):
            following = replacement[position + 1]
            position += 1
            if following.isdigit():
                parts.append(int(following))
            elif following in 'nt':
                parts.append({'n': '\n', 't': '\t'}[following])
            elif following in 'ULulEQ' or (perl and following.isalpha()):
                return None  # \U, \L…; в perl и \r, \x41, \e: не моделируем
            else:
                parts.append(following)
        else:
            parts.append(char)
        position += 1
    if any(isinstance(p, int) and p > groups for p in parts):
        return None
    return lambda match: ''.join(match.group(p) or '' if isinstance(p, int) else p for p in parts)


def sed_line_filter(address, extended, lines):
    """Отбор строк: (номер с 0, текст строки) -> bool; None — адрес не моделируем. Номер строки,
    $, /образец/ и отрицание «!»; диапазоны и шаги — нет."""
    address, negate = address.strip(), False
    if address.endswith('!'):
        address, negate = address.rstrip('! \t'), True
    if not address:
        base = lambda index, line: True  # noqa: E731
    elif re.fullmatch(r'\d+', address):
        base = lambda index, line: index == int(address) - 1  # noqa: E731
    elif address == '$':
        base = lambda index, line: index == len(lines) - 1  # noqa: E731
    else:
        match = re.fullmatch(r'/((?:\\.|[^/\\])*)/(I?)', address)
        regex = match and match.group(1) and sed_regex(match.group(1).replace('\\/', '/'), extended,
                                                       bool(match.group(2)))
        if not regex:
            return None
        check_cost(regex, lines)
        base = lambda index, line: bool(regex.search(line))  # noqa: E731
    return (lambda index, line: not base(index, line)) if negate else base


def sed_program(commands, extended, lines, text, perl=False):
    """Скомпилированный скрипт: [(буква, отбор строк, данные)]; None — смоделировать нельзя.
    Замена литерала, которого нет в тексте, до первой меняющей команды скрипта не собирается.
    perl — образцы и замены в диалекте perl (perl -pi)."""
    program = []
    for command in commands:
        letter = command[2] if command[0] == 'text' else command[0]
        address = command[4] if command[0] == 's' else command[-1]
        if letter not in 'saic' + SED_MODELED:
            return None
        selected = sed_line_filter(address, extended, lines)
        if selected is None:
            return None
        if letter != 's':
            program.append((letter, selected, command[1] if command[0] == 'text' else None))
            continue
        _, pattern, replacement, flags, _ = command
        if not pattern or not MODELED_FLAGS.fullmatch(flags):
            return None  # s//…/ (прошлый образец), N-е вхождение, w файл, e, m — не моделируем
        ignore_case = 'I' in flags or 'i' in flags
        if not ignore_case and PLAIN_PATTERN.fullmatch(pattern) and pattern not in text \
                and not any(step[0] in 'saicz' for step in program):
            continue  # литерала нет в тексте, а меняющих команд до неё нет: замена ничего не сделает
        regex = sed_regex(pattern, extended, ignore_case, perl)
        replace = sed_replacement(replacement, regex.groups, perl) if regex is not None else None
        if replace is None:
            return None
        check_cost(regex, [line for index, line in enumerate(lines) if selected(index, line)])
        # Образец без особых знаков — просто строка: где её нет, регулярка не запускается.
        plain = pattern if not ignore_case and PLAIN_PATTERN.fullmatch(pattern) else None
        program.append(('s', selected, (regex, replace, 0 if 'g' in flags else 1, 'p' in flags, plain)))
    return program


def run_sed(program, lines, quiet):
    """Строки, которые sed выведет в файл: каждая строка проходит команды по очереди."""
    out = []
    for index, line in enumerate(lines):
        space, deleted, queued, stop = line, False, [], ''
        for letter, selected, data in program:
            if not selected(index, space):
                continue
            if letter == 's':
                regex, replace, count, show, plain = data
                if plain is not None and plain not in space:
                    continue
                space, made = regex.subn(replace, space, count=count)
                if made and show:
                    out.append(space)
            elif letter == 'p':
                out.append(space)
            elif letter == 'z':
                space = ''
            elif letter == '=':
                out.append(str(index + 1))
            elif letter == 'i':
                out.append(data)
            elif letter == 'a':
                queued.append(data)
            else:  # d, c, q, Q: строка кончилась
                if letter == 'c':
                    out.append(data)
                deleted, stop = letter in 'dcQ', letter if letter in 'qQ' else ''
                break
        if not deleted and not quiet:
            out.append(space)
        if stop != 'Q':
            out += queued
        if stop:
            break  # q, Q: остаток файла sed -i не выводит
    return out


def apply_sed(text, commands, extended, quiet=False, records=None):
    """Текст после sed-скрипта; None — смоделировать нельзя.

    Модель построчная, как сам sed: s (флаги g, p, I), d, p, q, Q, z, =, a/i/c; адреса — номер
    строки, $, /образец/ и их отрицание; quiet — -n. records — perl -p (см. SedCall): запись $_
    вместе с \\n ('newline') или без него с \\n при выводе ('chomp'), образцы и замены perl. Перебор,
    который на этом файле заведомо не уложится (MAX_SED_COST), не запускается, а модель дольше
    SED_SECONDS останавливается: SlowRegex.
    """
    if len(text) > MAX_SCAN:
        raise TooLarge(len(text))
    trailing = text.endswith('\n')
    parts = text.split('\n')
    if records == 'newline':
        lines = [part + '\n' for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
    elif records == 'chomp':
        lines = parts[:-1] if trailing or not text else parts
    else:
        lines = (text[:-1] if trailing else text).split('\n') if text else []
    with time_budget(SED_SECONDS, why='замена sed не уложилась в бюджет времени', error=SlowRegex):
        program = sed_program(commands, extended, lines, text, perl=records is not None)
        if program is None:
            return None
        out = run_sed(program, lines, quiet)
    if records == 'newline':
        return ''.join(out)
    if records == 'chomp':
        return ''.join(line + '\n' for line in out)
    return '\n'.join(out) + ('\n' if trailing and out else '')
