#!/usr/bin/env python3
"""Проверяет перед коммитом и push правок ревью цель push, базовые ветки и секреты.

target — куда и можно ли пушить; scan — секреты и постороннее в коммите или публикуемом
диапазоне. Вывод — JSON в stdout. Любая неуверенность в git/gh даёт отказ (fail-closed).
Значения секретов не выводятся: только файл, строка, вид находки и SHA коммита; учётные
данные в адресах заменяются на ***.

Коды выхода: 0 — можно (коммит и push / без блокирующих находок); 3 — только локальный
коммит, push нет; 4 — коммита нет; 1 — ошибка данных или git (JSON с причиной); 2 — вызов.
"""

import argparse
from collections import Counter
from dataclasses import dataclass, field
import fnmatch
from functools import lru_cache
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
from urllib.parse import quote, urlsplit


EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NO_PUSH = 3
EXIT_NO_COMMIT = 4

TIMEOUT = 30
LONG_TIMEOUT = 300
SSH_TIMEOUT = 10
REMERGE_GIT = (2, 36)
WELL_KNOWN_BASES = ("main", "master", "develop", "trunk")
PR_FIELDS = ("url,headRepository,headRepositoryOwner,isCrossRepository,headRefName,headRefOid,"
             "baseRefName,maintainerCanModify")
UNKNOWN = object()
# Переменные, которые увели бы git дочернего процесса в чужой репозиторий или индекс.
GIT_LOCATION_ENV = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR")

SCP_URL = re.compile(r"^(?:[^@/]+@)?([^:/]+):(?!//)(.+)$")
SSH_SCHEMES = ("ssh", "git+ssh", "ssh+git")
HOST_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
BRANCH_NAME = re.compile(r"^[A-Za-z0-9._/-]+$")
OBJECT_ID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
# userinfo — до последнего @ перед первым /: пароль с неэкранированным @ целиком внутри.
USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*)://([^/\s'\"]+)@")
URL_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
SCP_USERINFO = re.compile(r"^([^@/:]+):[^/]*@(?=[^@/:]+:)")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}

TEMPLATE_SUFFIXES = (".example", ".dist", ".sample", ".template")
KEY_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".p8", ".jks", ".keystore")
SSH_KEY_FILES = {"id_rsa", "id_ecdsa", "id_ed25519", "id_dsa"}
CREDENTIAL_FILES = {"credentials", "credentials.json", "credentials.yaml", "credentials.yml",
                    ".npmrc", ".pypirc", ".netrc", ".pgpass"}
CREDENTIAL_NAME = re.compile(r"^.+-credentials\.json$")
SERVICE_ACCOUNT = re.compile(r"^service[-_]?account.*\.json$")
ROOT_BUILD_DIRS = {"dist", "build"}
DEPENDENCY_DIRS = {"node_modules", "vendor"}
ARTIFACT_DIRS = {"coverage", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                 ".phpunit.cache", ".nyc_output"}
ARTIFACT_FILES = {".phpunit.result.cache", ".coverage"}
TEST_DIRS = {"tests", "test", "__tests__", "fixtures"}
TEST_FILE = re.compile(r"(?:_test\.|\.test\.|\.spec\.)[^/]*$")

EDGE = r"(?<![A-Za-z0-9_-])"
# Закрытый ключ решается по окну итогового содержимого файла (post-image), а не по строке diff:
# заголовок — находка, если в тексте после него и в PEM_WINDOW следующих строках есть тело ключа;
# строка тела — находка, если выше в пределах окна заголовок (правка тела существующего ключа).
# Тело — ≥40 символов base64 из кусков от 16 символов, разделённых только кавычками, экранированными
# \n \r \t, `\`, `,` `;` `+` `.` `=` и пробелами/переводами строк, с тремя классами символов и
# случайным распределением. Сборка PEM в коде (`. wordwrap($key, 64)`), константа из одного
# заголовка, заглушка `<key>` в комментарии тела не содержат.
PRIVATE_KEY_HEADER = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")
PEM_WINDOW = 6
PEM_ESCAPES = re.compile(r"\\+[nrt]?")
KEY_BODY_PIECE = re.compile(r"[A-Za-z0-9+/]{16,}")
KEY_BODY_GLUE = re.compile(r"[\s\"'`,;+.=]*")
MIN_KEY_BODY = 40
CONTENT_PATTERNS = (
    ("aws-access-key", re.compile(r"(?<![0-9A-Z])AKIA[0-9A-Z]{16}(?![0-9A-Z])")),
    ("github-token", re.compile(EDGE + r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})")),
    ("stripe-key", re.compile(EDGE + r"[rs]k_live_[A-Za-z0-9]{20,}")),
    ("npm-token", re.compile(EDGE + r"npm_[A-Za-z0-9]{36}")),
    ("google-api-key", re.compile(EDGE + r"AIza[0-9A-Za-z_-]{35}")),
    ("sk-key", re.compile(EDGE + r"sk-[A-Za-z0-9_-]{20,}")),
    ("slack-token", re.compile(EDGE + r"xox[abprs]-[A-Za-z0-9-]{10,}")),
)
# Части JWT `eyJ…{10,}.eyJ…{10,}.…{10,}` ищутся по участкам, а не регуляркой: та квадратична на eyJeyJ….
TOKEN_PART = re.compile(r"[A-Za-z0-9_-]+")

# «Ключ = значение»: ключ — слово password/token/… (или склейка, оканчивающаяся на него) либо
# последнее слово key; находка блокирует, только если значение похоже на секрет.
# Разбор линейный: без вложенных повторов.
SECRET_KEY_WORDS = {"pass", "pwd"}
PASSWORD_WORD_ENDINGS = ("password", "passwd", "passphrase")
SECRET_WORD_ENDINGS = (*PASSWORD_WORD_ENDINGS, "secret", "token")
SECRET_KEY_PREFIXES = ("secret", "private", "api", "access", "encryption", "signing", "hmac", "master",
                       "jwt", "aes", "cipher", "signature", "session", "webhook", "crypt", "auth", "cookie",
                       "app")
GLUED_SECRET_KEYS = {prefix + "key" for prefix in SECRET_KEY_PREFIXES}
SECRET_KEY_PAIRS = {(prefix, "key") for prefix in SECRET_KEY_PREFIXES}
IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]+")
KEY_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# Перед разделителем — закрывающие кавычка и скобка доступа по ключу: config['SECRET_KEY'] = ….
# `::` — доступ к члену класса (Key::Value), не разделитель.
# `?` перед разделителем — необязательное поле TypeScript (token?: string) и `TOKEN ?= …` Makefile.
SEPARATOR = re.compile(r"[\"']?\]?\??[ \t]*\??(=>|:=|=|:(?!:))[ \t]*")
# Тип между ключом и `=` перед строкой: clientSecret: string = "…", token?: string | null = "…",
# password: Optional[str] = '…', keys: Array<string> = "…".
TYPE_NAME = r"[A-Za-z_$][A-Za-z0-9_$.]*(?:\[[^\]\"'=\n]{0,64}\]|<[^<>\"'=\n]{0,64}>)?(?:\[\])?"
TYPE_ANNOTATION = re.compile(rf"{TYPE_NAME}(?:[ \t]*\|[ \t]*{TYPE_NAME})*[ \t]*=(?![=>])[ \t]*"
                             r"(?=[A-Za-z]{0,2}[\"'])")
# Go: `Password string = "…"`, `var token *string = "…"` — тип через пробел, затем строка. Тип — из
# строковых Go-типов; другой идентификатор (`password hash = "…"`) — тип только в `var`/`const`.
GO_TYPED = re.compile(r"[ \t]+(\*?(?:\[\])?[A-Za-z_][A-Za-z0-9_.]*)[ \t]*(=)(?![=>])[ \t]*(?=[\"'])")
GO_STRING_TYPES = {"string", "*string", "[]byte", "[]string", "*[]byte", "any", "[]rune"}
GO_DECLARATION = re.compile(r"[ \t]*(?:var|const)[ \t]+$")
# Префикс строки Python: b"…", r'…', rb"…", f"…" (f-строка с { — выражение, не секрет).
STRING_PREFIX = re.compile(r"(?:[rR][bBfF]|[bBfF][rR]|[bBrRuUfF])(?=[\"'])")
DEFINE = re.compile(r"define\(\s*([\"'])([A-Za-z0-9_.-]+)\1\s*,\s*([\"'])([^\"'\n]*)\3")
# Без кавычек значение кончается на пробеле и разделителях строки подключения; # в начале
# значения — комментарий, только если перед ним пробел (KEY= #коммент, но KEY=#значение).
UNQUOTED_VALUE = re.compile(r"[^\s;,\"']+")
# В исходниках `key = value` без кавычек — выражение кода: там проверяются только значения в кавычках.
# Все прочие файлы (конфигурация, shell, Makefile, unit-файлы, Ansible, README, файлы без расширения)
# проверяются и без кавычек. Шаблоны с кодом (.twig, .erb, .jsp, .cshtml) — исходники; .j2/.tpl — нет.
SOURCE_SUFFIXES = (".php", ".phtml", ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts",
                   ".cts", ".vue", ".svelte", ".astro", ".java", ".kt", ".kts", ".scala", ".groovy", ".go",
                   ".rb", ".cs", ".fs", ".vb", ".swift", ".m", ".mm", ".rs", ".c", ".cc", ".cpp", ".cxx",
                   ".h", ".hpp", ".dart", ".lua", ".pl", ".pm", ".r", ".ex", ".exs", ".erl", ".clj", ".hs",
                   ".ml", ".sql", ".coffee", ".zig", ".jl", ".twig", ".erb", ".jsp", ".cshtml", ".razor",
                   ".graphql", ".graphqls", ".gql", ".flow", ".proto", ".thrift", ".gradle", ".sol")
# Примеры кода в документации: `process.env.API_KEY!`, `$user?->token` — выражение, а не значение.
DOC_SUFFIXES = (".md", ".mdx", ".markdown", ".rst", ".adoc", ".html", ".htm")
NON_NULL = re.compile(r"!+(?=$|\.|->)")
OPTIONAL_ACCESS = re.compile(r"\?(?=->|\.)")
# Значение без кавычек с такими символами — выражение кода, а не секрет из YAML/INI/.env.
CODE_CHARS = re.compile(r"[()\[\]{}]")
HEX_VALUE = re.compile(r"[0-9a-fA-F]{32,}")
BASE64_CHARS = re.compile(r"[A-Za-z0-9+/=_-]+")
# Заглушка xxxx — одним регистром и от четырёх: xxX/XXl встречаются в случайном base64.
PLACEHOLDER = re.compile(r"\$\{|\{\{|%\(|%[A-Za-z0-9_]+%|<[^<>]*>|changeme|example|(?-i:x{4,}|X{4,})|\*{3,}",
                         re.IGNORECASE)
# Под ключом пароля идентификатор — слова через `.` `:` `/` (auth.password.label, user:password:reset,
# Can:Manage:LoginOrPassword), ссылка на переменную ($DB_PASS) или пример со словом password; разделители
# `-`/`_`, склейка без разделителя (TigerBatteryGarden8), слово с цифрой (garden5) и сегмент из одних
# цифр (Company/Admin/2025, Admin.Password.2024) — пароль из слов.
PASSWORD_ID_SEGMENT = re.compile(r"[A-Za-z]+|v[0-9]+")
NUMBER_SEGMENT = re.compile(r"(?:^|[._:/-])[0-9]+(?=$|[._:/-])")
PASSWORD_ID_SEPARATOR = re.compile(r"[.:/]")
# XPath — по форме, а не по подстроке `//`: без предикатов [...] и скобок путь из шагов-слов
# (input, following-sibling::div, @name, text, *, ..). Предикат в base64 не бывает, его содержимое
# не разбирается; незакрытый хвост `[…` — кусок склейки строки.
XPATH_PREDICATE = re.compile(r"\[[^\[\]]*\]")
XPATH_STEP = re.compile(r"(?:[a-z][a-z-]*::)?(?:\*|\.{1,2}|@?([A-Za-z_][A-Za-z0-9_:-]*))")
# Идентификатор (ключ кэша, путь, имя прав): слова через . _ - : /, хотя бы один разделитель или
# camelCase. Слово — lower (v2, e2e, m261115), число, UPPER (V2), camelCase из частей от двух строчных
# или коротких слов (accessToken, LoginOrPassword) с хвостом-аббревиатурой (GeneralLG);
# плейсхолдеры %s/%d, {id}, {$var}, $var->prop заменяются своим именем и тоже должны быть словами.
ID_PLACEHOLDER = re.compile(r"%[sdif]|\{\$?[A-Za-z_]\w*\}|\$[A-Za-z_]\w*(?:->[A-Za-z_]\w*)*")
ID_SEPARATORS = re.compile(r"[._:/-]+")
CAMEL_PART = r"(?:[A-Z][a-z]{2,}|(?:Or|To|At|In|On|By|Of|Is|As|Id|Up|No|If|An|Do|Go|Me|My|Us)(?![a-z]))"
CAMEL_WORD = re.compile(rf"(?:[A-Z]?[a-z]{{2,}}|[a-z])(?:{CAMEL_PART})+(?:[A-Z]{{2,4}})?[0-9]*")
ID_SEGMENT = re.compile(rf"[a-z]+(?:[0-9]+[a-z]*)?|[0-9]+|[A-Z]+[0-9]*|{CAMEL_WORD.pattern}"
                        r"|[A-Z][a-z]{2,}(?:[A-Z]{2,4})?[0-9]*|[a-z]{2,}[0-9]*")
# Случайные буквы, а не слово: 5 согласных подряд (gjcrb…) или горб camelCase без гласной (spuVsg).
WORD_PART = re.compile(r"[A-Z]?[a-z]+")
NOT_A_WORD = re.compile(r"[^aeiouy]{5}", re.IGNORECASE)
VOWELLESS_HUMP = re.compile(r"(?<=[a-z])[B-DF-HJ-NP-TV-XZ][b-df-hj-np-tv-xz]{2,}(?![a-z])")
LITERALS = {"null", "none", "true", "false"}
CHAR_CLASSES = (str.islower, str.isupper, str.isdigit, lambda char: not char.isalnum())

# Подписи не печатаются в разбираемый вывод; корневой коммит показывается и при log.showRoot=false.
LOG_FLAGS = ("--no-show-signature", "--root")
DIFF_FLAGS = ("--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--text",
              "--src-prefix=a/", "--dst-prefix=b/", "-U0")


class Failure(Exception):
    """Ошибка git/gh или данных: вызывающий отвечает отказом с этой причиной."""


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(EXIT_USAGE, f"{self.prog}: {message}\n")


def run(args, cwd, timeout=TIMEOUT, label=None, binary=False):
    """binary — stdout байтами: текстовый режим Python превратил бы одиночный CR в перевод строки."""
    env = {key: value for key, value in os.environ.items() if key not in GIT_LOCATION_ENV}
    env.update(GIT_TERMINAL_PROMPT="0", GH_PROMPT_DISABLED="1", LC_ALL="C")
    mode = {} if binary else {"text": True, "errors": "replace"}
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout, env=env, **mode)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Failure(f"{label or ' '.join(args[:2])}: {error}") from error
    if binary:
        result.stderr = result.stderr.decode("utf-8", "replace")
    return result


def checked(result, label, ok=(0,)):
    if result.returncode not in ok:
        raise Failure(f"{label}: {result.stderr.strip() or result.returncode}")
    return result


def git(repo, *args, ok=(0,), timeout=TIMEOUT, binary=False):
    label = f"git {args[0]}"
    return checked(run(["git", "-c", "core.quotePath=false", *args], repo, timeout, label, binary),
                   label, ok)


def git_out(repo, *args):
    return git(repo, *args).stdout.strip()


def git_config(repo, key):
    return git(repo, "config", "--get", key, ok=(0, 1)).stdout.strip() or None


def git_version(repo):
    match = re.search(r"(\d+)\.(\d+)", git_out(repo, "version"))
    return (int(match[1]), int(match[2])) if match else (0, 0)


def gh_json(repo, *args):
    label = f"gh {' '.join(args[:2])}"
    result = checked(run(["gh", *args], repo, label=label), label)
    try:
        return json.loads(result.stdout)
    except ValueError as error:
        raise Failure(f"{label}: ответ не JSON") from error


# Секретные части userinfo встреченных адресов маскируются и в тексте ошибок git/gh. В контексте
# адреса (`:пароль@`, `//токен@`) — при любой длине; голой подстрокой — только пароль от 8 символов
# или userinfo-токен от 20: имя пользователя (dev) испортило бы слова вроде develop.
KNOWN_SECRETS = set()
CONTEXT_SECRETS = set()
MIN_FREE_TEXT_PASSWORD = 8
MIN_FREE_TEXT_TOKEN = 20
# scp-адрес `user:пароль@host:путь` в любом месте текста; пароль — до последнего @ перед хостом.
SCP_USERINFO_IN_TEXT = re.compile(r"(?<![^\s'\"`(<\[=,;])([A-Za-z0-9._~+-]{1,64}):(?!//)[^\s/]{0,256}@"
                                  r"(?=[A-Za-z0-9][A-Za-z0-9.-]*:)")


def split_userinfo(url):
    """Адрес со схемой → (схема, userinfo, остаток с хостом) по последнему @ до первого /; иначе None.

    Пароль может содержать кавычки, пробел и @: границы берутся по структуре адреса, а не по символам.
    """
    match = URL_SCHEME.match(url)
    if not match:
        return None
    authority, slash, path = url[match.end():].partition("/")
    userinfo, at, host = authority.rpartition("@")
    return (match[1], userinfo, host + slash + path) if at else None


def secret_part(scheme, userinfo):
    """Секретная часть userinfo: вся у http(s), пароль у прочих схем; ssh-пользователь — не секрет."""
    if scheme.lower() in ("http", "https"):
        return userinfo
    return userinfo.split(":", 1)[1] if ":" in userinfo else ""


def remember_secret(userinfo, token_is_secret):
    """Пароль userinfo (после `:`) или userinfo-токен без `:` — в списки маскировки.

    По контексту `//токен@` — только у http(s): у ssh userinfo без `:` — имя пользователя.
    """
    if ":" in userinfo:
        secret, minimum, in_context = userinfo.split(":", 1)[1], MIN_FREE_TEXT_PASSWORD, True
    else:
        secret, minimum, in_context = userinfo, MIN_FREE_TEXT_TOKEN, token_is_secret
    if secret and in_context:
        CONTEXT_SECRETS.add(secret)
    if len(secret) >= minimum:
        KNOWN_SECRETS.add(secret)


def remember_url(url):
    """Запоминает секрет адреса для маскировки текста ошибок; возвращает адрес без изменений."""
    parts = split_userinfo(url or "")
    if parts:
        remember_secret(parts[1], parts[0].lower() in ("http", "https"))
    scp = SCP_USERINFO.match(url or "")
    if scp:
        remember_secret(scp[0][:-1], False)
    return url


def without_userinfo(url):
    """http(s) — без userinfo; ssh и прочие — только имя пользователя, пароль снят."""
    remember_url(url)
    parts = split_userinfo(url)
    if not parts:
        return url if "://" in url else SCP_USERINFO.sub(r"\1@", url)
    scheme, userinfo, rest = parts
    if scheme.lower() in ("http", "https"):
        return f"{scheme}://{rest}"
    return f"{scheme}://{userinfo.split(':', 1)[0]}@{rest}" if ":" in userinfo else url


def hide_userinfo(match):
    secret = match[1].lower() in ("http", "https") or ":" in match[2]
    return f"{match[1]}://***@" if secret else match[0]


def redact_text(text, free_text):
    """Адрес целиком — по структуре; в свободном тексте ещё и известные секреты встреченных адресов."""
    parts = split_userinfo(text)
    if parts and secret_part(parts[0], parts[1]):
        text = f"{parts[0]}://***@{parts[2]}"
    if free_text:
        for secret in sorted(CONTEXT_SECRETS, key=len, reverse=True):
            text = text.replace(f":{secret}@", ":***@").replace(f"//{secret}@", "//***@")
        for secret in sorted(KNOWN_SECRETS, key=len, reverse=True):
            text = text.replace(secret, "***")
        text = SCP_USERINFO_IN_TEXT.sub(r"\1:***@", text)
    return USERINFO.sub(hide_userinfo, text)


def redact(value, free_text=False):
    """Учётные данные адресов (https://user:token@…) → ***; в reason/limitations — и известные секреты."""
    if isinstance(value, str):
        return redact_text(value, free_text)
    if isinstance(value, list):
        return [redact(item, free_text) for item in value]
    if isinstance(value, dict):
        return {key: redact(item, free_text or key in ("reason", "limitations"))
                for key, item in value.items()}
    return value


def parse_repo_url(url):
    """Адрес git → (хост, owner/repo) в нижнем регистре; локальный путь и прочее → None."""
    url = (url or "").strip()
    try:
        if "://" in url:
            parts = urlsplit(url)
            if parts.scheme.lower() not in ("https", "http", "git", *SSH_SCHEMES):
                return None
            host, path = parts.hostname, parts.path
        else:
            match = SCP_URL.match(url)
            if not match:
                return None
            host, path = match.groups()
    except ValueError:
        return None
    path = path.strip("/")
    if path.lower().endswith(".git"):
        path = path[:-4]
    segments = path.split("/")
    if not host or len(segments) != 2 or not all(segments):
        return None
    return host.lower(), "/".join(segments).lower()


def is_ssh_url(url):
    url = (url or "").strip()
    if "://" in url:
        return url.split("://", 1)[0].lower() in SSH_SCHEMES
    return bool(SCP_URL.match(url))


def ssh_config_args(repo):
    """`-F <конфиг>` из GIT_SSH_COMMAND или core.sshCommand — тот же конфиг, что у git; иначе ()."""
    command = os.environ.get("GIT_SSH_COMMAND") or git_config(repo, "core.sshCommand") or ""
    try:
        words = shlex.split(command)
    except ValueError:
        return ()
    for index, word in enumerate(words[1:], 1):
        if word == "-F" and index + 1 < len(words):
            return "-F", expand_path(words[index + 1])
        if word.startswith("-F") and len(word) > 2:
            return "-F", expand_path(word[2:])
    return ()


def expand_path(path):
    """~ и $VAR, как их раскрыл бы shell, через который git запускает команду ssh."""
    return os.path.expandvars(os.path.expanduser(path))


@lru_cache(maxsize=None)
def ssh_hostname(repo, host):
    """Настоящий хост SSH-алиаса из `ssh -G` (только конфигурация, без соединения); иначе None."""
    if not HOST_NAME.match(host):
        return None
    try:
        result = run(["ssh", "-G", *ssh_config_args(repo), host], repo, timeout=SSH_TIMEOUT)
    except Failure:
        return None
    match = re.search(r"^hostname (\S+)$", result.stdout, re.MULTILINE)
    return match[1].lower() if result.returncode == 0 and match else None


def same_repo(repo, url, target):
    parsed = parse_repo_url(url)
    if not parsed or not target or parsed[1] != target[1]:
        return False
    return parsed[0] == target[0] or (is_ssh_url(url) and ssh_hostname(repo, parsed[0]) == target[0])


def points_to(repo, urls, target):
    return bool(urls) and all(same_repo(repo, url, target) for url in urls)


def remote_urls(repo, remote, push):
    push_flag = ("--push",) if push else ()
    result = git(repo, "remote", "get-url", *push_flag, "--all", "--", remote, ok=(0, 2, 128))
    return [remember_url(url) for url in result.stdout.splitlines()] if result.returncode == 0 else []


def remotes(repo):
    return git_out(repo, "remote").split()


def valid_branch(repo, name):
    """Имя ветки назначения: безопасные символы, без ведущего '-' и '..', check-ref-format."""
    if not name or not BRANCH_NAME.match(name) or name.startswith("-") or ".." in name:
        return False
    return run(["git", "check-ref-format", "--branch", name], repo).returncode == 0


def default_branch(repo, parsed, ls_source):
    """Ветка по умолчанию через gh, иначе git ls-remote --symref; не удалось → None."""
    if parsed:
        try:
            data = gh_json(repo, "repo", "view", f"{parsed[0]}/{parsed[1]}", "--json", "defaultBranchRef")
            name = (data.get("defaultBranchRef") or {}).get("name")
            if name:
                return name
        except (Failure, AttributeError):
            pass
    if ls_source:
        result = run(["git", "ls-remote", "--symref", "--", ls_source, "HEAD"], repo)
        match = re.search(r"^ref: refs/heads/(\S+)\tHEAD$", result.stdout, re.MULTILINE)
        if result.returncode == 0 and match:
            return match.group(1)
    return None


def protected(repo, parsed, branch):
    """True/False по GitHub API; 404 — ветки нет (False); не удалось (нет gh, сеть) — None."""
    if not parsed:
        return None
    host, name = parsed
    try:
        result = run(["gh", "api", f"repos/{name}/branches/{quote(branch, safe='')}",
                      "--hostname", host], repo)
    except Failure:
        return None
    if result.returncode != 0:
        return False if "HTTP 404" in result.stderr else None
    try:
        value = json.loads(result.stdout).get("protected")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, bool) else None


@dataclass
class Decision:
    commit: bool = True
    push: bool = True
    reasons: list = field(default_factory=list)
    limitations: list = field(default_factory=list)

    def no_push(self, reason):
        self.push = False
        self.reasons.append(reason)

    def no_commit(self, reason):
        self.commit = self.push = False
        self.reasons.append(reason)


def base_branch_names(base_branch, *more):
    """Статичный набор базовых веток: --base-branch, известные имена и переданные."""
    return {name for name in (base_branch, *WELL_KNOWN_BASES, *more) if name}


def check_local_static(decision, local, names):
    """До любых ранних выходов: локальная ветка из статичного списка — коммита нет."""
    if local in names:
        decision.no_commit(f"текущая ветка {local} — базовая")


def check_bases(repo, decision, parsed, names, branches, fork):
    """Ветка из names или защищённая — базовая; local — без коммита, назначение — без push."""
    found = set(names)
    for role, branch in branches:
        if not branch or (role == "local" and not decision.commit):
            continue
        is_base = branch in names
        if not is_base:
            state = protected(repo, parsed, branch)
            if state is None:
                decision.limitations.append(f"защита ветки {branch} не проверена")
            is_base = bool(state)
            if is_base:
                found.add(branch)
        if not is_base:
            continue
        where = "форка" if fork else "репозитория назначения"
        if role == "local":
            decision.no_commit(f"текущая ветка {branch} — базовая для {where}")
        else:
            decision.no_push(f"ветка назначения {branch} — базовая для {where}")
    return sorted(found)


def set_destination(repo, decision, out, dest_branch):
    if dest_branch and not valid_branch(repo, dest_branch):
        decision.no_push("недопустимое имя ветки назначения")
        dest_branch = None
    out.update(dest_branch=dest_branch, refspec=f"HEAD:refs/heads/{dest_branch}" if dest_branch else None)
    return dest_branch


def pr_base_repo(url):
    parts = urlsplit(url)
    host, path = (parts.hostname or "").lower(), parts.path.strip("/").split("/")
    if not host or len(path) < 4 or path[2] != "pull":
        raise Failure("не удалось разобрать URL PR")
    return host, f"{path[0]}/{path[1]}".lower()


def check_pr_head(repo, decision, oid):
    """HEAD обязан содержать голову PR; объекта нет локально — fetch не делаем, push нет."""
    known = (isinstance(oid, str) and OBJECT_ID.match(oid)
             and git(repo, "cat-file", "-e", f"{oid}^{{commit}}", ok=(0, 1, 128)).returncode == 0)
    if not known:
        decision.no_push("голова PR неизвестна локально — сделай git fetch")
    elif git(repo, "merge-base", "--is-ancestor", oid, "HEAD", ok=(0, 1)).returncode != 0:
        decision.no_push("HEAD не содержит голову PR: другая ветка или история разошлась")


def resolve_push_remote(repo, head, local, names):
    """(remote, None) — remote, все push-адреса которого ведут в head; иначе (None, URL)."""
    for name in names:
        if points_to(repo, remote_urls(repo, name, True), head):
            return name, None
    for key in ("pushRemote", "remote"):
        value = remember_url(git_config(repo, f"branch.{local}.{key}")) if local else None
        if value and value not in names and points_to(repo, [value], head):
            return None, value
    return None, f"https://{head[0]}/{head[1]}.git"


def target_for_pr(repo, args, local):
    decision, out = Decision(), {"pr": args.pr, "local_branch": local}
    pr = gh_json(repo, "pr", "view", args.pr, "--json", PR_FIELDS)
    base = pr_base_repo(pr.get("url") or args.pr)
    fork, base_ref = bool(pr.get("isCrossRepository")), pr.get("baseRefName")
    names = set() if fork else base_branch_names(args.base_branch, base_ref)
    check_local_static(decision, local, names)
    out["is_fork"] = fork
    dest_branch = set_destination(repo, decision, out, pr.get("headRefName"))
    known = remotes(repo)
    base_source = next((name for name in known if points_to(repo, remote_urls(repo, name, False), base)),
                       f"https://{base[0]}/{base[1]}.git")
    out["base_fetch"] = {"source": base_source, "branch": base_ref}
    head_repo = (pr.get("headRepository") or {}).get("name")
    head_owner = (pr.get("headRepositoryOwner") or {}).get("login")
    if not head_repo or not head_owner or not dest_branch:
        if not head_repo or not head_owner:
            decision.no_push("головной репозиторий PR недоступен (форк удалён?)")
        elif not pr.get("headRefName"):
            decision.no_push("у PR нет ветки назначения (headRefName)")
        out["base_branches"] = sorted(names)
        return decision, out
    head = (base[0], f"{head_owner}/{head_repo}".lower())
    out["dest_repo"] = f"{base[0]}/{head_owner}/{head_repo}"
    check_pr_head(repo, decision, pr.get("headRefOid"))
    if fork and not pr.get("maintainerCanModify"):
        try:
            viewer = gh_json(repo, "api", "user", "--hostname", base[0]).get("login")
        except (Failure, AttributeError):
            viewer = None
        if not viewer or viewer.lower() != head_owner.lower():
            decision.no_push("нет прав на push в форк: не свой форк и maintainerCanModify=false")
    remote, url = resolve_push_remote(repo, head, local, known)
    out["remote" if remote else "url"] = remote or url
    if not fork:
        default = default_branch(repo, base, base_source)
        if default:
            names.add(default)
        else:
            decision.no_push("не удалось прочитать ветку по умолчанию репозитория базы")
    out["base_branches"] = check_bases(repo, decision, head, names,
                                       (("local", local), ("dest", dest_branch)), fork)
    return decision, out


def upstream_remote(repo, decision, local, known, chosen):
    """(remote, ветка назначения, set_upstream) без PR; remote не определён — (None, …)."""
    if chosen is not None and chosen not in known:
        decision.no_push(f"remote {chosen} не найден")
        return None, None, False
    upstream = remember_url(git_config(repo, f"branch.{local}.remote"))
    if not upstream:
        remote = chosen or git_config(repo, "remote.pushDefault") or (known[0] if len(known) == 1 else None)
        if not remote:
            decision.no_push("remote не однозначен: нет upstream, remote.pushDefault и единственного "
                             "remote — передай --remote")
        return remote, local, True
    if chosen and chosen != upstream:
        decision.no_push(f"--remote {chosen} не совпадает с upstream ветки")
    if upstream == ".":
        decision.no_push("upstream — локальная ветка")
    merge, dest_branch = git_config(repo, f"branch.{local}.merge"), local
    if merge != f"refs/heads/{local}":
        dest_branch = (merge or "").removeprefix("refs/heads/") or None
        decision.no_push("имя ветки upstream не совпадает с локальной")
    return upstream, dest_branch, False


def target_without_pr(repo, args, local):
    decision = Decision()
    out = {"pr": None, "is_fork": False, "local_branch": local, "base_branches": []}
    names = base_branch_names(args.base_branch)
    check_local_static(decision, local, names)
    if not local:
        decision.no_push("отсоединённый HEAD без PR")
        return decision, out
    known = remotes(repo)
    remote, dest_branch, set_upstream = upstream_remote(repo, decision, local, known, args.remote)
    if not remote:
        return decision, out
    urls = remote_urls(repo, remote, True) if remote in known else [remote]
    distinct = {parse_repo_url(url) for url in urls}
    dest = next(iter(distinct)) if len(distinct) == 1 else None
    if not urls:
        decision.no_push(f"у remote {remote} нет адреса push")
    elif len(distinct) > 1:
        decision.no_push(f"адреса push remote {remote} ведут в разные репозитории")
    elif dest is None:
        decision.limitations.append(f"адрес push {remote} не разобран как хост/владелец/репозиторий: "
                                    "ветка по умолчанию и защита через GitHub не проверены")
    out["remote" if remote in known else "url"] = remote
    dest_branch = set_destination(repo, decision, out, dest_branch)
    out["dest_repo"] = f"{dest[0]}/{dest[1]}" if dest else None
    default = default_branch(repo, dest, remote)
    if default:
        names.add(default)
    else:
        decision.no_push("не удалось прочитать ветку по умолчанию remote")
    out["base_fetch"] = {"source": remote, "branch": args.base_branch or default}
    out["base_branches"] = check_bases(repo, decision, dest, names,
                                       (("local", local), ("dest", dest_branch)), False)
    if decision.push:
        out["set_upstream"] = set_upstream
    return decision, out


def command_target(args):
    args.local_branch = UNKNOWN
    repo = git_out(args.repo, "rev-parse", "--show-toplevel")
    local = git(repo, "symbolic-ref", "--quiet", "--short", "HEAD", ok=(0, 1)).stdout.strip() or None
    args.local_branch = local
    decision, out = (target_for_pr if args.pr else target_without_pr)(repo, args, local)
    fetch = out.get("base_fetch") or {}
    for holder, key in ((out, "url"), (fetch, "source")):
        value = holder.get(key)
        if value and without_userinfo(value) != value:
            holder[key] = without_userinfo(value)
            note = "учётные данные из адреса не используются, push через credential helper"
            if note not in decision.limitations:
                decision.limitations.append(note)
    result = {"commit": decision.commit, "push": decision.push, **out,
              "reason": "; ".join(decision.reasons) or "цель push определена",
              "limitations": decision.limitations, "repo_dir": repo}
    code = EXIT_OK if decision.push else EXIT_NO_PUSH if decision.commit else EXIT_NO_COMMIT
    return result, code


def target_failure(args, reason):
    local = getattr(args, "local_branch", UNKNOWN)
    commit = local is not UNKNOWN and local not in base_branch_names(args.base_branch)
    return {"commit": commit, "push": False, "reason": reason}


def is_test_path(path):
    parts = PurePosixPath(path).parts
    return any(part in TEST_DIRS for part in parts[:-1]) or bool(TEST_FILE.search(parts[-1]))


def name_kind(path, forbid):
    pure = PurePosixPath(path)
    if any(fnmatch.fnmatch(path, glob) or fnmatch.fnmatch(pure.name, glob) for glob in forbid):
        return "project-rule"
    parts = [part.lower() for part in pure.parts]
    name = parts[-1]
    if name.endswith(TEMPLATE_SUFFIXES):
        return None
    if name.startswith(".env"):
        return "env-file"
    if name.endswith(KEY_FILE_SUFFIXES) or name in SSH_KEY_FILES:
        return "private-key-file"
    if name in CREDENTIAL_FILES or CREDENTIAL_NAME.match(name):
        return "credentials-file"
    if SERVICE_ACCOUNT.match(name):
        return "service-account"
    if (".local." in name or name.endswith((".local", "-local.php"))
            or path.endswith(".idea/workspace.xml")):
        return "local-settings"
    if ((len(parts) > 1 and parts[0] in ROOT_BUILD_DIRS)
            or any(part in DEPENDENCY_DIRS for part in parts[:-1])):
        return "dependency-or-build"
    if (any(part in ARTIFACT_DIRS for part in parts[:-1]) or name in ARTIFACT_FILES
            or name.endswith(".pyc")):
        return "check-artifact"
    return None


def entropy(value):
    return -sum(n / len(value) * math.log2(n / len(value)) for n in Counter(value).values())


def key_words(name):
    return [word.lower() for word in KEY_WORD.findall(name)]


def is_strong_secret_key(name):
    """Ключ однозначно секретный: password/pass/pwd/secret/token (и склейки), secret_key, hmac_key…"""
    words = key_words(name)
    return (any(word.endswith(SECRET_WORD_ENDINGS) or word in GLUED_SECRET_KEYS or word in SECRET_KEY_WORDS
                for word in words)
            or any(pair in SECRET_KEY_PAIRS for pair in zip(words, words[1:])))


def is_secret_key(name):
    words = key_words(name)
    return bool(words) and (words[-1] == "key" or is_strong_secret_key(name))


def placeholder_name(match):
    """%s/%d → x; {id}, {$var}, $var->prop → id, var, var.prop."""
    return "x" if match[0].startswith("%") else match[0].strip("{}$").replace("->", ".")


def is_identifier(value):
    """Значение — имя из слов через разделители (cache.key.user:%d, reports/v2/{id}) или camelCase."""
    value = ID_PLACEHOLDER.sub(placeholder_name, value)
    segments = ID_SEPARATORS.split(value)
    return (any(segments) and all(not segment or ID_SEGMENT.fullmatch(segment) for segment in segments)
            and not any(NOT_A_WORD.search(part) for part in WORD_PART.findall(value))
            and not VOWELLESS_HUMP.search(value)
            and (len(segments) > 1 or bool(CAMEL_WORD.fullmatch(value))))


def is_password_key(name):
    """Ключ семейства пароля: password/passwd/passphrase (и склейки с ними), pass, pwd."""
    return any(word.endswith(PASSWORD_WORD_ENDINGS) or word in SECRET_KEY_WORDS for word in key_words(name))


def is_password_identifier(value):
    """Идентификатор под ключом пароля: слова без цифр через `.` `:` `/`, переменная, пример (…Password1)."""
    if ID_PLACEHOLDER.fullmatch(value):
        return True
    if "password" in value.lower():
        return not NUMBER_SEGMENT.search(value)
    value = ID_PLACEHOLDER.sub(placeholder_name, value)
    return (bool(PASSWORD_ID_SEPARATOR.search(value))
            and all(PASSWORD_ID_SEGMENT.fullmatch(segment) for segment in ID_SEPARATORS.split(value)))


def is_word(name):
    """Имя шага XPath — слово или слова через - _ : (input, data-testid, soap:Body), не случайные буквы."""
    return (all(ID_SEGMENT.fullmatch(part) for part in re.split(r"[-_:]+", name) if part)
            and not any(NOT_A_WORD.search(part) for part in WORD_PART.findall(name))
            and not VOWELLESS_HUMP.search(name))


def is_xpath(value):
    """XPath: предикат с атрибутом `[@` или путь с `//` из шагов-слов; base64 с `//` — нет."""
    if "[@" in value:
        return True
    if "//" not in value:
        return False
    for _ in range(5):
        value, count = XPATH_PREDICATE.subn("", value)
        if not count:
            break
    path = re.sub(r"[()]", "", value.partition("[")[0])
    for step in filter(None, path.replace("//", "/").split("/")):
        match = XPATH_STEP.fullmatch(step)
        if not match or (match[1] and not is_word(match[1])):
            return False
    return True


def is_key_body(pieces):
    """Склеенные куски — тело ключа: от 40 символов, строчные, прописные и цифры, высокая энтропия."""
    body = "".join(pieces)
    return (len(body) >= MIN_KEY_BODY and any(char.islower() for char in body)
            and any(char.isupper() for char in body) and any(char.isdigit() for char in body)
            and entropy(body) >= 4.0)


def has_key_body(text):
    """В тексте есть тело ключа: куски base64 от 16 символов, склеенные только кавычками и шумом."""
    text, pieces, end = PEM_ESCAPES.sub(" ", text), [], 0
    for match in KEY_BODY_PIECE.finditer(text):
        if pieces and not KEY_BODY_GLUE.fullmatch(text, end, match.start()):
            if is_key_body(pieces):
                return True
            pieces = []
        pieces.append(match[0])
        end = match.end()
    return is_key_body(pieces)


def header_with_body(lines, index):
    """После заголовка в строке index — тело ключа в остатке строки или в PEM_WINDOW следующих строках."""
    match = PRIVATE_KEY_HEADER.search(lines[index])
    window = [lines[index][match.end():], *lines[index + 1:index + 1 + PEM_WINDOW]]
    return has_key_body("\n".join(window))


def private_key_lines(added, lines):
    """Номера добавленных строк с закрытым ключом по итоговому содержимому файла.

    added — номера добавленных строк (с 1), lines — post-image. Заголовок с телом в окне — находка
    на заголовке; строка тела без такого заголовка, но с заголовком выше (окно продлевается через
    строки тела) — одна находка на заголовок.
    """
    found, header_at, gap, flagged = [], None, 0, set()
    for index, text in enumerate(lines):
        number, header = index + 1, PRIVATE_KEY_HEADER.search(text)
        body = None
        if number in added:
            if header and header_with_body(lines, index):
                found.append(number)
                flagged.add(number)
            elif header_at is not None and header_at not in flagged and (body := has_key_body(text)):
                found.append(number)
                flagged.add(header_at)
        if header:
            header_at, gap = number, 0
        elif header_at is not None and not (has_key_body(text) if body is None else body):
            gap += 1
            if gap >= PEM_WINDOW:
                header_at = None
    return found


def pem_candidate(text):
    """Строка, ради которой нужно итоговое содержимое файла: заголовок закрытого ключа или тело."""
    return bool(PRIVATE_KEY_HEADER.search(text)) or has_key_body(text)


def is_path(value):
    """Путь или маршрут (/run/secrets/db, ./key.pem, /api/v2/token); base64, начатый с `/`, — не путь."""
    return (value.startswith(("/", "./", "../"))
            and not (BASE64_CHARS.fullmatch(value) and not is_identifier(value)))


def looks_like_secret(value, key=""):
    identifier = is_identifier(value) and (not is_password_key(key) or is_password_identifier(value))
    if (not value or any(char.isspace() for char in value) or "://" in value or "|" in value
            or is_path(value) or value.lower() in LITERALS
            or is_xpath(value) or identifier or PLACEHOLDER.search(value)):
        return False
    bits = entropy(value)
    classes = sum(any(test(char) for char in value) for test in CHAR_CLASSES)
    # hex-секрет (ключ подписи, webhook): два класса и энтропия до 4 — только у однозначного ключа.
    hex_secret = HEX_VALUE.fullmatch(value) and bits >= 3.0 and is_strong_secret_key(key)
    # Пароль из слов (bagpup-Cuqhe6-zakhub) повторяет буквы: у ключа пароля хватает энтропии от 3.
    min_bits = 3.0 if is_password_key(key) else 3.5
    return bool(hex_secret or (len(value) >= 16 and bits >= min_bits and classes >= 3)
                or (len(value) >= 32 and bits >= 4.0))


def go_typed(line, key_match):
    """`ключ тип = "…"` Go: тип из строковых или любой после `var`/`const` в начале строки; иначе None."""
    match = GO_TYPED.match(line, key_match.end())
    if match and (match[1] in GO_STRING_TYPES or GO_DECLARATION.fullmatch(line, 0, key_match.start())):
        return match
    return None


def assigned_values(line):
    """(ключ, значение, в кавычках ли) у секретных ключей: `key = v`, `key: v`, `'key' => 'v'`, define()."""
    for match in DEFINE.finditer(line):
        if is_secret_key(match[2]):
            yield match[2], match[4], True
    last_quote, consumed = {quote_char: line.rfind(quote_char) for quote_char in "\"'"}, 0
    for run_match in IDENTIFIER.finditer(line):
        if run_match.start() < consumed:
            continue
        separator = SEPARATOR.match(line, run_match.end()) or go_typed(line, run_match)
        if not separator or not is_secret_key(run_match[0]):
            continue
        start = separator.end()
        annotation = TYPE_ANNOTATION.match(line, start) if separator[1] == ":" else None
        start = annotation.end() if annotation else start
        prefix = STRING_PREFIX.match(line, start)
        quote_at = prefix.end() if prefix else start
        quote_char = line[quote_at] if quote_at < len(line) else ""
        if quote_char in ("\"", "'") and quote_at < last_quote[quote_char]:
            end = line.find(quote_char, quote_at + 1)
            value, consumed = line[quote_at + 1:end], end + 1
            if not (prefix and "f" in prefix[0].lower() and "{" in value):
                yield run_match[0], value, True
        else:
            value_match = UNQUOTED_VALUE.match(line, start)
            value, consumed = (value_match[0], value_match.end()) if value_match else ("", start)
            if value.startswith("#") and line[start - 1] in " \t":
                value = ""
            yield run_match[0], value, False


def has_jwt(line):
    """Три участка через точку: в первом есть eyJ и ≥10 символов после, второй — eyJ + ≥10, третий ≥10."""
    parts = [(match.start(), match.end()) for match in TOKEN_PART.finditer(line)]
    for (start1, end1), (start2, end2), (start3, end3) in zip(parts, parts[1:], parts[2:]):
        first = line.find("eyJ", start1, end1)
        if (start2 == end1 + 1 and start3 == end2 + 1 and line[end1] == line[end2] == "."
                and first != -1 and end1 - first >= 13
                and line.startswith("eyJ", start2) and end2 - start2 >= 13 and end3 - start3 >= 10):
            return True
    return False


def is_source_path(path):
    """Исходник по расширению: в нём `key = value` без кавычек — выражение кода, а не секрет.

    `.env*` (`.env.php`, `.env.local.js`) — конфигурация при любом расширении.
    """
    name = PurePosixPath(path).name.lower()
    return name.endswith(SOURCE_SUFFIXES) and not name.startswith(".env")


def doc_expression(value):
    """Значение без кавычек из примера кода в документации: без non-null `!`, `?.`/`?->` как `.`/`->`."""
    return OPTIONAL_ACCESS.sub("", NON_NULL.sub("", value))


def content_kinds(line, path=""):
    """Виды находок в строке, кроме закрытого ключа; значения без кавычек — везде, кроме исходников."""
    kinds = [kind for kind, pattern in CONTENT_PATTERNS if pattern.search(line)]
    if has_jwt(line):
        kinds.append("jwt")
    unquoted = not is_source_path(path)
    doc = PurePosixPath(path).name.lower().endswith(DOC_SUFFIXES)
    if any((quoted and looks_like_secret(value, key))
           or (unquoted and not quoted and not CODE_CHARS.search(value)
               and looks_like_secret(doc_expression(value) if doc else value, key))
           for key, value, quoted in assigned_values(line)):
        kinds.append("assigned-secret")
    return kinds


def c_unquote(text):
    """Путь в C-кавычках git ("a\\tb", \\", восьмеричные байты) → строка."""
    if len(text) < 2 or not (text.startswith('"') and text.endswith('"')):
        return text
    body, out, index = text[1:-1], bytearray(), 0
    while index < len(body):
        char = body[index]
        if char == "\\" and index + 1 < len(body):
            octal = body[index + 1:index + 4]
            if re.fullmatch(r"[0-7]{3}", octal):
                out.append(int(octal, 8))
                index += 4
                continue
            if body[index + 1] in C_ESCAPES:
                out.append(C_ESCAPES[body[index + 1]])
                index += 2
                continue
        out += char.encode("utf-8", "surrogateescape")
        index += 1
    return out.decode("utf-8", "replace")


def diff_path(header):
    target = c_unquote(header.removesuffix("\t"))
    return target[2:] if target.startswith("b/") else None


def added_lines(diff_text):
    """Добавленные строки unified diff с -U0: (файл, номер строки, текст); строки с NUL — мимо."""
    path, line, in_header, after_minus = None, 0, False, False
    for raw in diff_text.split("\n"):
        if raw.startswith("diff --git "):
            path, in_header, after_minus = None, True, False
        elif in_header and raw.startswith("--- "):
            after_minus = True
        elif in_header and after_minus and raw.startswith("+++ "):
            path = diff_path(raw[4:])
        elif raw.startswith("@@"):
            in_header = False
            match = HUNK.match(raw)
            line = int(match.group(1)) if match else 0
        elif not in_header and path and raw.startswith("+"):
            if "\0" not in raw:
                yield path, line, raw[1:]
            line += 1


def name_finding(path, kind, commit):
    test = is_test_path(path)
    return {"file": path, "line": None, "kind": kind, "commit": commit,
            "test_path": test, "blocking": not test or kind == "project-rule"}


def file_findings(path, added, commit, post_image):
    """Находки добавленных строк одного файла: added — [(номер, текст)], post_image() — его строки.

    Итоговое содержимое читается, только если в добавленных строках есть заголовок или тело ключа;
    post_image() вернул None — окно собирается из одних добавленных строк.
    """
    test, keys = is_test_path(path), set()
    if any(pem_candidate(text) for _, text in added):
        lines = post_image()
        if lines is None:
            known = dict(added)
            lines = [known.get(number, "") for number in range(1, max(known) + 1)]
        keys = set(private_key_lines({number for number, _ in added}, lines))
    return [{"file": path, "line": number, "kind": kind, "commit": commit, "test_path": test,
             "blocking": not test}
            for number, text in added
            for kind in (["private-key"] if number in keys else []) + content_kinds(text, path)]


def diff_findings(diff, commit, post_image):
    """Находки diff по файлам; post_image(путь) — строки итогового содержимого файла или None."""
    by_path = {}
    for path, line, text in added_lines(diff):
        by_path.setdefault(path, []).append((line, text))
    return [item for path, added in by_path.items()
            for item in file_findings(path, added, commit, lambda path=path: post_image(path))]


def split_lines(data):
    return data.decode("utf-8", "replace").split("\n")


def worktree_lines(repo, path):
    """Строки файла в рабочем дереве; у симлинка — текст ссылки (её цель не читается); нет файла — None."""
    full = Path(repo) / path
    if full.is_symlink():
        return [os.readlink(full)]
    return split_lines(full.read_bytes()) if full.is_file() else None


def commit_lines(repo, commit, path):
    """Строки файла в коммите (итоговое содержимое для его diff); не прочитан — Failure."""
    return split_lines(git(repo, "cat-file", "blob", f"{commit}:{path}", binary=True).stdout)


def has_head(repo):
    return git(repo, "rev-parse", "--verify", "--quiet", "HEAD", ok=(0, 1)).returncode == 0


def in_tree(repo, tree, path):
    return git(repo, "cat-file", "-e", f"{tree}:{path}", ok=(0, 1, 128)).returncode == 0


def commit_files(repo, items):
    """Пути --files от корня: каталог — его отслеживаемые и новые файлы; пути нет нигде — Failure."""
    root, head, result = Path(repo).resolve(), has_head(repo), []
    for item in items:
        given = root / item
        # Сам симлинк — путь коммита: разыменовывается только каталог, содержимое ссылки не читается.
        parent = given.parent.resolve()
        path = given.resolve() if given.name in ("", ".", "..") else parent / given.name
        if not path.is_relative_to(root):
            raise Failure(f"файл вне репозитория: {item}")
        # git не добавляет путь за ссылкой; разыменованный путь проверил бы не тот файл.
        if parent != Path(os.path.normpath(given.parent)):
            raise Failure(f"путь через символическую ссылку на каталог: {item}")
        relative = path.relative_to(root).as_posix()
        if path.is_dir() and not path.is_symlink():
            listed = git(repo, "ls-files", "-z", "--", relative).stdout
            listed += git(repo, "ls-files", "-z", "-o", "--exclude-standard", "--", relative).stdout
            result += filter(None, listed.split("\0"))
        elif path.exists() or path.is_symlink() or (head and in_tree(repo, "HEAD", relative)):
            result.append(relative)
        else:
            raise Failure(f"нет ни на диске, ни в HEAD: {item}")
    return list(dict.fromkeys(result))


def scan_tracked_file(repo, path):
    diff = git(repo, "diff", *DIFF_FLAGS, "HEAD", "--", path, binary=True).stdout.decode("utf-8", "replace")
    return diff_findings(diff, None, lambda _: worktree_lines(repo, path))


def scan_new_file(repo, path, forbid):
    full, kind = Path(repo) / path, name_kind(path, forbid)
    findings = [name_finding(path, kind, None)] if kind else []
    if full.is_symlink() or not full.is_file():
        return findings
    lines = split_lines(full.read_bytes())
    added = [(number, text) for number, text in enumerate(lines, 1) if "\0" not in text]
    return findings + file_findings(path, added, None, lambda: lines)


def scan_files(repo, files, forbid):
    head, findings = has_head(repo), []
    for path in files:
        tracked = head and in_tree(repo, "HEAD", path)
        findings += scan_tracked_file(repo, path) if tracked else scan_new_file(repo, path, forbid)
    return findings


def push_sources(repo, source):
    """Адреса, куда уходит push: у remote — каждый push-адрес (треугольная схема), иначе сам адрес."""
    urls = remote_urls(repo, source, True) if source in remotes(repo) else []
    return urls or [remember_url(source)]


def fetch_tip(repo, source, branch):
    """SHA ветки на сервере; ветки нет — None; ошибка сети/доступа — Failure."""
    probe = run(["git", "ls-remote", "--exit-code", "--", source, f"refs/heads/{branch}"], repo)
    if probe.returncode == 2:
        return None
    checked(probe, "git ls-remote")
    git(repo, "fetch", "--no-tags", "--quiet", "--", source, f"refs/heads/{branch}", timeout=LONG_TIMEOUT)
    return git_out(repo, "rev-parse", "--verify", "FETCH_HEAD^{commit}")


def common_tips(repo, sources, branch):
    """(исключаемые вершины, вершины на каждом адресе): исключается только то, что есть на всех.

    Вершины совпали — она сама; разошлись — общие предки всех (merge-base --octopus --all);
    ветки нет хотя бы на одном адресе — исключать нечего. Ошибка чтения любого адреса — Failure.
    """
    tips = [fetch_tip(repo, source, branch) for source in sources]
    if not tips or None in tips:
        return [], []
    unique = list(dict.fromkeys(tips))
    if len(unique) == 1:
        return unique, unique
    bases = git(repo, "merge-base", "--octopus", "--all", *unique, ok=(0, 1)).stdout.split()
    return bases, unique


def range_start(repo, target):
    """(исключаемые вершины: ветка назначения и база, вершины базы, ограничения)."""
    source, dest_branch = target.get("remote") or target.get("url"), target.get("dest_branch")
    base = target.get("base_fetch") or {}
    if not source or not dest_branch:
        raise Failure("в target нет цели push или ветки назначения")
    for name in remotes(repo):
        remote_urls(repo, name, False)
        remote_urls(repo, name, True)
    limitations, base_start, base_tips = [], [], []
    start, _ = common_tips(repo, push_sources(repo, source), dest_branch)
    if base.get("source") and base.get("branch"):
        # Без PR база — ветка того же remote: читается там, куда уйдёт push, а не по адресу fetch.
        sources = [remember_url(base["source"])] if target.get("pr") else push_sources(repo, base["source"])
        try:
            base_start, base_tips = common_tips(repo, sources, base["branch"])
        except Failure as error:
            limitations.append(f"база не прочитана: {error}")
    if not start and not base_tips:
        raise Failure("ветки назначения на сервере нет, а базовая ветка не прочитана")
    return list(dict.fromkeys([*start, *base_start])), base_tips, limitations


def added_paths(log):
    """Разбор `git log -z --name-only --format=%x00%H`: (коммит, путь), от новых к старым.

    Перед SHA коммита — пустой участок, первый путь коммита начинается с перевода строки.
    """
    commit, expect_commit, first = None, True, False
    for token in log.split("\0"):
        if not token:
            expect_commit = True
        elif expect_commit:
            commit, expect_commit, first = token.strip(), False, True
            if not OBJECT_ID.match(commit):
                raise Failure("git log --name-only: не разобран список новых файлов")
        else:
            yield commit, token.removeprefix("\n") if first else token
            first = False


def new_file_findings(repo, revs, base_tips, forbid, merge_flags):
    log = git(repo, "log", *LOG_FLAGS, "-z", "--no-renames", *merge_flags, "--diff-filter=A",
              "--name-only", "--format=%x00%H", *revs, "--", timeout=LONG_TIMEOUT).stdout
    oldest = {}
    for commit, path in added_paths(log):
        oldest[path] = commit
    findings = []
    for path, commit in oldest.items():
        kind = name_kind(path, forbid)
        if kind and not (base_tips and all(in_tree(repo, tip, path) for tip in base_tips)):
            findings.append(name_finding(path, kind, commit))
    return findings


def commit_diffs(log):
    """Разбор `git log -p --format=%x00%H`: (коммит, diff); строка коммита — NUL и SHA целиком.

    log — строки вывода git, разделённые только по LF (split_lines).
    """
    commit, lines = None, []
    for raw in log:
        if raw.startswith("\0") and OBJECT_ID.fullmatch(raw[1:]):
            if commit:
                yield commit, "\n".join(lines)
            commit, lines = raw[1:], []
        else:
            lines.append(raw)
    if commit:
        yield commit, "\n".join(lines)


def scan_range(repo, target, forbid):
    exclude, base_tips, limitations = range_start(repo, target)
    revs, force_block = ["HEAD", *(f"^{sha}" for sha in exclude)], False
    merge_flags = ("--diff-merges=remerge",) if git_version(repo) >= REMERGE_GIT else ()
    if not merge_flags and git(repo, "rev-list", "--merges", "--count", *revs, "--",
                               timeout=LONG_TIMEOUT).stdout.strip() != "0":
        limitations.append("git старше 2.36: разрешение конфликтов в merge-коммитах не проверено")
        force_block = True
    findings = new_file_findings(repo, revs, base_tips, forbid, merge_flags)
    log = split_lines(git(repo, "log", *LOG_FLAGS, "-p", *DIFF_FLAGS, *merge_flags, "--format=%x00%H",
                          *revs, "--", timeout=LONG_TIMEOUT, binary=True).stdout)
    for commit, diff in commit_diffs(log):
        findings += diff_findings(diff, commit, lambda path, commit=commit: commit_lines(repo, commit, path))
    return findings, " ".join(revs), limitations, force_block


def read_target(path):
    if not path:
        raise Failure("для проверки диапазона нужен --target-json")
    try:
        target = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Failure(f"не прочитан --target-json: {error}") from error
    if not isinstance(target, dict):
        raise Failure("--target-json не объект")
    return target


def scan_result(mode, findings, limitations, force_block=False, **extra):
    block = force_block or any(item["blocking"] for item in findings)
    result = {"mode": mode, **extra, "block_commit": block and mode == "commit",
              "block_push": block and mode == "push", "findings": findings, "limitations": limitations}
    code = EXIT_OK if not block else EXIT_NO_COMMIT if mode == "commit" else EXIT_NO_PUSH
    return result, code


def command_scan(args):
    repo = git_out(args.repo, "rev-parse", "--show-toplevel")
    if args.files:
        return scan_result("commit", scan_files(repo, commit_files(repo, args.files), args.forbid), [])
    findings, revs, limitations, force_block = scan_range(repo, read_target(args.target_json), args.forbid)
    return scan_result("push", findings, limitations, force_block, range=revs)


def scan_failure(args, reason):
    return {"block_commit": bool(args.files), "block_push": not args.files, "findings": [], "reason": reason}


def main():
    parser = ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    target = sub.add_parser("target", help="цель push и проверка базовых веток")
    target.add_argument("--repo", required=True, help="каталог git worktree")
    target.add_argument("--pr", help="канонический URL PR")
    target.add_argument("--base-branch", help="BASE_BRANCH из detect-stack")
    target.add_argument("--remote", help="remote для push без PR, когда их несколько")
    target.set_defaults(func=command_target, on_failure=target_failure)
    scan = sub.add_parser("scan", help="секреты и постороннее")
    scan.add_argument("--repo", required=True, help="каталог git worktree")
    scan.add_argument("--target-json", help="файл с JSON от target: проверка публикуемого диапазона")
    scan.add_argument("--files", nargs="+",
                      help="файлы или каталоги коммита (от корня репозитория): проверка их изменений от HEAD")
    scan.add_argument("--forbid", action="append", default=[],
                      help="glob запрещённых правилами проекта файлов, можно повторять")
    scan.set_defaults(func=command_scan, on_failure=scan_failure)
    args = parser.parse_args()
    if args.command == "target" and args.pr and args.remote:
        parser.error("--remote только без --pr: цель PR задаёт его головной репозиторий")
    try:
        result, code = args.func(args)
    except Exception as error:  # noqa: BLE001 — любая ошибка даёт отказ с JSON, а не traceback
        reason = (str(error) if isinstance(error, Failure)
                  else f"внутренняя ошибка: {type(error).__name__}: {error}")
        result, code = args.on_failure(args, reason), EXIT_ERROR
    print(json.dumps(redact(result), ensure_ascii=False, indent=2))
    raise SystemExit(code)


if __name__ == "__main__":
    main()
