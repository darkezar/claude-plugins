#!/usr/bin/env python3
"""Проверяет перед коммитом и push правок ревью цель push, базовые ветки и секреты.

target — куда и можно ли пушить; scan — секреты и постороннее в коммите или публикуемом
диапазоне. Вывод — JSON в stdout. Любая неуверенность в git/gh даёт отказ (fail-closed).
Значения секретов не выводятся: только файл, строка, вид находки и SHA коммита.

Коды выхода: 0 — можно (коммит и push / без блокирующих находок); 3 — только локальный
коммит, push нет; 4 — коммита нет; 1 — ошибка данных или git (JSON с причиной); 2 — вызов.
"""

import argparse
import fnmatch
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from urllib.parse import quote, urlsplit


EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_NO_PUSH, EXIT_NO_COMMIT = 0, 1, 2, 3, 4
TIMEOUT = 30
WELL_KNOWN_BASES = ("main", "master", "develop", "trunk")
SCP_URL = re.compile(r"^(?:[^@/]+@)?([^:/]+):(?!//)(.+)$")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
NOT_FOUND = re.compile(r"HTTP 404")

TEMPLATE_SUFFIXES = (".example", ".dist", ".sample", ".template")
KEY_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".p8", ".jks", ".keystore")
BUILD_DIRS = {"node_modules", "vendor", "dist", "build"}
ARTIFACT_DIRS = {"coverage", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                 ".phpunit.cache", ".nyc_output"}
ARTIFACT_FILES = {".phpunit.result.cache", ".coverage"}
TEST_DIRS = {"tests", "test", "__tests__", "fixtures"}
TEST_FILE = re.compile(r"(?:_test\.|\.test\.|\.spec\.)[^/]*$")

EDGE = r"(?<![A-Za-z0-9_-])"
CONTENT_PATTERNS = (
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"(?<![0-9A-Z])AKIA[0-9A-Z]{16}(?![0-9A-Z])")),
    ("github-token", re.compile(EDGE + r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("sk-key", re.compile(EDGE + r"sk-[A-Za-z0-9_-]{20,}")),
    ("slack-token", re.compile(EDGE + r"xox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
)
SECRET_KEY = r"[A-Za-z0-9_.-]*(?:password|passwd|token|secret|api[_-]?key)[A-Za-z0-9_.-]*"
ASSIGNED = (
    re.compile(r"(?i)" + SECRET_KEY + r"[\"']?\s*[:=]>?\s*[\"']([^\"'\s]{16,})[\"']"),
    re.compile(r"(?i)^\s*(?:export\s+)?" + SECRET_KEY + r"=([^\s\"'#]{16,})\s*(?:#.*)?$"),
)
PLACEHOLDER = re.compile(r"\$\{|\{\{|<[^>]*>|%\(|\bchangeme\b|x{6,}|\*{4,}", re.IGNORECASE)
MIN_ENTROPY = 3.5


class Failure(Exception):
    """Ошибка git/gh или данных: вызывающий отвечает отказом с этой причиной."""


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(EXIT_USAGE, f"{self.prog}: {message}\n")


def run(args, cwd, timeout=TIMEOUT):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GH_PROMPT_DISABLED": "1", "LC_ALL": "C"}
    try:
        return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                              env=env, errors="replace")
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Failure(f"{args[0]} {args[1] if len(args) > 1 else ''}: {error}") from error


def git(repo, *args, ok=(0,)):
    result = run(["git", "-c", "core.quotePath=false", *args], repo)
    if result.returncode not in ok:
        raise Failure(f"git {args[0]}: {result.stderr.strip() or result.returncode}")
    return result


def git_out(repo, *args):
    return git(repo, *args).stdout.strip()


def git_config(repo, key):
    result = git(repo, "config", "--get", key, ok=(0, 1))
    return result.stdout.strip() or None


def gh_json(repo, *args):
    result = run(["gh", *args], repo)
    if result.returncode != 0:
        raise Failure(f"gh {' '.join(args[:2])}: {result.stderr.strip() or result.returncode}")
    try:
        return json.loads(result.stdout)
    except ValueError as error:
        raise Failure(f"gh {' '.join(args[:2])}: ответ не JSON") from error


def parse_repo_url(url):
    """Адрес git → (хост, owner/repo) в нижнем регистре; локальный путь и прочее → None."""
    url = (url or "").strip()
    if "://" in url:
        parts = urlsplit(url)
        if parts.scheme.lower() not in ("https", "http", "ssh", "git", "git+ssh", "ssh+git"):
            return None
        host, path = parts.hostname, parts.path
    else:
        match = SCP_URL.match(url)
        if not match:
            return None
        host, path = match.groups()
    path = path.strip("/")
    if path.lower().endswith(".git"):
        path = path[:-4]
    segments = path.split("/")
    if not host or len(segments) != 2 or not all(segments):
        return None
    return host.lower(), "/".join(segments).lower()


def remote_urls(repo, remote, push):
    args = ["remote", "get-url", "--all", remote]
    if push:
        args.insert(2, "--push")
    result = git(repo, *args, ok=(0, 2, 128))
    return result.stdout.split() if result.returncode == 0 else []


def remotes(repo):
    return git_out(repo, "remote").split()


def points_to(urls, target):
    return bool(urls) and all(parse_repo_url(url) == target for url in urls)


def remote_for(repo, target, push):
    """Первый remote, все адреса которого (push или fetch) ведут в target."""
    for name in remotes(repo):
        if points_to(remote_urls(repo, name, push), target):
            return name
    return None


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
        result = run(["git", "ls-remote", "--symref", ls_source, "HEAD"], repo)
        match = re.search(r"^ref: refs/heads/(\S+)\tHEAD$", result.stdout, re.MULTILINE)
        if result.returncode == 0 and match:
            return match.group(1)
    return None


def protected(repo, parsed, branch):
    """True/False по GitHub API; 404 — ветки нет (False); не удалось — None."""
    if not parsed:
        return None
    host, name = parsed
    result = run(["gh", "api", f"repos/{name}/branches/{quote(branch, safe='')}",
                  "--hostname", host], repo)
    if result.returncode != 0:
        return False if NOT_FOUND.search(result.stderr) else None
    try:
        value = json.loads(result.stdout).get("protected")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, bool) else None


class Decision:
    def __init__(self):
        self.commit, self.push, self.reasons, self.limitations = True, True, [], []

    def no_push(self, reason):
        self.push = False
        self.reasons.append(reason)

    def no_commit(self, reason):
        self.commit = self.push = False
        self.reasons.append(reason)


def check_bases(repo, decision, parsed, names, branches, fork):
    """Ветка из names или защищённая — базовая; local — без коммита, назначение — без push."""
    found = set(names)
    for role, branch in branches:
        if not branch:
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


def target_for_pr(repo, pr_url, base_branch, local):
    decision, out = Decision(), {"pr": pr_url}
    fields = ("url,headRepository,headRepositoryOwner,isCrossRepository,headRefName,"
              "baseRefName,maintainerCanModify")
    pr = gh_json(repo, "pr", "view", pr_url, "--json", fields)
    pr_parts = urlsplit(pr.get("url") or pr_url)
    host = (pr_parts.hostname or "").lower()
    base_path = pr_parts.path.strip("/").split("/")
    if not host or len(base_path) < 4 or base_path[2] != "pull":
        raise Failure("не удалось разобрать URL PR")
    base = (host, f"{base_path[0]}/{base_path[1]}".lower())
    head_repo = (pr.get("headRepository") or {}).get("name")
    head_owner = (pr.get("headRepositoryOwner") or {}).get("login")
    fork = bool(pr.get("isCrossRepository"))
    dest_branch, base_ref = pr.get("headRefName"), pr.get("baseRefName")
    out.update(is_fork=fork, dest_branch=dest_branch, local_branch=local,
               refspec=f"HEAD:refs/heads/{dest_branch}" if dest_branch else None)
    base_source = remote_for(repo, base, push=False) or f"https://{host}/{base[1]}.git"
    out["base_fetch"] = {"source": base_source, "branch": base_ref}
    if not head_repo or not head_owner or not dest_branch:
        decision.no_push("головной репозиторий PR недоступен (форк удалён?)")
        return decision, out
    head = (host, f"{head_owner}/{head_repo}".lower())
    out["dest_repo"] = f"{host}/{head_owner}/{head_repo}"
    if fork and not pr.get("maintainerCanModify"):
        try:
            viewer = gh_json(repo, "api", "user", "--hostname", host).get("login")
        except (Failure, AttributeError):
            viewer = None
        if not viewer or viewer.lower() != head_owner.lower():
            decision.no_push("нет прав на push в форк: не свой форк и maintainerCanModify=false")
    remote = remote_for(repo, head, push=True)
    url = None
    if not remote and local:
        for key in ("pushRemote", "remote"):
            value = git_config(repo, f"branch.{local}.{key}")
            if value in remotes(repo) and points_to(remote_urls(repo, value, True), head):
                remote = value
            elif value and points_to([value], head):
                url = value
            if remote or url:
                break
    if remote:
        out["remote"] = remote
    else:
        out["url"] = url or f"https://{host}/{head[1]}.git"
    names = set()
    if not fork:
        names = {name for name in (base_branch, base_ref, *WELL_KNOWN_BASES) if name}
        default = default_branch(repo, base, base_source)
        if not default:
            decision.no_push("не удалось прочитать ветку по умолчанию репозитория базы")
        else:
            names.add(default)
    out["base_branches"] = check_bases(repo, decision, head, names,
                                       (("local", local), ("dest", dest_branch)), fork)
    return decision, out


def target_without_pr(repo, base_branch, local):
    decision, out = Decision(), {"pr": None, "is_fork": False, "local_branch": local}
    if not local:
        decision.no_push("отсоединённый HEAD без PR")
        return decision, out
    upstream = git_config(repo, f"branch.{local}.remote")
    merge = git_config(repo, f"branch.{local}.merge")
    known = remotes(repo)
    if upstream:
        remote, dest_branch, set_upstream = upstream, local, False
        if upstream == ".":
            decision.no_push("upstream — локальная ветка")
        if merge != f"refs/heads/{local}":
            dest_branch = (merge or "").removeprefix("refs/heads/") or None
            decision.no_push("имя ветки upstream не совпадает с локальной")
    else:
        dest_branch, set_upstream = local, True
        remote = git_config(repo, "remote.pushDefault") or (known[0] if len(known) == 1 else None)
        if not remote:
            decision.no_push("remote не однозначен: нет upstream, remote.pushDefault и единственного remote")
            out["base_branches"] = []
            return decision, out
    urls = remote_urls(repo, remote, True) if remote in known else [remote]
    parsed = {parse_repo_url(url) for url in urls}
    dest = parsed.pop() if len(parsed) == 1 else None
    if len(parsed) > 0 or not urls:
        decision.no_push(f"адреса push remote {remote} ведут в разные репозитории")
        dest = None
    out["remote" if remote in known else "url"] = remote
    out.update(dest_branch=dest_branch, set_upstream=set_upstream,
               refspec=f"HEAD:refs/heads/{dest_branch}" if dest_branch else None,
               dest_repo=f"{dest[0]}/{dest[1]}" if dest else None)
    default = default_branch(repo, dest, remote)
    names = {name for name in (base_branch, *WELL_KNOWN_BASES) if name}
    if not default:
        decision.no_push("не удалось прочитать ветку по умолчанию remote")
    else:
        names.add(default)
    out["base_fetch"] = {"source": remote, "branch": base_branch or default}
    out["base_branches"] = check_bases(repo, decision, dest, names,
                                       (("local", local), ("dest", dest_branch)), False)
    return decision, out


def command_target(args):
    repo = git_out(args.repo, "rev-parse", "--show-toplevel")
    local = git(repo, "symbolic-ref", "--quiet", "--short", "HEAD", ok=(0, 1)).stdout.strip() or None
    if args.pr:
        decision, out = target_for_pr(repo, args.pr, args.base_branch, local)
    else:
        decision, out = target_without_pr(repo, args.base_branch, local)
    if not decision.push:
        out.pop("set_upstream", None)
    result = {"commit": decision.commit, "push": decision.push, **out,
              "reason": "; ".join(decision.reasons) or "цель push определена",
              "limitations": decision.limitations, "repo_dir": repo}
    code = EXIT_OK if decision.push else EXIT_NO_PUSH if decision.commit else EXIT_NO_COMMIT
    return result, code


def is_test_path(path):
    parts = PurePosixPath(path).parts
    return any(part in TEST_DIRS for part in parts[:-1]) or bool(TEST_FILE.search(parts[-1]))


def name_kind(path, forbid):
    base_name = PurePosixPath(path).name
    parts = [part.lower() for part in PurePosixPath(path).parts]
    name = parts[-1]
    if name.endswith(TEMPLATE_SUFFIXES):
        return None
    if any(fnmatch.fnmatch(path, glob) or fnmatch.fnmatch(base_name, glob) for glob in forbid):
        return "project-rule"
    if name.startswith(".env"):
        return "env-file"
    if name.endswith(KEY_FILE_SUFFIXES):
        return "private-key-file"
    if "credentials" in name:
        return "credentials-file"
    if re.search(r"service[-_]?account", name) and name.endswith(".json"):
        return "service-account"
    if ".local." in name or name.endswith(".local") or path.endswith(".idea/workspace.xml"):
        return "local-settings"
    if any(part in BUILD_DIRS for part in parts[:-1]):
        return "dependency-or-build"
    if (any(part in ARTIFACT_DIRS for part in parts[:-1]) or name in ARTIFACT_FILES
            or name.endswith(".pyc")):
        return "check-artifact"
    return None


def entropy(value):
    counts = {char: value.count(char) for char in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def content_kinds(line):
    kinds = [kind for kind, pattern in CONTENT_PATTERNS if pattern.search(line)]
    for pattern in ASSIGNED:
        match = pattern.search(line)
        if match and not PLACEHOLDER.search(match.group(1)) and entropy(match.group(1)) >= MIN_ENTROPY:
            kinds.append("assigned-secret")
            break
    return kinds


def added_lines(diff_text):
    """Добавленные строки unified diff с -U0: (файл, номер строки, текст)."""
    path, line = None, 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:].strip('"')
            path = target[2:] if target.startswith("b/") else None
        elif raw.startswith("@@"):
            match = HUNK.match(raw)
            line = int(match.group(1)) if match else 0
        elif raw.startswith("+") and path:
            yield path, line, raw[1:]
            line += 1
        elif raw.startswith(" "):
            line += 1


def finding(path, line, kind, commit, content):
    test = content and is_test_path(path)
    return {"file": path, "line": line, "kind": kind, "commit": commit,
            "test_path": bool(test), "blocking": not test}


DIFF_FLAGS = ("--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "-U0")


def scan_commit_files(repo, files, forbid):
    findings, has_head = [], git(repo, "rev-parse", "--verify", "--quiet", "HEAD", ok=(0, 1)).returncode == 0
    for path in files:
        in_head = has_head and git(repo, "cat-file", "-e", f"HEAD:{path}", ok=(0, 128)).returncode == 0
        if in_head:
            diff = git(repo, "diff", *DIFF_FLAGS, "HEAD", "--", path).stdout
            for file, line, text in added_lines(diff):
                findings += [finding(file, line, kind, None, True) for kind in content_kinds(text)]
            continue
        full = Path(repo) / path
        if not full.is_file():
            continue
        kind = name_kind(path, forbid)
        if kind:
            findings.append(finding(path, None, kind, None, False))
        data = full.read_bytes()
        if b"\0" in data:
            continue
        for number, text in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            findings += [finding(path, number, kind, None, True) for kind in content_kinds(text)]
    return findings


def fetch_tip(repo, source, branch):
    """SHA ветки на сервере; ветки нет — None; ошибка сети/доступа — Failure."""
    probe = run(["git", "ls-remote", "--exit-code", source, f"refs/heads/{branch}"], repo)
    if probe.returncode == 2:
        return None
    if probe.returncode != 0:
        raise Failure(f"git ls-remote {source}: {probe.stderr.strip() or probe.returncode}")
    git(repo, "fetch", "--no-tags", "--quiet", source, f"refs/heads/{branch}")
    return git_out(repo, "rev-parse", "--verify", "FETCH_HEAD^{commit}")


def scan_range(repo, target, forbid):
    source = target.get("remote") or target.get("url")
    dest_branch, base = target.get("dest_branch"), target.get("base_fetch") or {}
    if not source or not dest_branch:
        raise Failure("в target нет цели push или ветки назначения")
    limitations, base_tip = [], None
    start = fetch_tip(repo, source, dest_branch)
    if base.get("source") and base.get("branch"):
        try:
            base_tip = fetch_tip(repo, base["source"], base["branch"])
        except Failure as error:
            limitations.append(f"база не прочитана: {error}")
    if start is None:
        if base_tip is None:
            raise Failure("ветки назначения на сервере нет, а базовая ветка не прочитана")
        start = base_tip
    span = f"{start}..HEAD"
    findings = []
    names = git(repo, "diff", "--diff-filter=A", "--name-only", "-z", span).stdout.split("\0")
    for path in filter(None, names):
        if base_tip and git(repo, "cat-file", "-e", f"{base_tip}:{path}", ok=(0, 128)).returncode == 0:
            continue
        kind = name_kind(path, forbid)
        if kind:
            added = git_out(repo, "log", "--format=%H", "--diff-filter=A", span, "--", path).split()
            findings.append(finding(path, None, kind, added[-1] if added else None, False))
    log = git(repo, "log", "-p", *DIFF_FLAGS, "--format=%x01%H", span).stdout
    for chunk in log.split("\x01")[1:]:
        commit, _, diff = chunk.partition("\n")
        for file, line, text in added_lines(diff):
            findings += [finding(file, line, kind, commit.strip(), True) for kind in content_kinds(text)]
    return findings, span, limitations


def relative_files(repo, files):
    root, result = Path(repo).resolve(), []
    for item in files:
        path = (root / item).resolve() if not Path(item).is_absolute() else Path(item).resolve()
        if not path.is_relative_to(root):
            raise Failure(f"файл вне репозитория: {item}")
        result.append(path.relative_to(root).as_posix())
    return result


def command_scan(args):
    repo = git_out(args.repo, "rev-parse", "--show-toplevel")
    if args.files:
        findings = scan_commit_files(repo, relative_files(repo, args.files), args.forbid)
        block = any(item["blocking"] for item in findings)
        return {"mode": "commit", "block_commit": block, "block_push": False,
                "findings": findings, "limitations": []}, EXIT_NO_COMMIT if block else EXIT_OK
    if not args.target_json:
        raise Failure("для проверки диапазона нужен --target-json")
    try:
        target = json.loads(Path(args.target_json).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Failure(f"не прочитан --target-json: {error}") from error
    if not isinstance(target, dict):
        raise Failure("--target-json не объект")
    findings, span, limitations = scan_range(repo, target, args.forbid)
    block = any(item["blocking"] for item in findings)
    return {"mode": "push", "range": span, "block_commit": False, "block_push": block,
            "findings": findings, "limitations": limitations}, EXIT_NO_PUSH if block else EXIT_OK


def main():
    parser = ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    target = sub.add_parser("target", help="цель push и проверка базовых веток")
    target.add_argument("--repo", required=True, help="каталог git worktree")
    target.add_argument("--pr", help="канонический URL PR")
    target.add_argument("--base-branch", help="BASE_BRANCH из detect-stack")
    scan = sub.add_parser("scan", help="секреты и постороннее")
    scan.add_argument("--repo", required=True, help="каталог git worktree")
    scan.add_argument("--target-json", help="файл с JSON от target: проверка публикуемого диапазона")
    scan.add_argument("--files", nargs="+", help="файлы коммита (пути от корня репозитория): проверка их изменений от HEAD")
    scan.add_argument("--forbid", action="append", default=[],
                      help="glob запрещённых правилами проекта файлов, можно повторять")
    args = parser.parse_args()
    try:
        result, code = (command_target if args.command == "target" else command_scan)(args)
    except Failure as error:
        # Без уверенности — отказ: target — коммит только локальный, scan — блок своего шага.
        if args.command == "target":
            result = {"commit": True, "push": False, "reason": str(error)}
        else:
            result = {"block_commit": bool(args.files), "block_push": not args.files,
                      "findings": [], "reason": str(error)}
        code = EXIT_ERROR
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(code)


if __name__ == "__main__":
    main()
