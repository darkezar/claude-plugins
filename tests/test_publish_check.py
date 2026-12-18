"""Выбор цели push, базовые ветки и поиск секретов перед публикацией правок ревью."""

import base64
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "plugins/review-kit/scripts/publish_check.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
REAL_GIT = shutil.which("git")
UPSTREAM = "https://github.com/owner/repo"
PR_URL = f"{UPSTREAM}/pull/7"
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
BASE64 = string.ascii_letters + string.digits + "+/"
PEM_HEADER = "-----BEGIN RSA " + "PRIVATE KEY-----"
PEM_PLAIN, PEM_END = "-----BEGIN " + "PRIVATE KEY-----", "-----END " + "PRIVATE KEY-----"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTYifQ" + ".c2lnbmF0dXJlLXRlc3Q"


def random_value(length, seed, alphabet=string.ascii_letters + string.digits):
    """Случайная строка без литерала в репозитории; префикс гарантирует три класса символов."""
    rng = random.Random(seed)
    return "Qm7" + "".join(rng.choice(alphabet) for _ in range(length - 3))


def random_hex(length, seed):
    rng = random.Random(seed)
    return "".join(rng.choice(string.digits + "abcdef") for _ in range(length))


def real_git_version():
    """Версия git так же, как в publish_check.py: первые два числа `git version`."""
    output = subprocess.run([REAL_GIT, "version"], capture_output=True, text=True).stdout
    match = re.search(r"(\d+)\.(\d+)", output)
    return (int(match[1]), int(match[2])) if match else (0, 0)


def load_script():
    spec = importlib.util.spec_from_file_location("publish_check_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_launcher(path, script):
    path.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{script}" "$@"\n')
    path.chmod(0o755)


def isolated_env(root, bin_dir, spec_file, log_file):
    """Окружение без чужих GIT_*/GH_*: PATH — только поддельные gh/ssh и git, сеть git закрыта."""
    env = {key: value for key, value in os.environ.items() if not key.startswith(("GIT_", "GH_"))}
    env.update({
        "PATH": str(bin_dir), "HOME": str(root), "GIT_CONFIG_GLOBAL": str(root / "gitconfig"),
        "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.com",
        "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.com",
        "GIT_CONFIG_COUNT": "3",
        "GIT_CONFIG_KEY_0": "protocol.https.allow", "GIT_CONFIG_VALUE_0": "never",
        "GIT_CONFIG_KEY_1": "protocol.http.allow", "GIT_CONFIG_VALUE_1": "never",
        "GIT_CONFIG_KEY_2": "protocol.ssh.allow", "GIT_CONFIG_VALUE_2": "never",
        "FAKE_SPEC": str(spec_file), "FAKE_LOG": str(log_file),
    })
    return env


class Check:
    """Запуск publish_check.py: .proc — процесс, .json — разобранный stdout."""

    def __init__(self, proc):
        self.proc = proc
        self.json = json.loads(proc.stdout)

    def kinds(self):
        return [(item["file"], item["kind"], item["blocking"]) for item in self.json["findings"]]


class PublishCheckCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        write_launcher(self.bin / "gh", FIXTURES / "fake_gh.py")
        write_launcher(self.bin / "ssh", FIXTURES / "fake_ssh.py")
        (self.bin / "git").symlink_to(REAL_GIT)
        (self.root / "gitconfig").write_text("")
        self.spec_file, self.log_file = self.root / "spec.json", self.root / "calls.log"
        self.gh_spec({})
        self.env = isolated_env(self.root, self.bin, self.spec_file, self.log_file)
        self.bare = self.root / "remote.git"
        self.work = self.root / "work"
        self.git(self.root, "init", "--quiet", "--bare", "-b", "main", str(self.bare))
        self.git(self.root, "init", "--quiet", "-b", "main", str(self.work))
        self.commit("README.md", "hello\n")
        self.git(self.work, "remote", "add", "origin", str(self.bare))
        self.git(self.work, "push", "--quiet", "-u", "origin", "main")

    def tearDown(self):
        self.temp.cleanup()

    def gh_spec(self, spec):
        self.spec_file.write_text(json.dumps({"default_branch": "main", **spec}))

    def git(self, cwd, *args):
        result = subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout.strip()

    def head(self):
        return self.git(self.work, "rev-parse", "HEAD")

    def write(self, path, text):
        target = self.work / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(self, path, text):
        self.write(path, text)
        self.git(self.work, "add", "--", path)
        self.git(self.work, "commit", "--quiet", "-m", f"change {path}")
        return self.head()

    def check(self, *args, code=None, env=None):
        proc = subprocess.run([sys.executable, "-I", str(SCRIPT), *args], cwd=self.root,
                              env={**self.env, **(env or {})}, capture_output=True, text=True, timeout=60)
        if code is not None:
            self.assertEqual(code, proc.returncode, proc.stdout + proc.stderr)
        return Check(proc)

    def target(self, *extra, code=None, env=None):
        return self.check("target", "--repo", str(self.work), *extra, code=code, env=env).json

    def pull_request(self, head_owner="owner", head_ref="feature", fork=False, maintainer=False, oid=None):
        return {"url": PR_URL, "headRepository": {"name": "repo"},
                "headRepositoryOwner": {"login": head_owner}, "isCrossRepository": fork,
                "headRefName": head_ref, "headRefOid": oid or self.head(), "baseRefName": "main",
                "maintainerCanModify": maintainer}

    def scan_files(self, *files, code=None, forbid=()):
        extra = [arg for glob in forbid for arg in ("--forbid", glob)]
        return self.check("scan", "--repo", str(self.work), *extra, "--files", *files, code=code)

    def scan_range(self, code=None, target=None):
        path = self.root / "target.json"
        path.write_text(json.dumps(target or self.target()))
        return self.check("scan", "--repo", str(self.work), "--target-json", str(path), code=code)

    def branch_target(self, branch):
        return {"remote": "origin", "dest_branch": branch,
                "base_fetch": {"source": "origin", "branch": "main"}}

    def assert_assigned(self, catches, ignores, path="app.conf", kind="assigned-secret"):
        """Строка 2 файла path: catches — одна блокирующая находка kind, ignores — без находок.

        По умолчанию файл конфигурации: в нём проверяются и значения без кавычек.
        """
        self.commit(path, "x = 1\n")
        for line, expected in [(line, [(path, kind, True)]) for line in catches] + \
                              [(line, []) for line in ignores]:
            with self.subTest(path=path, line=line):
                self.write(path, f"x = 1\n{line}\n")
                check = self.scan_files(path)
                self.assertEqual(expected, check.kinds())
                self.assertTrue(all(f["line"] == 2 for f in check.json["findings"]))

    def assert_private_key(self, cases, blocks):
        """Файлы целиком: scan --files нового файла и диапазон с его коммитом — private-key или нет."""
        self.git(self.work, "checkout", "--quiet", "-B", "pem-check", "main")
        for path, text, lines in cases:
            expected = [(path, line) for line in lines] if blocks else []
            self.write(path, text)
            with self.subTest(path=path, mode="files"):
                check = self.scan_files(path)
                self.assertEqual(expected, [(f["file"], f["line"]) for f in check.json["findings"]
                                            if f["kind"] == "private-key"])
            self.git(self.work, "add", "--", path)
            self.git(self.work, "commit", "--quiet", "-m", f"add {path}")
            with self.subTest(path=path, mode="range"):
                check = self.scan_range(target=self.branch_target("pem-check"))
                self.assertEqual(expected, [(f["file"], f["line"]) for f in check.json["findings"]
                                            if f["kind"] == "private-key" and f["file"] == path])

    def set_fake_git(self, body):
        """bin/git — sh-обёртка: body перед вызовом настоящего git."""
        (self.bin / "git").unlink()
        (self.bin / "git").write_text(f'#!/bin/sh\n{body}\nexec "{REAL_GIT}" "$@"\n')
        (self.bin / "git").chmod(0o755)


class TargetWithPullRequestTest(PublishCheckCase):
    def test_fork_checkout_pushes_its_main_to_the_fork_url_from_branch_config(self):
        # gh pr checkout форка: origin — апстрим, branch.<b>.remote — прямой URL форка.
        self.git(self.work, "remote", "set-url", "origin", f"{UPSTREAM}.git")
        self.git(self.work, "config", "branch.main.remote", "git@github.com:Me/Repo.git")
        self.git(self.work, "config", "branch.main.merge", "refs/heads/main")
        self.gh_spec({"pr": self.pull_request("me", "main", fork=True), "viewer": "me"})
        result = self.target("--pr", PR_URL, "--base-branch", "main", code=0)
        self.assertTrue(result["push"])
        self.assertTrue(result["is_fork"])
        self.assertEqual("git@github.com:Me/Repo.git", result["url"])
        self.assertEqual("HEAD:refs/heads/main", result["refspec"])
        self.assertEqual("origin", result["base_fetch"]["source"])

    def test_protected_fork_branch_and_foreign_fork_are_not_pushed(self):
        self.git(self.work, "config", "branch.main.remote", "https://github.com/me/repo.git")
        pr = self.pull_request("me", "main", fork=True)
        for case, spec, code, commit in (
            # Защищённая в форке main — базовая и для локальной ветки: коммита тоже нет.
            ("protected", {"pr": pr, "viewer": "me", "protected": {"main": True}}, 4, False),
            ("foreign", {"pr": pr, "viewer": "reviewer"}, 3, True),
        ):
            with self.subTest(case=case):
                self.gh_spec(spec)
                result = self.target("--pr", PR_URL, code=code)
                self.assertFalse(result["push"])
                self.assertEqual(commit, result["commit"])

    def test_remote_counts_only_if_every_push_url_points_to_the_head_repository(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "add", "mirror", f"{UPSTREAM}.git")
        self.git(self.work, "remote", "set-url", "--add", "--push", "mirror", f"{UPSTREAM}.git")
        self.git(self.work, "remote", "set-url", "--add", "--push", "mirror",
                 "https://github.com/other/repo.git")
        self.git(self.work, "remote", "add", "gh", "git@github.com:Owner/Repo.git")
        self.gh_spec({"pr": self.pull_request()})
        result = self.target("--pr", PR_URL, code=0)
        self.assertEqual("gh", result["remote"])
        self.git(self.work, "remote", "remove", "gh")
        result = self.target("--pr", PR_URL, code=0)
        self.assertNotIn("remote", result)
        self.assertEqual(f"{UPSTREAM}.git", result["url"])
        self.assertEqual("HEAD:refs/heads/feature", result["refspec"])

    def test_ssh_host_alias_resolves_through_ssh_config(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "add", "fork", "git@gh-me:me/repo.git")
        self.gh_spec({"pr": self.pull_request("me", fork=True), "viewer": "me",
                      "ssh_hosts": {"gh-me": "github.com"}})
        result = self.target("--pr", PR_URL, code=0)
        self.assertEqual("fork", result["remote"])
        ssh_calls = [call for call in map(json.loads, self.log_file.read_text().splitlines())
                     if call[0] == "ssh"]
        self.assertTrue(ssh_calls)
        self.assertTrue(all(call[1] == "-G" for call in ssh_calls))

    def test_ssh_alias_uses_the_config_from_core_ssh_command(self):
        config = self.root / "ssh config"
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "add", "fork", "git@gh-me:me/repo.git")
        self.git(self.work, "config", "core.sshCommand", f"ssh -o BatchMode=yes -F '{config}'")
        self.gh_spec({"pr": self.pull_request("me", fork=True), "viewer": "me",
                      "ssh_configs": {str(config): {"gh-me": "github.com"}}})
        result = self.target("--pr", PR_URL, code=0)
        self.assertEqual("fork", result.get("remote"))
        ssh_calls = [call for call in map(json.loads, self.log_file.read_text().splitlines())
                     if call[0] == "ssh"]
        self.assertIn(["ssh", "-G", "-F", str(config), "gh-me"], ssh_calls)

    def test_ssh_config_path_expands_home_and_variables(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "add", "fork", "git@gh-me:me/repo.git")
        for command in ("ssh -F ~/cfg", "ssh -F $HOME/cfg", "ssh -F${HOME}/cfg"):
            with self.subTest(command=command):
                self.git(self.work, "config", "core.sshCommand", command)
                self.gh_spec({"pr": self.pull_request("me", fork=True), "viewer": "me",
                              "ssh_configs": {str(self.root / "cfg"): {"gh-me": "github.com"}}})
                self.assertEqual("fork", self.target("--pr", PR_URL, code=0).get("remote"))

    def test_empty_head_ref_name_is_not_pushed(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.gh_spec({"pr": self.pull_request(head_ref="")})
        result = self.target("--pr", PR_URL, code=3)
        self.assertFalse(result["push"])
        self.assertTrue(result["commit"])
        self.assertIsNone(result["refspec"])

    def test_deleted_fork_gives_no_target(self):
        pr = {**self.pull_request("me", fork=True), "headRepository": None}
        self.gh_spec({"pr": pr})
        result = self.target("--pr", PR_URL, code=3)
        self.assertFalse(result["push"])
        self.assertNotIn("url", result)
        self.assertNotIn("remote", result)

    def test_same_repository_pr_from_main_is_a_base_branch(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.gh_spec({"pr": self.pull_request(head_ref="main")})
        result = self.target("--pr", PR_URL, code=3)
        self.assertFalse(result["push"])
        self.assertIn("main", result["base_branches"])
        self.git(self.work, "checkout", "--quiet", "main")
        result = self.target("--pr", PR_URL, code=4)
        self.assertFalse(result["commit"])

    def test_default_or_protected_base_blocks_and_unchecked_protection_is_a_limitation(self):
        self.git(self.work, "checkout", "--quiet", "-b", "release")
        pr = self.pull_request(head_ref="release")
        for case, spec, code, push, limited in (
            ("unreadable-default", {"default_branch": None}, 3, False, False),
            ("default", {"default_branch": "release"}, 4, False, False),
            ("protected", {"protected": {"release": True}}, 4, False, False),
            ("unchecked", {"protected": {"release": "error"}}, 0, True, True),
        ):
            with self.subTest(case=case):
                self.gh_spec({"pr": pr, **spec})
                result = self.target("--pr", PR_URL, code=code)
                self.assertEqual(push, result["push"])
                self.assertEqual(limited, bool(result["limitations"]))

    def test_unsafe_head_ref_names_are_not_pushed(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        for name in ("-oops", "a..b", "feat;rm", "bad name", "x.lock", "a//b"):
            with self.subTest(name=name):
                self.gh_spec({"pr": self.pull_request(head_ref=name)})
                result = self.target("--pr", PR_URL, code=3)
                self.assertEqual("недопустимое имя ветки назначения", result["reason"])
                self.assertIsNone(result["refspec"])

    def test_head_must_contain_the_pr_head_commit(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        published = self.head()
        self.git(self.work, "checkout", "--quiet", "-b", "other")
        foreign = self.commit("other.txt", "x\n")
        self.git(self.work, "checkout", "--quiet", "feature")
        self.commit("mine.txt", "y\n")
        for case, oid, code, reason in (
            ("unknown", "1" * 40, 3, "голова PR неизвестна локально"),
            ("diverged", foreign, 3, "HEAD не содержит голову PR"),
            ("ancestor", published, 0, "цель push определена"),
        ):
            with self.subTest(case=case):
                self.gh_spec({"pr": self.pull_request(oid=oid)})
                result = self.target("--pr", PR_URL, code=code)
                self.assertIn(reason, result["reason"])


class TargetWithoutPullRequestTest(PublishCheckCase):
    def test_upstream_must_have_the_same_non_base_name(self):
        result = self.target(code=4)
        self.assertFalse(result["commit"])
        self.assertIn("main", result["base_branches"])
        self.git(self.work, "checkout", "--quiet", "-b", "work", "--track", "origin/main")
        result = self.target(code=3)
        self.assertTrue(result["commit"])
        self.assertFalse(result["push"])

    def test_new_branch_goes_to_the_only_remote_with_an_explicit_refspec(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        result = self.target(code=0)
        self.assertEqual("origin", result["remote"])
        self.assertEqual("HEAD:refs/heads/feature", result["refspec"])
        self.assertTrue(result["set_upstream"])
        self.git(self.work, "remote", "add", "second", str(self.bare))
        self.assertFalse(self.target(code=3)["push"])
        self.git(self.work, "config", "remote.pushDefault", "second")
        self.assertEqual("second", self.target(code=0)["remote"])

    def test_explicit_remote_chooses_among_several(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "add", "second", str(self.bare))
        for case, extra, code, remote in (
            ("ambiguous", (), 3, None),
            ("chosen", ("--remote", "second"), 0, "second"),
            ("missing", ("--remote", "nope"), 3, None),
        ):
            with self.subTest(case=case):
                result = self.target(*extra, code=code)
                self.assertEqual(remote, result.get("remote"))
                self.assertEqual(code == 0, "set_upstream" in result)
        self.git(self.work, "checkout", "--quiet", "main")
        self.assertFalse(self.target("--remote", "second", code=4)["commit"])

    def test_base_branch_without_upstream_and_with_two_remotes_is_not_committed(self):
        self.git(self.work, "branch", "--unset-upstream")
        self.git(self.work, "remote", "add", "second", str(self.bare))
        result = self.target(code=4)
        self.assertFalse(result["commit"])

    def test_detached_head_without_pr_stays_local(self):
        self.git(self.work, "checkout", "--quiet", "--detach")
        result = self.target(code=3)
        self.assertTrue(result["commit"])
        self.assertFalse(result["push"])

    def test_upstream_value_is_not_a_git_option(self):
        marker = self.root / "pwned"
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        # PATH тестов урезан: touch — абсолютным путём, иначе команда не выполнилась бы и без `--`.
        upload_pack = f"--upload-pack={shutil.which('touch')} {marker}"
        self.git(self.work, "config", "branch.feature.remote", upload_pack)
        self.git(self.work, "config", "branch.feature.merge", "refs/heads/feature")
        result = self.target(code=3)
        self.assertFalse(result["push"])
        self.assertFalse(marker.exists())

    def test_credentials_in_the_upstream_url_are_hidden(self):
        token = "s3cr3t" + "Token"
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        url = f"https://dev:{token}@github.com/owner/repo.git"
        self.git(self.work, "config", "branch.feature.remote", url)
        self.git(self.work, "config", "branch.feature.merge", "refs/heads/feature")
        check = self.check("target", "--repo", str(self.work), code=0)
        self.assertNotIn(token, check.proc.stdout + check.proc.stderr)
        self.assertTrue(check.json["push"])
        self.assertEqual("https://github.com/owner/repo.git", check.json["url"])
        self.assertEqual("https://github.com/owner/repo.git", check.json["base_fetch"]["source"])
        self.assertIn("учётные данные из адреса не используются, push через credential helper",
                      check.json["limitations"])

    def test_ssh_url_keeps_the_user_and_drops_only_the_password(self):
        password = "s3cr3t" + "Pass"
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "config", "branch.feature.merge", "refs/heads/feature")
        for url, expected in ((f"ssh://dev:{password}@github.com/owner/repo.git",
                               "ssh://dev@github.com/owner/repo.git"),
                              (f"dev:{password}@github.com:owner/repo.git",
                               "dev@github.com:owner/repo.git")):
            with self.subTest(url=expected):
                self.git(self.work, "config", "branch.feature.remote", url)
                check = self.check("target", "--repo", str(self.work), code=0)
                self.assertNotIn(password, check.proc.stdout + check.proc.stderr)
                self.assertEqual(expected, check.json["url"])
                self.assertEqual(expected, check.json["base_fetch"]["source"])

    def test_password_with_an_unescaped_at_sign_does_not_leak(self):
        head, tail = "s3c" + "r3t", "T0k" + "enTail"
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "config", "branch.feature.remote",
                 f"https://dev:{head}@{tail}@github.com/owner/repo.git")
        self.git(self.work, "config", "branch.feature.merge", "refs/heads/feature")
        check = self.check("target", "--repo", str(self.work), code=0)
        output = check.proc.stdout + check.proc.stderr
        self.assertNotIn(head, output)
        self.assertNotIn(tail, output)
        self.assertEqual("https://github.com/owner/repo.git", check.json["url"])

    def test_password_with_quotes_and_spaces_does_not_leak(self):
        password = "p'q " + '"Zx' + "9tail"
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "config", "branch.feature.remote", f"https://u:{password}@github.com/o/r.git")
        self.git(self.work, "config", "branch.feature.merge", "refs/heads/feature")
        check = self.check("target", "--repo", str(self.work), code=0)
        for part in ("p'q", '"Zx', "9tail"):
            self.assertNotIn(part, check.proc.stdout + check.proc.stderr)
        self.assertEqual("https://github.com/o/r.git", check.json["url"])

    def test_unparsable_upstream_url_still_answers_with_json(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "config", "branch.feature.remote", "https://[::1/x")
        self.git(self.work, "config", "branch.feature.merge", "refs/heads/feature")
        result = self.target()
        self.assertFalse(result["push"])
        self.assertTrue(result["commit"])

    def test_git_location_variables_of_the_caller_are_ignored(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        other = self.root / "other"
        other.mkdir()
        env = {"GIT_DIR": str(self.bare), "GIT_WORK_TREE": str(other),
               "GIT_INDEX_FILE": str(self.root / "index")}
        result = self.target(code=0, env=env)
        self.assertEqual("feature", result["local_branch"])

    def test_missing_gh_is_only_a_limitation(self):
        (self.bin / "gh").unlink()
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "set-url", "--push", "origin", f"{UPSTREAM}.git")
        result = self.target(code=0)
        self.assertTrue(result["push"])
        self.assertEqual("github.com/owner/repo", result["dest_repo"])
        self.assertIn("защита ветки feature не проверена", result["limitations"])


class ScanTest(PublishCheckCase):
    def test_templates_and_test_fixtures_do_not_block_the_commit(self):
        self.write(".env.example", "API_KEY=changeme\n")
        self.write("tests/fixtures/session.yml", f"token: {JWT}\n")
        check = self.scan_files(".env.example", "tests/fixtures/session.yml", code=0)
        self.assertFalse(check.json["block_commit"])
        # JWT у ключа token — ещё и assigned-secret; в тестовом пути обе находки не блокируют.
        self.assertEqual([("jwt", True, False), ("assigned-secret", True, False)],
                         [(f["kind"], f["test_path"], f["blocking"]) for f in check.json["findings"]])

    def test_real_key_in_a_new_file_blocks_the_commit_without_printing_it(self):
        self.write("src/settings.py", f'AWS_ID = "{AWS_KEY}"\n')
        self.write(".env", "DEBUG=1\n")
        check = self.scan_files("src/settings.py", ".env", code=4)
        self.assertTrue(check.json["block_commit"])
        self.assertEqual({("src/settings.py", "aws-access-key", True), (".env", "env-file", True)},
                         set(check.kinds()))
        self.assertNotIn(AWS_KEY, check.proc.stdout + check.proc.stderr)

    def test_file_names(self):
        cases = (
            # путь, --forbid, ожидаемый вид (None — не находка), блокирует ли
            (".npmrc", (), "credentials-file", True),
            (".pypirc", (), "credentials-file", True),
            (".netrc", (), "credentials-file", True),
            (".pgpass", (), "credentials-file", True),
            ("keys/id_rsa", (), "private-key-file", True),
            ("keys/id_ed25519", (), "private-key-file", True),
            ("keys/id_ed25519.pub", (), None, None),
            ("config/main-local.php", (), "local-settings", True),
            ("config/credentials.json", (), "credentials-file", True),
            ("deploy/gcp-credentials.json", (), "credentials-file", True),
            ("service-account-prod.json", (), "service-account", True),
            ("src/auth/credentials.py", (), None, None),
            ("dist/app.js", (), "dependency-or-build", True),
            ("src/build/plan.py", (), None, None),
            ("packages/a/node_modules/x.js", (), "dependency-or-build", True),
            ("tests/.env", (), "env-file", False),
            ("src/app.test.js.pem", (), "private-key-file", False),
            ("tests/dump.sql", ("*.sql",), "project-rule", True),
            ("config/app.env.example", ("*.example",), "project-rule", True),
        )
        for path, forbid, kind, blocking in cases:
            with self.subTest(path=path):
                self.write(path, "x\n")
                check = self.scan_files(path, forbid=forbid)
                expected = [(path, kind, blocking)] if kind else []
                self.assertEqual(expected, check.kinds())

    def test_exact_token_formats(self):
        cases = (
            ("stripe-key", "sk_" + "live_" + random_value(24, 1)),
            ("stripe-key", "rk_" + "live_" + random_value(24, 2)),
            ("github-token", "github_" + "pat_" + random_value(30, 3, string.ascii_letters + "_")),
            ("npm-token", "npm_" + random_value(36, 4)),
            ("google-api-key", "AIza" + random_value(35, 5, string.ascii_letters + "_-")),
            ("private-key", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\\n" + random_value(64, 6, BASE64)),
        )
        self.commit("app.py", "x = 1\n")
        for kind, token in cases:
            with self.subTest(kind=kind):
                self.write("app.py", f'x = 1\nvalue = "{token}"\n')
                check = self.scan_files("app.py", code=4)
                self.assertEqual([("app.py", kind, True)], check.kinds())
                self.assertNotIn(token, check.proc.stdout)

    def test_assigned_values_block_only_when_they_look_like_secrets(self):
        value = random_value(24, 11)
        catches = (
            f'ENCRYPTION_KEY = "{random_value(27, 12)}"',
            f'PRIVATE_KEY="{value}"',
            f"    'cookieValidationKey' => '{value}',",
            f"POSTGRES_PASSWORD: {value}",
            f"  password: {value}",
            f"      - DB_PASSWORD={value}",
            f"db.password = {value}",
            f"aws_secret_access_key = {value}",
            f"define('API_TOKEN', '{value}');",
            f"//registry.npmjs.org/:_authToken={value}",
            f'api_key = "{value}"',
        )
        ignores = (
            "'password' => 'required|string|min:8|confirmed',",
            'token_url = "https://oauth2.googleapis.com/token"',
            'PASSWORD_RESET_ROUTE = "/account/password/reset"',
            'const TOKEN_STORAGE_KEY = "app.auth.accessToken";',
            'tokenizer = "bert-base-uncased-whole"',
            "password: ${DB_PASSWORD}",
            "secret: changeme",
            'password = "aaaaaaaaaaaaaaaaaaaa"',
            'name = "task-abcdefghijklmnopqrstuvwxyz"',
            f'passport = "{value}"',
            f'keyboard = "{value}"',
            'TOKEN_PART = re.compile(r"[A-Za-z0-9_-]+")',
            'SECRET_KEY = os.environ["SECRET_KEY"]',
            'api_key = settings.get("api_key", default)',
        )
        self.assert_assigned(catches, ignores)

    def test_hash_inside_an_unquoted_value_is_not_a_comment(self):
        value = random_value(10, 21) + "#" + random_value(10, 22)
        catches = (
            f"DB_PASSWORD={value}",
            f"  password: {value}",
            f"      - DB_PASSWORD={value}",
        )
        ignores = (f"DB_PASSWORD= #{value}", f"password: #{value}")
        self.assert_assigned(catches, ignores)

    def test_hash_right_after_the_separator_starts_a_value(self):
        value = random_value(20, 23)
        self.assert_assigned((f"DB_PASSWORD=#{value}", f"password:#{value}"),
                             (f"DB_PASSWORD=\t#{value}", f"password:  #{value}"))

    def test_hex_values_block_only_under_unambiguous_secret_keys(self):
        catches = (
            f"WEBHOOK_SECRET={random_hex(64, 31)}",
            f"SECRET_KEY_BASE={random_hex(128, 32)}",
            f"api_key: {random_hex(32, 33)}",
            f"DB_PASS={random_hex(32, 37)}",
            f"REDIS_PASS={random_hex(32, 38)}",
            f"MYSQL_PWD={random_hex(32, 39)}",
            f"N8N_ENCRYPTION_KEY={random_hex(64, 40)}",
            f"JWT_SIGNING_KEY={random_hex(64, 41)}",
            f"HMAC_KEY={random_hex(64, 42)}",
            f"MASTER_KEY={random_hex(32, 43)}",
            f"masterkey: {random_hex(32, 44)}",
        )
        ignores = (
            f'cache_key = "{random_hex(32, 34)}"',
            f"primary_key: {random_hex(40, 35)}",
            f"etag_key = {random_hex(32, 36)}",
        )
        self.assert_assigned(catches, ignores)

    def test_bracketed_keys_glued_names_and_connection_strings(self):
        value = random_value(24, 41)
        catches = (
            f"app.config['SECRET_KEY'] = '{value}'",
            f"$db['default']['password'] = '{value}';",
            f'os.environ["API_TOKEN"] = "{value}"',
            f'token := "{value}"',
            f"PGPASSWORD={value}",
            f"dbpassword: {value}",
            f'apitoken = "{value}"',
            f"accesstoken={value}",
            f"secretkey={value}",
            f"privatekey: {value}",
            f"accesskey = {value}",
            f'"Default": "Host=db;Username=app;Password={value};"',
            f'connectionString="Server=db;Password={value};"',
            f"DB_PASSWORD={value},next=1",
        )
        ignores = (
            f'tokenizer = "{value}"',
            f'passport = "{value}"',
            f'keyboard = "{value}"',
            f'secretary = "{value}"',
            'TOKEN_PART = re.compile(r"[A-Za-z0-9_-]+")',
            'SECRET_KEY = os.environ["SECRET_KEY"]',
            'api_key = settings.get("api_key", default)',
            'if config["token"] == expected_token:',
            "user()->setPreference(UserPreferenceKey::NotificationsEnabled, X::ON->value);",
        )
        self.assert_assigned(catches, ignores)

    def test_identifiers_and_xpath_are_not_secrets(self):
        lines = (
            "    private const CACHE_KEY = 'admin_bot.event_notifier.last';",
            'const STORAGE_KEY = "work-shift-schedule-v2:scroll";',
            "const TAG_GROUPS_KEY = 'indicator_report_v2.tag_groups';",
            'export const COMPANY_PREFERENCE_KEY = "schedule_v2.company";',
            "    $cacheKey = 'cache.key.user:%d:prefs';",
            'const EXPORT_KEY = "reports/v2/{id}/export";',
            "    private $passwordLocator = '(//input[@name=\"password\"])[2]';",
            "    'permission' => 'Can:Manage:LoginOrPassword:AccessToSites',",
            '    $lockKey = "vpn_service:lock-user:{$accountId}:{$companyId}";',
        )
        for path in ("app/Cache.php", "src/storage.js", "src/TagGroups.jsx"):
            self.assert_assigned((), lines, path)

    def test_random_tokens_and_passwords_are_never_identifiers(self):
        module, rng = load_script(), random.Random(20261218)
        tokens = [base64.urlsafe_b64encode(rng.randbytes(48)).decode().rstrip("=")[:rng.randint(16, 48)]
                  for _ in range(5000)]
        alphabet = string.ascii_letters + string.digits + string.punctuation
        passwords = ["".join(rng.choice(alphabet) for _ in range(rng.randint(12, 32))) for _ in range(5000)]
        self.assertEqual([], [value for value in tokens + passwords if module.is_identifier(value)])
        for value in ("admin_bot.event_notifier.last", "work-shift-schedule-v2:scroll", "accessToken",
                      "cache.key.user:%d:prefs", "reports/v2/{id}/export", "e2e-ws-token-valid-crm"):
            with self.subTest(value=value):
                self.assertTrue(module.is_identifier(value))

    def test_private_key_header_blocks_only_with_a_key_body_in_the_file(self):
        body = random_value(64, 71, BASE64)
        self.write("keys/server.pem", f"{PEM_HEADER}\n{body}\n{body}\n")
        self.assertEqual([("keys/server.pem", "private-key-file", True),
                          ("keys/server.pem", "private-key", True)],
                         self.scan_files("keys/server.pem", code=4).kinds())
        self.assert_private_key((
            ("app/Inline.php", f'<?php\n    $key = "{PEM_HEADER}\\n{body}";\n', [2]),
            ("app/Own.php", f"<?php\n    {PEM_HEADER}\n    {body}\n", [2]),
            ("app/List.php", f'<?php\n$k = [\n  "{PEM_HEADER}",\n  "{body}",\n];\n', [3]),
            ("app/key.json", f'{{\n  "key": "{PEM_HEADER}\\\\n{body}",\n}}\n', [2]),
        ), blocks=True)
        # Заголовок без тела в окне — не ключ: константа, проверка префикса, конец файла.
        self.assert_assigned(
            (),
            (f"    {PEM_HEADER}", f'  "{PEM_HEADER}",'),
            "app/Header.php", kind="private-key")
        self.assert_assigned(
            (),
            (f'        $private_key = "{PEM_PLAIN}\\n" . wordwrap($private_key, 64, "\\n") . "\\n{PEM_END}";',
             '        return "-----BEGIN PUBLIC KEY-----\\n" . chunk_split($body, 64, "\\n")'
             ' . "-----END PUBLIC KEY-----";'),
            "app/Signer.php", kind="private-key")

    def test_unquoted_values_count_only_in_configuration_files(self):
        value = random_value(24, 51)
        source_lines = (
            "'validate_csrf_token' => ValidateCsrfToken::class,",
            "'token' => $this->accessToken,",
            "$password = $this->hashedPassword;",
            "'token' => TokenStatus::Active->value,",
            "const [token, setToken] = useState<AuthTokenResponse | undefined>();",
            "$this->apiToken = $config->apiToken;",
            f"$password = {value};",
        )
        for path in ("app/Http/Kernel.php", "src/auth/useToken.tsx"):
            self.assert_assigned((), source_lines, path)
        for path, line in ((".env", f"DB_PASSWORD={value}"),
                           (".env.production", f"API_TOKEN={value}"),
                           ("docker-compose.yml", f"      - DB_PASSWORD={value}"),
                           ("config.yaml", f"  password: {value}"),
                           ("app.ini", f"secret_key = {value}"),
                           ("deploy.sh", f"export API_TOKEN={value}"),
                           ("Dockerfile", f"ENV API_TOKEN={value}")):
            self.assert_assigned((line,), (), path)
        self.assert_assigned((f"    'password' => '{value}',",), (), "config/db.php")
        self.assert_assigned((f'API_TOKEN = "{value}"', f"define('API_TOKEN', '{value}');"), (), "app.py")

    def test_passphrases_python_string_prefixes_and_typed_fields(self):
        value = random_value(24, 61)
        self.assert_assigned((f"GPG_PASSPHRASE={value}", f"ANSIBLE_VAULT_PASSPHRASE: {value}"), ())
        self.assert_assigned((f'SECRET_KEY = b"{value}"', f"api_token = r'{value}'",
                              f'password = rb"{value}"', f'token = f"{value}"', f"PASSPHRASE = u'{value}'"),
                             (f'token = f"{{PREFIX}}{value}"', f'password = f"{{self.salt}}{{raw}}"'),
                             "settings.py")
        self.assert_assigned((f'  clientSecret: string = "{value}";',
                              f"  private readonly apiToken: string = '{value}';"),
                             ('  clientSecret: string = process.env.CLIENT_SECRET ?? "";',
                              "  token: string;"),
                             "src/client.ts")

    def test_private_key_header_before_a_multiline_or_concatenated_body_blocks(self):
        body, tail = random_value(64, 72, BASE64), random_value(64, 74, BASE64)
        ec_header = "-----BEGIN EC " + "PRIVATE KEY-----"
        self.assert_private_key((
            ("app/keys.py", f'KEY = """{PEM_HEADER}\n{body}\n{tail}\n"""\n', [1]),
            ("app/concat.py", f'key = ("{PEM_HEADER}\\n"\n       "{body}\\n"\n       "{tail}")\n', [1]),
            ("src/keys.js", f"const key = `{PEM_HEADER}\n{body}\n`;\n", [1]),
            ("src/concat.js", f"const k = '{PEM_HEADER}\\n' +\n  '{body}\\n' +\n  '{tail}';\n", [1]),
            ("src/crlf.js", f"const k = '{PEM_PLAIN}\\r\\n{body}'\n", [1]),
            ("main/keys.go", f"const key = `{PEM_HEADER}\n{body}\n`\n", [1]),
            ("src/Keys.java", f'String k = "{PEM_PLAIN}\\n" +\n    "{body}\\n" +\n    "{tail}";\n', [1]),
            ("app/Keys.php", f'<?php\n$key = "{PEM_HEADER}\n{body}\n{tail}";\n', [2]),
            ("deploy/values.yaml", f'tls_key: "{PEM_HEADER}\\\n  {body}\\\n  {tail}"\n'
                                   f'key: "{ec_header}\n  {body}"\n', [1, 4]),
        ), blocks=True)
        self.assert_assigned(
            (),
            (f'        $private_key = "{PEM_PLAIN}\\n" . wordwrap($private_key, 64, "\\n") . "\\n{PEM_END}";',
             '        return "-----BEGIN PUBLIC KEY-----\\n" . chunk_split($body, 64, "\\n");',
             f'    private const PEM_START = "{PEM_PLAIN}";',
             f'        if (str_starts_with($pem, "{PEM_PLAIN}")) {{'),
            "app/Signer.php", kind="private-key")

    def test_pem_header_continued_by_code_on_the_next_line_is_not_a_key(self):
        assembly = (f'        return "{PEM_PLAIN}\\n"\n'
                    '            . wordwrap($private_key, 64, "\\n", true)\n'
                    f'            . "\\n{PEM_END}\\n";\n')
        body = random_value(64, 73, BASE64)
        leak = f'        $key = "{PEM_PLAIN}\\n"\n            . "{body}";\n'
        self.write("app/Pem.php", assembly)
        self.write("app/Leak.php", leak)
        self.assertEqual([], self.scan_files("app/Pem.php", code=0).json["findings"])
        self.assertEqual([("app/Leak.php", "private-key", True)],
                         self.scan_files("app/Leak.php", code=4).kinds())
        self.commit("app/Bot.php", "<?php\n")
        self.write("app/Bot.php", "<?php\n" + assembly)
        self.assertEqual([], self.scan_files("app/Bot.php", code=0).json["findings"])
        self.write("app/Bot.php", "<?php\n" + leak)
        self.assertEqual([("app/Bot.php", "private-key", True)],
                         self.scan_files("app/Bot.php", code=4).kinds())

    def test_private_key_body_after_code_lines_in_the_window_blocks(self):
        body, tail = random_value(64, 75, BASE64), random_value(64, 76, BASE64)
        rsa_end = "-----END RSA " + "PRIVATE KEY-----"
        self.assert_private_key((
            ("app/key.py", f'KEY = "\\n".join([\n    "{PEM_HEADER}",\n    dedent("""\\\n'
                           f'        {body}\n        {tail}\n    """).strip(),\n    "{rsa_end}",\n])\n', [2]),
            ("app/Key.php", f"<?php\n$key = implode(\"\\n\", [\n    '{PEM_HEADER}',\n    trim('\n"
                            f"{body}\n{tail}\n'),\n    '{rsa_end}',\n]);\n", [3]),
            ("src/Key.java", f'String[] lines = {{\n    "{PEM_PLAIN}",\n    "{body}",\n    "{tail}",\n'
                             f'    "{PEM_END}",\n}};\n', [2]),
            ("main/key.go", f'var key = strings.Join([]string{{"{PEM_HEADER}", "{body}",\n'
                            f'\t"{tail}", "{rsa_end}"}}, "\\n")\n', [1]),
        ), blocks=True)

    def test_pem_assembled_from_a_variable_is_not_a_key(self):
        body = random_value(64, 77, BASE64)
        public = "-----BEGIN PUBLIC KEY-----"
        self.assert_private_key((
            ("app/Pem.php", f'<?php\n        return "{PEM_PLAIN}\\n"\n'
                            '            . wordwrap($private_key, 64, "\\n", true)\n'
                            f'            . "\\n{PEM_END}\\n";\n', []),
            ("app/Der.php", f'<?php\nreturn "{PEM_HEADER}\\n" . chunk_split(base64_encode($der), 64, "\\n")\n'
                            '    . "-----END RSA PRIVATE KEY-----\\n";\n', []),
            ("lib/Doc.php", f"<?php\n/**\n * {PEM_PLAIN}\n * <unencrypted_key_value>\n * {PEM_END}\n */\n",
             []),
            ("keys/public.txt", f"{public}\n{body}\n{body}\n-----END PUBLIC KEY-----\n", []),
        ), blocks=False)

    def test_editing_only_the_header_of_a_committed_pem_assembly_is_not_a_key(self):
        assembly = ('<?php\nfunction pem($private_key) {{\n    return "{header}\\n"\n'
                    '        . wordwrap($private_key, 64, "\\n", true)\n'
                    f'        . "\\n{PEM_END}\\n";\n}}}}\n')
        self.commit("app/Bot.php", assembly.format(header=PEM_PLAIN))
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.write("app/Bot.php", assembly.format(header="-----BEGIN RSA " + "PRIVATE KEY-----"))
        diff = self.git(self.work, "diff", "-U0", "--", "app/Bot.php")
        added = [line for line in diff.split("\n") if line.startswith("+") and not line.startswith("+++")]
        self.assertEqual(1, len(added))
        self.assertEqual([], self.scan_files("app/Bot.php", code=0).json["findings"])
        self.git(self.work, "commit", "--quiet", "-am", "rsa header")
        self.assertEqual([], self.scan_range(code=0, target=self.branch_target("feature")).json["findings"])

    def test_editing_a_body_line_of_a_committed_key_blocks(self):
        rows = [random_value(64, seed, BASE64) for seed in range(100, 110)]
        text = "<?php\nreturn [\n    'key' => \"{header}\n{rows}\n-----END RSA PRIVATE KEY-----\",\n];\n"
        self.commit("config/key.php", text.format(header=PEM_HEADER, rows="\n".join(rows)))
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        rows[7] = random_value(64, 120, BASE64)
        self.write("config/key.php", text.format(header=PEM_HEADER, rows="\n".join(rows)))
        check = self.scan_files("config/key.php", code=4)
        self.assertEqual([("config/key.php", 11)], [(f["file"], f["line"]) for f in check.json["findings"]])
        self.git(self.work, "commit", "--quiet", "-am", "rotate")
        check = self.scan_range(code=3, target=self.branch_target("feature"))
        self.assertEqual([("config/key.php", 11, "private-key")],
                         [(f["file"], f["line"], f["kind"]) for f in check.json["findings"]])

    def test_header_and_body_edited_in_different_hunks_give_one_finding(self):
        text = '<?php\n$key = "{header}\\n"\n    . trim("\n{body}\n{tail}\n");\n'
        rows = [random_value(64, seed, BASE64) for seed in (130, 131, 132)]
        self.commit("app/Key.php", text.format(header=PEM_PLAIN, body=rows[0], tail=rows[1]))
        self.write("app/Key.php", text.format(header=PEM_HEADER, body=rows[2], tail=rows[1]))
        diff = self.git(self.work, "diff", "-U0", "--", "app/Key.php")
        self.assertEqual(2, diff.count("\n@@"))
        self.assertEqual([("app/Key.php", 2)], [(f["file"], f["line"]) for f in
                                                self.scan_files("app/Key.php", code=4).json["findings"]])

    def test_unquoted_values_are_checked_everywhere_except_source_files(self):
        value = random_value(24, 52)
        for path, line in (("my.cnf", f"password={value}"),
                           (".my.cnf", f"password = {value}"),
                           ("deploy/app.service", f"Environment=API_TOKEN={value}"),
                           ("deploy/worker.service", f'Environment="API_TOKEN={value}"'),
                           ("Makefile", f"TOKEN := {value}"),
                           ("build/rules.mk", f"API_TOKEN ?= {value}"),
                           ("inventory/hosts", f"web1 ansible_host=10.0.0.5 ansible_password={value}"),
                           ("group_vars/all", f"db_password: {value}"),
                           ("deploy.ps1", f"$env:API_TOKEN={value}"),
                           ("deploy.bat", f"set API_TOKEN={value}"),
                           ("README.md", f"API_TOKEN={value}"),
                           ("Jenkinsfile", f"    API_TOKEN = {value}"),
                           ("Procfile", f"web: API_TOKEN={value} node server.js"),
                           ("Containerfile", f"ENV API_TOKEN={value}"),
                           ("Dockerfile.prod", f"ARG API_TOKEN={value}"),
                           ("docker/app.dockerfile", f"ENV API_TOKEN={value}"),
                           ("templates/app.env.j2", f"API_TOKEN={value}"),
                           (".bashrc", f"export GITHUB_TOKEN={value}")):
            self.assert_assigned((line,), (), path)
        placeholders = ("API_TOKEN=your-token-here", "API_TOKEN=<token>", "API_TOKEN=${API_TOKEN}",
                        "password = changeme", "API_TOKEN=xxxxxxxxxxxxxxxxxxxxxxxx")
        self.assert_assigned((), placeholders, "docs/INSTALL.md")
        for path in ("app/Kernel.php", "src/useToken.tsx", "tools/dockerfile_helper.py", "lib/client.rb",
                     "views/login.twig"):
            self.assert_assigned((), (f"$password = {value};", f"api_token = {value}"), path)

    def test_password_words_are_secrets_and_only_dotted_lowercase_names_are_identifiers(self):
        module, rng = load_script(), random.Random(20261218)
        consonants, vowels = "bcdfghjkmnpqrstvwxz", "aeiouy"

        def safari_password():
            groups = [[rng.choice(consonants), rng.choice(vowels), rng.choice(consonants),
                       rng.choice(consonants), rng.choice(vowels), rng.choice(consonants)] for _ in range(3)]
            (upper_group, upper_at), (digit_group, digit_at) = rng.sample(
                [(group, at) for group in range(3) for at in (0, 5)], 2)
            groups[upper_group][upper_at] = groups[upper_group][upper_at].upper()
            groups[digit_group][digit_at] = str(rng.randrange(10))
            return "-".join("".join(group) for group in groups)

        passwords = ["bagpup-" + "Cuqhe6-zakhub", *(safari_password() for _ in range(200)),
                     "Pebble-Shrimp-" + "Anchor9", "River-Orange-" + "Rocket0-Garden",
                     "silver.rocket." + "garden5.window", "Secret-Prod-" + "2024", "Company_Admin_" + "2025",
                     "TigerBatteryGarden" + "Silver8"]
        for key in ("password", "DB_PASSWORD"):
            self.assertEqual([], [value for value in passwords if not module.looks_like_secret(value, key)])
        self.assertEqual([], [value for value in passwords
                              if module.is_identifier(value) and module.is_password_identifier(value)])
        self.assertFalse(module.looks_like_secret("Pebble-Shrimp-" + "Anchor9", "CACHE_KEY"))
        self.assert_assigned(
            (f"    'password' => '{passwords[0]}',", f'DB_PASSWORD = "{passwords[1]}"'),
            ("    'password' => 'auth.password.label',",
             "    const PASSWORD_CACHE_KEY = 'user:password:reset';",
             "    'password' => 'Can:Manage:LoginOrPassword:AccessToSites',",
             '    const CACHE_KEY = "Pebble-Shrimp-Anchor9";'),
            "app/Auth.php")
        self.assert_assigned((f"DB_PASSWORD={passwords[2]}",),
                             ("      - KAFKA_PASSWORD=$KAFKA_SASL_PASSWORD",
                              '  "password": "StrongPassword123"'),
                             "docker-compose.yml")

    def test_xpath_is_recognised_by_form_and_base64_with_double_slash_is_a_secret(self):
        module, rng = load_script(), random.Random(20261219)
        tokens = []
        for _ in range(2000):
            token = base64.b64encode(rng.randbytes(40)).decode().rstrip("=")[:rng.randint(32, 44)]
            at = rng.randint(1, len(token) - 1)
            tokens.append(token[:at] + "//" + token[at:])
        self.assertEqual([], [token for token in tokens if not module.looks_like_secret(token, "token")])
        xpaths = ("(//input[@type='password'])[1]", '(//input[@name="password"])[2]', "(//div/button)[4]",
                  "(//div/div[2]/div/button)[1]", '(//input[starts-with(@id,"request_custom_fields_")])[2]',
                  "(//table[1]/tbody/tr/td[1]/input)[3]", "(//textarea)[1]", "//nav/li[",
                  '//tr[.//span[normalize-space(text())="Active"]]', '//li[contains(text(),"',
                  "//table//tr[.//td[{$lowerCaseText}={$literal}]]//td[2]", "//form//input",
                  ".//following-sibling::div/span", "//*[@data-testid]")
        for value in xpaths:
            with self.subTest(value=value):
                self.assertTrue(module.is_xpath(value))
                self.assertFalse(module.looks_like_secret(value, "passwordLocator"))

    def test_optional_union_generic_and_go_typed_fields_are_parsed(self):
        value = random_value(24, 62)
        self.assert_assigned((f'  token?: string = "{value}";', f'  token: string | null = "{value}";',
                              f"  apiToken?: Array<string> = '{value}';"),
                             ("  token?: string;",), "src/client.ts")
        self.assert_assigned((f'    password: Optional[str] = "{value}"', f'SECRET: Final[str] = "{value}"'),
                             ("    password: Optional[str] = None",), "app/settings.py")
        self.assert_assigned((f'var Password string = "{value}"', f'\tapiToken string = "{value}"'),
                             ('\tPassword string `json:"password"`', 'if password == "x" {'),
                             "main/config.go")

    def test_new_unambiguous_key_prefixes_take_hex_values(self):
        lines = tuple(f"{key}={random_hex(32, seed)}" for seed, key in enumerate(
            ("WEBHOOK_KEY", "CRYPT_KEY", "AUTH_KEY", "COOKIE_KEY", "APP_KEY", "appkey", "authkey"), 81))
        self.assert_assigned(lines, (f"cache_key = {random_hex(32, 90)}",))
        self.assert_assigned((), ("        'auth_key' => $this->auth_key,",
                                  "        $user->auth_key = Yii::$app->security->generateRandomString();"),
                             "common/models/User.php")

    def test_free_text_masks_passwords_and_tokens_but_not_user_names(self):
        module = load_script()
        token, password = random_value(32, 91), random_value(12, 92)
        module.remember_url("https://dev@bitbucket.org/team/repo.git")
        module.remember_url("dev:@git.example.org:team/repo.git")
        module.remember_url(f"https://{token}@github.com/owner/repo.git")
        module.remember_url(f"ssh://git:{password}@example.org/owner/repo.git")
        module.remember_url("https://ci:short@example.org/owner/repo.git")
        self.assertNotIn("", module.KNOWN_SECRETS)
        result = module.redact({"reason": f"error: develop rejected; token {token}; password {password}",
                                "limitations": ["branch develop is protected", "auth failed for short"]})
        self.assertEqual({"reason": "error: develop rejected; token ***; password ***",
                          "limitations": ["branch develop is protected", "auth failed for short"]}, result)
        self.assertEqual("fatal: https://***@example.org/owner/repo.git",
                         module.redact("fatal: https://ci:short@example.org/owner/repo.git", True))

    def test_userinfo_password_is_masked_in_context_at_any_length(self):
        module = load_script()
        password = random_value(6, 141, string.ascii_letters + string.digits + "!")
        stranger = random_value(5, 142)
        module.remember_url(f"deploy:{password}@git.internal:org/repo.git")
        command = (f"git ls-remote: Command '['git', 'ls-remote', '--', "
                   f"'deploy:{password}@git.internal:org/repo.git']' timed out after 30 seconds; "
                   f"https://ci:{password}@example.org/x; other:{stranger}@host.lan:a/b")
        result = module.redact({"reason": command, "limitations": [f"password {password} at deploy"]})
        self.assertNotIn(password, result["reason"])
        self.assertNotIn(stranger, result["reason"])
        self.assertIn("'deploy:***@git.internal:org/repo.git'", result["reason"])
        self.assertIn("other:***@host.lan:a/b", result["reason"])
        # Без контекста адреса короткий пароль не заменяется: он испортил бы обычные слова.
        self.assertEqual([f"password {password} at deploy"], result["limitations"])

    def test_schema_and_build_files_are_sources(self):
        for path in ("api/schema.graphqls", "api/queries.gql", "proto/auth.proto", "build.gradle"):
            self.assert_assigned((), ("  accessToken: AccessTokenPayload!", "  password: PasswordInput!"),
                                 path)

    def test_code_examples_in_documentation_are_expressions(self):
        lines = ("  apiKey: process.env.NEXT_PUBLIC_API_KEY!,", "    'token' => $user?->accessToken,",
                 "  token: session?.user?.accessToken!!", "  apiKey: config.apiKeys!.primaryApiKey!")
        for path in ("README.md", "docs/index.html"):
            self.assert_assigned((f"API_TOKEN={random_value(24, 143)}!",), lines, path)

    def test_go_type_is_a_string_type_or_declared_with_var(self):
        value = random_value(24, 144)
        self.assert_assigned((f'var password hash = "{value}"', f'\tToken []byte = "{value}"'),
                             (f'password hash = "{value}"', f'\tsecret := password hash = "{value}"'),
                             "main/auth.go")

    def test_number_segments_under_a_password_key_are_not_words(self):
        self.assert_assigned((f"    'password' => '{'Company/Admin/' + '2025'}',",
                              f"    'password' => '{'Admin.Password.' + '2024'}',"),
                             ("    'password' => 'auth.password.label',",
                              "    'password' => 'auth.v2.password',"),
                             "app/Auth.php")

    def test_env_files_with_a_source_extension_are_configuration(self):
        value = random_value(24, 145)
        for path in (".env.php", ".env.local.js"):
            self.assert_assigned((f"DB_PASSWORD={value}",), (), path)

    def test_symlinks_are_checked_as_links_not_as_their_targets(self):
        outside = self.root / "outside.txt"
        outside.write_text(f'KEY = "{AWS_KEY}"\n')
        self.write("settings/values.txt", "DEBUG=1\n")
        (self.work / "docs").mkdir()
        (self.work / "docs/outside-link").symlink_to(outside)
        (self.work / ".env").symlink_to("settings/values.txt")
        # Ссылка наружу — путь коммита, её цель не читается: отказа «вне репозитория» нет.
        self.assertEqual([], self.scan_files("docs/outside-link", code=0).json["findings"])
        self.assertEqual([(".env", "env-file", True)], self.scan_files(".env", code=4).kinds())
        self.scan_files("docs/../../outside.txt", code=1)

    def test_path_through_a_directory_symlink_is_refused(self):
        self.write("real/leak.py", f'KEY = "{AWS_KEY}"\n')
        (self.work / "link_dir").symlink_to("real")
        check = self.scan_files("link_dir/leak.py", code=1)
        self.assertTrue(check.json["block_commit"])
        self.assertIn("путь через символическую ссылку на каталог", check.json["reason"])
        self.assertEqual([("real/leak.py", "aws-access-key", True)],
                         self.scan_files("real/leak.py", code=4).kinds())

    def test_own_source_and_tests_do_not_block_a_commit(self):
        sources = ((SCRIPT, "scripts/publish_check.py"), (Path(__file__), "tests/test_publish_check.py"))
        for source, path in sources:
            self.write(path, source.read_text(encoding="utf-8"))
        check = self.scan_files("scripts/publish_check.py", "tests/test_publish_check.py", code=0)
        self.assertFalse(check.json["block_commit"])
        self.assertEqual([], [f for f in check.json["findings"] if f["blocking"]])

    def test_long_lines_are_scanned_in_linear_time(self):
        module, size = load_script(), 100_000
        for name, line in (("a", "a" * size), ("token", "token" * (size // 5)),
                           ("token=", "token=" * (size // 6)), ("quote", 'token="' + "a'" * (size // 2)),
                           ("jwt", "eyJ" * (size // 3)), ("pem", PEM_PLAIN + "\\n\\" * (size // 3)),
                           ("xpath", 'token="//' + "[" * size + '"'), ("type", "token: A | " * (size // 11)),
                           ("go", "token string " * (size // 13))):
            with self.subTest(line=name):
                started = time.monotonic()
                module.content_kinds(line, "app.conf")
                module.content_kinds(line, "app.py")
                module.pem_candidate(line)
                module.private_key_lines({1}, [line, line])
                self.assertLess(time.monotonic() - started, 1.0)
        for name, line in (("pieces", ("Qm7" + "a" * 13 + " x ") * (size // 19)),
                           ("glue", ("A" * 16 + "\\n\"+") * (size // 20))):
            with self.subTest(line=name):
                started = time.monotonic()
                module.private_key_lines({1}, [PEM_PLAIN + line])
                self.assertLess(time.monotonic() - started, 1.0)

    def test_directories_expand_and_unknown_paths_fail_closed(self):
        self.commit("src/old.py", "x = 1\n")
        self.write("src/old.py", f'x = 1\nKEY = "{AWS_KEY}"\n')
        self.write("src/new/leak.py", f'KEY = "{AWS_KEY}"\n')
        self.write("src/new/clean.txt", "ok\n")
        check = self.scan_files("src", code=4)
        expected = {("src/old.py", "aws-access-key", True), ("src/new/leak.py", "aws-access-key", True)}
        self.assertEqual(expected, set(check.kinds()))
        (self.work / "README.md").unlink()
        self.assertEqual([], self.scan_files("README.md", code=0).json["findings"])
        check = self.scan_files("missing.py", code=1)
        self.assertTrue(check.json["block_commit"])

    def test_diff_prefix_settings_do_not_hide_added_lines(self):
        self.commit("app.py", "x = 1\n")
        self.write("app.py", f'x = 1\nKEY = "{AWS_KEY}"\n')
        for setting in ("mnemonicPrefix", "noprefix"):
            with self.subTest(setting=setting):
                (self.root / "gitconfig").write_text(f"[diff]\n\t{setting} = true\n")
                check = self.scan_files("app.py", code=4)
                self.assertEqual([("app.py", "aws-access-key", True)], check.kinds())


class ScanRangeTest(PublishCheckCase):
    def test_secret_in_an_earlier_unpublished_commit_blocks_push(self):
        base = self.head()
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        leaked = self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        self.commit("config.py", "KEY = None\n")
        check = self.scan_range(code=3)
        self.assertEqual(f"HEAD ^{base}", check.json["range"])
        self.assertEqual([(leaked, "aws-access-key")],
                         [(f["commit"], f["kind"]) for f in check.json["findings"]])
        self.assertNotIn(AWS_KEY, check.proc.stdout)

    def test_range_starts_at_the_published_destination_branch(self):
        base = self.head()
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "push", "--quiet", "-u", "origin", "feature")
        published = self.head()
        self.commit("notes.txt", "clean\n")
        check = self.scan_range(code=0)
        self.assertEqual(f"HEAD ^{published} ^{base}", check.json["range"])
        self.assertEqual([], check.json["findings"])

    def test_base_commits_merged_into_the_branch_are_not_scanned(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("feature.txt", "work\n")
        self.git(self.work, "push", "--quiet", "-u", "origin", "feature")
        self.git(self.work, "checkout", "--quiet", "main")
        self.commit("legacy.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "feature")
        self.git(self.work, "merge", "--quiet", "--no-edit", "main")
        self.commit("fix.txt", "fixed\n")
        check = self.scan_range(code=0)
        self.assertEqual([], check.json["findings"])

    @unittest.skipUnless(real_git_version() >= (2, 36), "remerge-diff появился в git 2.36")
    def test_key_added_while_resolving_a_merge_blocks_push(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("feature.txt", "work\n")
        self.git(self.work, "checkout", "--quiet", "main")
        self.commit("base.txt", "base\n")
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "feature")
        self.git(self.work, "merge", "--quiet", "--no-commit", "--no-ff", "main")
        self.write("leak.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "add", "leak.py")
        self.git(self.work, "commit", "--quiet", "--no-edit")
        check = self.scan_range(code=3)
        self.assertEqual([("leak.py", "aws-access-key", self.head())],
                         [(f["file"], f["kind"], f["commit"]) for f in check.json["findings"]])

    def test_git_without_remerge_blocks_a_range_with_merges(self):
        (self.bin / "git").unlink()
        (self.bin / "git").write_text(
            '#!/bin/sh\nfor last; do :; done\n'
            'if [ "$last" = version ]; then echo "git version 2.35.0"; exit 0; fi\n'
            f'exec "{REAL_GIT}" "$@"\n')
        (self.bin / "git").chmod(0o755)
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("feature.txt", "work\n")
        self.assertEqual([], self.scan_range(code=0).json["findings"])
        self.git(self.work, "checkout", "--quiet", "main")
        self.commit("base.txt", "base\n")
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "feature")
        self.git(self.work, "merge", "--quiet", "--no-edit", "main")
        check = self.scan_range(code=3)
        self.assertTrue(check.json["block_push"])
        self.assertTrue(check.json["limitations"])

    def test_renamed_template_becomes_a_new_env_file(self):
        self.commit(".env.example", "API_KEY=changeme\nDEBUG=1\n")
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "mv", ".env.example", ".env")
        self.git(self.work, "commit", "--quiet", "-m", "rename")
        check = self.scan_range(code=3)
        self.assertEqual([(".env", "env-file", True)], check.kinds())

    def test_binary_diff_attribute_does_not_hide_a_key(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit(".gitattributes", "*.sql -diff\n")
        self.commit("dump.sql", f"INSERT INTO keys VALUES ('{AWS_KEY}');\n")
        check = self.scan_range(code=3)
        self.assertEqual([("dump.sql", "aws-access-key", True)], check.kinds())

    def test_binary_bytes_with_carriage_returns_are_not_a_commit_header(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        (self.work / "font.ttf").write_bytes(b"\x00\x01\r\x00glyf\r\x00\x10head\r\x00\x02")
        integrity = "sha512-" + random_value(86, "integrity", BASE64) + "=="
        self.write("package-lock.json", f'{{\n  "integrity": "{integrity}"\n}}\n')
        self.git(self.work, "add", "--", "font.ttf", "package-lock.json")
        self.git(self.work, "commit", "--quiet", "-m", "font")
        check = self.scan_range(code=0)
        self.assertEqual([], check.json["findings"])

    def test_lone_carriage_returns_in_the_base_keep_key_line_numbers(self):
        rows = "".join(f"row {index}\rtail\n" for index in range(8))
        self.commit("notes.txt", rows)
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        body = random_value(64, "cr-body", BASE64)
        self.commit("notes.txt", rows + f"{PEM_HEADER}\n{body}\n{body}\n-----END RSA PRIVATE KEY-----\n")
        check = self.scan_range(code=3)
        self.assertEqual([("notes.txt", 9, "private-key")],
                         [(f["file"], f["line"], f["kind"]) for f in check.json["findings"]])

    def test_lone_carriage_returns_in_added_lines_keep_line_numbers(self):
        self.commit("app.py", "x = 1\n")
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        text = f'x = 1\na\r+b\nc\r+d\nKEY = "{AWS_KEY}"\n'
        self.write("app.py", text)
        with self.subTest(mode="files"):
            check = self.scan_files("app.py", code=4)
            self.assertEqual([("app.py", 4)], [(f["file"], f["line"]) for f in check.json["findings"]])
        self.commit("app.py", text)
        with self.subTest(mode="range"):
            check = self.scan_range(code=3)
            self.assertEqual([("app.py", 4)], [(f["file"], f["line"]) for f in check.json["findings"]])

    def test_paths_with_spaces_quotes_and_plus_lines(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        for path, text in (("my dir/my file.py", f'KEY = "{AWS_KEY}"\n'),
                           ('quote"d.py', f'KEY = "{AWS_KEY}"\n'),
                           ("notes.py", f'++ note\nKEY = "{AWS_KEY}"\n')):
            self.commit(path, text)
        check = self.scan_range(code=3)
        self.assertEqual({("my dir/my file.py", 1), ('quote"d.py', 1), ("notes.py", 2)},
                         {(f["file"], f["line"]) for f in check.json["findings"]})

    def test_diff_prefix_settings_do_not_hide_range_lines(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        for setting in ("mnemonicPrefix", "noprefix"):
            with self.subTest(setting=setting):
                (self.root / "gitconfig").write_text(f"[diff]\n\t{setting} = true\n")
                check = self.scan_range(code=3)
                self.assertEqual([("config.py", "aws-access-key", True)], check.kinds())

    def test_new_file_already_tracked_in_base_is_not_a_finding(self):
        self.git(self.work, "branch", "feature")
        self.git(self.work, "push", "--quiet", "origin", "feature")
        self.commit("app.local.json", "{}\n")
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "feature")
        self.git(self.work, "branch", "--set-upstream-to", "origin/feature")
        self.git(self.work, "merge", "--quiet", "--ff-only", "main")
        self.assertEqual([], self.scan_range(code=0).json["findings"])
        self.commit("other.local.json", "{}\n")
        check = self.scan_range(code=3)
        self.assertEqual([("other.local.json", "local-settings", True)], check.kinds())

    def test_new_files_are_attributed_to_the_commit_that_added_them(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        env_commit = self.commit(".env", "DEBUG=1\n")
        spaced = self.commit("my notes/new file.local.json", "{}\n")
        self.commit("later.txt", "clean\n")
        check = self.scan_range(code=3)
        self.assertEqual({(".env", "env-file", env_commit),
                          ("my notes/new file.local.json", "local-settings", spaced)},
                         {(f["file"], f["kind"], f["commit"]) for f in check.json["findings"]})

    def signed_commit(self, path, text):
        """Коммит с заголовком gpgsig (подпись поддельная: проверяет её поддельный gpg)."""
        self.write(path, text)
        self.git(self.work, "add", "--", path)
        tree, parent = self.git(self.work, "write-tree"), self.head()
        body = (f"tree {tree}\nparent {parent}\n"
                "author Dev <dev@example.com> 1700000000 +0000\n"
                "committer Dev <dev@example.com> 1700000000 +0000\n"
                "gpgsig -----BEGIN PGP SIGNATURE-----\n \n c2ln\n -----END PGP SIGNATURE-----\n\nsigned\n")
        result = subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=self.work,
                                env=self.env, input=body, capture_output=True, text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
        self.git(self.work, "update-ref", "HEAD", result.stdout.strip())
        return result.stdout.strip()

    def test_signatures_in_log_do_not_break_the_new_file_list(self):
        gpg = self.root / "fake-gpg"
        gpg.write_text('#!/bin/sh\necho "gpg: Good signature from Dev" >&2\n'
                       'echo "[GNUPG:] GOODSIG 0000 Dev"\nexit 0\n')
        gpg.chmod(0o755)
        (self.root / "gitconfig").write_text(f"[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {gpg}\n")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        signed = self.signed_commit(".env", "DEBUG=1\n")
        self.commit("later.txt", "clean\n")
        self.assertIn("gpg: Good signature", self.git(self.work, "log", "-1", f"{signed}"))
        check = self.scan_range(code=3)
        self.assertEqual([(".env", "env-file", signed)],
                         [(f["file"], f["kind"], f["commit"]) for f in check.json["findings"]])

    def test_root_commit_of_an_orphan_branch_is_scanned_with_show_root_off(self):
        (self.root / "gitconfig").write_text("[log]\n\tshowRoot = false\n")
        self.git(self.work, "checkout", "--quiet", "--orphan", "solo")
        self.write(".env", "DEBUG=1\n")
        self.write("config.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "add", ".env", "config.py")
        self.git(self.work, "commit", "--quiet", "-m", "root")
        root = self.head()
        check = self.scan_range(code=3, target=self.branch_target("solo"))
        self.assertEqual({(".env", "env-file", root), ("config.py", "aws-access-key", root)},
                         {(f["file"], f["kind"], f["commit"]) for f in check.json["findings"]})

    def test_destination_branch_is_read_from_the_push_url(self):
        push_repo = self.root / "push.git"
        self.git(self.root, "clone", "--quiet", "--bare", str(self.bare), str(push_repo))
        self.git(self.work, "remote", "set-url", "--push", "origin", str(push_repo))
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "push", "--quiet", "origin", "feature")
        published = self.head()
        self.commit("notes.txt", "clean\n")
        check = self.scan_range(code=0, target=self.branch_target("feature"))
        self.assertIn(f"^{published}", check.json["range"].split())
        self.assertEqual([], check.json["findings"])

    def test_every_push_url_must_already_have_the_excluded_commits(self):
        mirror = self.root / "mirror.git"
        self.git(self.root, "clone", "--quiet", "--bare", str(self.bare), str(mirror))
        self.git(self.work, "remote", "set-url", "--add", "--push", "origin", str(self.bare))
        self.git(self.work, "remote", "set-url", "--add", "--push", "origin", str(mirror))
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        both = self.commit("notes.txt", "clean\n")
        for url in (self.bare, mirror):
            self.git(self.work, "push", "--quiet", str(url), "feature")
        leaked = self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "push", "--quiet", str(self.bare), "feature")
        self.commit("later.txt", "clean\n")
        check = self.scan_range(code=3, target=self.branch_target("feature"))
        self.assertIn(f"^{both}", check.json["range"].split())
        self.assertEqual([(leaked, "aws-access-key")],
                         [(f["commit"], f["kind"]) for f in check.json["findings"]])
        self.git(self.work, "push", "--quiet", str(mirror), "feature")
        self.assertEqual([], self.scan_range(code=0, target=self.branch_target("feature")).json["findings"])

    def test_base_without_pr_is_read_from_the_push_url(self):
        push_repo = self.root / "push.git"
        self.git(self.root, "clone", "--quiet", "--bare", str(self.bare), str(push_repo))
        self.git(self.work, "remote", "set-url", "--push", "origin", str(push_repo))
        leaked = self.commit("legacy.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "push", "--quiet", str(self.bare), "main")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("notes.txt", "clean\n")
        check = self.scan_range(code=3, target=self.branch_target("feature"))
        self.assertEqual([(leaked, "aws-access-key")],
                         [(f["commit"], f["kind"]) for f in check.json["findings"]])

    def test_git_errors_do_not_print_the_password_of_the_push_url(self):
        secret_head, secret_tail = "Pq'" + "w \"Zy", "Tail" + "9x"
        url = f"https://dev:{secret_head}@{secret_tail}@github.com/owner/repo.git"
        self.git(self.work, "remote", "set-url", "--push", "origin", url)
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.set_fake_git('case "$*" in *ls-remote*) eval "src=\\${$(($# - 1))}"; '
                          'echo "fatal: unable to access \'$src/\': Could not resolve host" >&2; '
                          'exit 128;; esac')
        check = self.scan_range(code=1, target=self.branch_target("feature"))
        self.assertTrue(check.json["block_push"])
        self.assertIn("unable to access", check.json["reason"])
        for part in ("Pq'w", 'w "Zy', secret_tail):
            self.assertNotIn(part, check.proc.stdout + check.proc.stderr)

    def test_git_errors_do_not_print_a_short_password_of_an_scp_push_url(self):
        password = random_value(6, 146, string.ascii_letters + string.digits + "!")
        url = f"deploy:{password}@git.internal:org/repo.git"
        self.git(self.work, "remote", "set-url", "--push", "origin", url)
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.set_fake_git('case "$*" in *ls-remote*) eval "src=\\${$(($# - 1))}"; '
                          'echo "fatal: \'$src\' does not appear to be a git repository" >&2; '
                          'exit 128;; esac')
        check = self.scan_range(code=1, target=self.branch_target("feature"))
        self.assertTrue(check.json["block_push"])
        self.assertIn("'deploy:***@git.internal:org/repo.git' does not appear", check.json["reason"])
        self.assertNotIn(password, check.proc.stdout + check.proc.stderr)

    def test_unreachable_destination_fails_closed(self):
        target = {"remote": str(self.root / "missing.git"), "dest_branch": "x"}
        check = self.scan_range(code=1, target=target)
        self.assertTrue(check.json["block_push"])


if __name__ == "__main__":
    unittest.main()
