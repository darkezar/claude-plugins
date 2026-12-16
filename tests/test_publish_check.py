"""Выбор цели push, базовые ветки и поиск секретов перед публикацией правок ревью."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "plugins/review-kit/scripts/publish_check.py"
UPSTREAM = "https://github.com/owner/repo"
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTYifQ" + ".c2lnbmF0dXJlLXRlc3Q"

FAKE_GH = '''#!/usr/bin/env python3
import json, os, sys
spec = json.load(open(os.environ["FAKE_GH_SPEC"]))
args = sys.argv[1:]
with open(os.environ["FAKE_GH_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)
if args[:2] == ["pr", "view"]:
    print(json.dumps(spec["pr"]))
elif args[:2] == ["repo", "view"]:
    if spec.get("default_branch") is None:
        fail("HTTP 502")
    print(json.dumps({"defaultBranchRef": {"name": spec["default_branch"]}}))
elif args[:2] == ["api", "user"]:
    print(json.dumps({"login": spec.get("viewer", "someone")}))
elif args[0] == "api" and "/branches/" in args[1]:
    state = spec.get("protected", {}).get(args[1].rsplit("/", 1)[1], "404")
    if state == "404":
        fail("gh: Branch not found (HTTP 404)")
    if state == "error":
        fail("gh: HTTP 502")
    print(json.dumps({"protected": state}))
else:
    fail("unexpected gh call")
'''


def pull_request(head_owner="owner", head_ref="feature", fork=False, maintainer=False):
    return {"url": f"{UPSTREAM}/pull/7", "headRepository": {"name": "repo"},
            "headRepositoryOwner": {"login": head_owner}, "isCrossRepository": fork,
            "headRefName": head_ref, "baseRefName": "main", "maintainerCanModify": maintainer}


class PublishCheckCase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text(FAKE_GH)
        (bin_dir / "gh").chmod(0o755)
        (self.root / "gitconfig").write_text("")
        self.spec_file, self.gh_log = self.root / "gh.json", self.root / "gh.log"
        self.gh_spec({"default_branch": "main"})
        # Сеть закрыта: https/ssh-адреса тестов не должны покидать машину.
        self.env = {
            **os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.root), "GIT_CONFIG_GLOBAL": str(self.root / "gitconfig"),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.com",
            "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.com",
            "GIT_CONFIG_COUNT": "3",
            "GIT_CONFIG_KEY_0": "protocol.https.allow", "GIT_CONFIG_VALUE_0": "never",
            "GIT_CONFIG_KEY_1": "protocol.http.allow", "GIT_CONFIG_VALUE_1": "never",
            "GIT_CONFIG_KEY_2": "protocol.ssh.allow", "GIT_CONFIG_VALUE_2": "never",
            "FAKE_GH_SPEC": str(self.spec_file), "FAKE_GH_LOG": str(self.gh_log),
        }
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
        self.spec_file.write_text(json.dumps(spec))

    def git(self, cwd, *args):
        result = subprocess.run(["git", *args], cwd=cwd, env=self.env, capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout.strip()

    def write(self, path, text):
        target = self.work / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)

    def commit(self, path, text):
        self.write(path, text)
        self.git(self.work, "add", "--", path)
        self.git(self.work, "commit", "--quiet", "-m", f"change {path}")
        return self.git(self.work, "rev-parse", "HEAD")

    def check(self, *args, code=None):
        result = subprocess.run([sys.executable, "-I", str(SCRIPT), *args], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=60)
        if code is not None:
            self.assertEqual(code, result.returncode, result.stdout + result.stderr)
        return json.loads(result.stdout), result

    def target(self, *extra, code=None):
        return self.check("target", "--repo", str(self.work), *extra, code=code)[0]


class TargetWithPullRequestTest(PublishCheckCase):
    def test_fork_checkout_pushes_its_main_to_the_fork_url_from_branch_config(self):
        # gh pr checkout форка: origin — апстрим, branch.<b>.remote — прямой URL форка.
        self.git(self.work, "remote", "set-url", "origin", f"{UPSTREAM}.git")
        self.git(self.work, "config", "branch.main.remote", "git@github.com:Me/Repo.git")
        self.git(self.work, "config", "branch.main.merge", "refs/heads/main")
        self.gh_spec({"pr": pull_request("me", "main", fork=True), "viewer": "me"})
        result = self.target("--pr", f"{UPSTREAM}/pull/7", "--base-branch", "main", code=0)
        self.assertTrue(result["push"])
        self.assertTrue(result["is_fork"])
        self.assertEqual("git@github.com:Me/Repo.git", result["url"])
        self.assertEqual("HEAD:refs/heads/main", result["refspec"])
        self.assertEqual("origin", result["base_fetch"]["source"])

    def test_protected_fork_branch_and_foreign_fork_are_not_pushed(self):
        self.git(self.work, "config", "branch.main.remote", "https://github.com/me/repo.git")
        for case, spec, code in (
            # Защищённая в форке main — базовая и для локальной ветки: коммита тоже нет.
            ("protected", {"pr": pull_request("me", "main", fork=True), "viewer": "me",
                           "protected": {"main": True}}, 4),
            ("foreign", {"pr": pull_request("me", "main", fork=True), "viewer": "reviewer"}, 3),
        ):
            with self.subTest(case=case):
                self.gh_spec(spec)
                result = self.target("--pr", f"{UPSTREAM}/pull/7", code=code)
                self.assertFalse(result["push"])
                self.assertEqual(code == 3, result["commit"])

    def test_remote_counts_only_if_every_push_url_points_to_the_head_repository(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.git(self.work, "remote", "add", "mirror", f"{UPSTREAM}.git")
        self.git(self.work, "remote", "set-url", "--add", "--push", "mirror", f"{UPSTREAM}.git")
        self.git(self.work, "remote", "set-url", "--add", "--push", "mirror",
                 "https://github.com/other/repo.git")
        self.git(self.work, "remote", "add", "gh", "git@github.com:Owner/Repo.git")
        self.gh_spec({"pr": pull_request(), "default_branch": "main"})
        result = self.target("--pr", f"{UPSTREAM}/pull/7", code=0)
        self.assertEqual("gh", result["remote"])
        self.git(self.work, "remote", "remove", "gh")
        result = self.target("--pr", f"{UPSTREAM}/pull/7", code=0)
        self.assertNotIn("remote", result)
        self.assertEqual(f"{UPSTREAM}.git", result["url"])
        self.assertEqual("HEAD:refs/heads/feature", result["refspec"])

    def test_deleted_fork_gives_no_target(self):
        pr = {**pull_request("me", fork=True), "headRepository": None}
        self.gh_spec({"pr": pr})
        result = self.target("--pr", f"{UPSTREAM}/pull/7", code=3)
        self.assertFalse(result["push"])
        self.assertNotIn("url", result)
        self.assertNotIn("remote", result)

    def test_same_repository_pr_from_main_is_a_base_branch(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.gh_spec({"pr": pull_request(head_ref="main"), "default_branch": "main"})
        result = self.target("--pr", f"{UPSTREAM}/pull/7", code=3)
        self.assertFalse(result["push"])
        self.assertIn("main", result["base_branches"])
        self.git(self.work, "checkout", "--quiet", "main")
        result = self.target("--pr", f"{UPSTREAM}/pull/7", code=4)
        self.assertFalse(result["commit"])

    def test_default_or_protected_base_blocks_and_unchecked_protection_is_a_limitation(self):
        self.git(self.work, "checkout", "--quiet", "-b", "release")
        for case, spec, code in (
            ("unreadable-default", {"pr": pull_request(head_ref="release"), "default_branch": None}, 3),
            ("default", {"pr": pull_request(head_ref="release"), "default_branch": "release"}, 4),
            ("protected", {"pr": pull_request(head_ref="release"), "protected": {"release": True}}, 4),
            ("unchecked", {"pr": pull_request(head_ref="release"), "protected": {"release": "error"}}, 0),
        ):
            with self.subTest(case=case):
                self.gh_spec({"default_branch": "main", **spec})
                result = self.target("--pr", f"{UPSTREAM}/pull/7", code=code)
                if case == "unchecked":
                    self.assertTrue(result["push"])
                    self.assertTrue(result["limitations"])
                self.assertEqual(case == "unchecked", result["push"])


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

    def test_detached_head_without_pr_stays_local(self):
        self.git(self.work, "checkout", "--quiet", "--detach")
        result = self.target(code=3)
        self.assertTrue(result["commit"])
        self.assertFalse(result["push"])


class ScanTest(PublishCheckCase):
    def scan_files(self, *files, code=None):
        return self.check("scan", "--repo", str(self.work), "--files", *files, code=code)

    def test_templates_and_test_fixtures_do_not_block_the_commit(self):
        self.write(".env.example", "API_KEY=changeme\n")
        self.write("tests/fixtures/session.txt", f"token: {JWT}\n")
        result, _ = self.scan_files(".env.example", "tests/fixtures/session.txt", code=0)
        self.assertFalse(result["block_commit"])
        self.assertEqual([("jwt", True, False)],
                         [(f["kind"], f["test_path"], f["blocking"]) for f in result["findings"]])

    def test_real_key_in_a_new_file_blocks_the_commit_without_printing_it(self):
        self.write("src/settings.py", f'AWS_ID = "{AWS_KEY}"\n')
        self.write(".env", "DEBUG=1\n")
        result, raw = self.scan_files("src/settings.py", ".env", code=4)
        self.assertTrue(result["block_commit"])
        kinds = {(f["file"], f["kind"]) for f in result["findings"]}
        self.assertEqual({("src/settings.py", "aws-access-key"), (".env", "env-file")}, kinds)
        self.assertNotIn(AWS_KEY, raw.stdout + raw.stderr)

    def test_patterns_match_tokens_not_substrings(self):
        lines = {
            'name = "task-abcdefghijklmnopqrstuvwxyz"': [],
            "key = sk-abcdefghijklmnopqrstuvwx": ["sk-key"],
            'api_key = "Zx8Qm2Lp9Rt4Vw7Ky3Nb6Hc1"': ["assigned-secret"],
            'password = "aaaaaaaaaaaaaaaaaaaa"': [],
            'password = "${DB_PASSWORD_FROM_ENV}"': [],
        }
        self.commit("app.py", "x = 1\n")
        for line, kinds in lines.items():
            with self.subTest(line=line):
                self.write("app.py", f"x = 1\n{line}\n")
                result, _ = self.scan_files("app.py")
                self.assertEqual(kinds, [f["kind"] for f in result["findings"]])
                self.assertTrue(all(f["line"] == 2 for f in result["findings"]))


class ScanRangeTest(PublishCheckCase):
    def scan_range(self, code=None):
        target = self.target()
        path = self.root / "target.json"
        path.write_text(json.dumps(target))
        return self.check("scan", "--repo", str(self.work), "--target-json", str(path), code=code)

    def test_secret_in_an_earlier_unpublished_commit_blocks_push(self):
        base = self.git(self.work, "rev-parse", "HEAD")
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        leaked = self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        self.commit("config.py", "KEY = None\n")
        result, raw = self.scan_range(code=3)
        self.assertEqual(f"{base}..HEAD", result["range"])
        self.assertEqual([(leaked, "aws-access-key")],
                         [(f["commit"], f["kind"]) for f in result["findings"]])
        self.assertNotIn(AWS_KEY, raw.stdout)

    def test_range_starts_at_the_published_destination_branch(self):
        self.git(self.work, "checkout", "--quiet", "-b", "feature")
        self.commit("config.py", f'KEY = "{AWS_KEY}"\n')
        self.git(self.work, "push", "--quiet", "-u", "origin", "feature")
        published = self.git(self.work, "rev-parse", "HEAD")
        self.commit("notes.txt", "clean\n")
        result, _ = self.scan_range(code=0)
        self.assertEqual(f"{published}..HEAD", result["range"])
        self.assertEqual([], result["findings"])

    def test_new_file_already_tracked_in_base_is_not_a_finding(self):
        self.git(self.work, "branch", "feature")
        self.git(self.work, "push", "--quiet", "origin", "feature")
        self.commit("app.local.json", "{}\n")
        self.git(self.work, "push", "--quiet", "origin", "main")
        self.git(self.work, "checkout", "--quiet", "feature")
        self.git(self.work, "branch", "--set-upstream-to", "origin/feature")
        self.git(self.work, "merge", "--quiet", "--ff-only", "main")
        result, _ = self.scan_range(code=0)
        self.assertEqual([], result["findings"])
        self.commit("other.local.json", "{}\n")
        result, _ = self.scan_range(code=3)
        self.assertEqual([("other.local.json", "local-settings")],
                         [(f["file"], f["kind"]) for f in result["findings"]])

    def test_unreachable_destination_fails_closed(self):
        path = self.root / "target.json"
        path.write_text(json.dumps({"remote": str(self.root / "missing.git"), "dest_branch": "x"}))
        result, _ = self.check("scan", "--repo", str(self.work), "--target-json", str(path), code=1)
        self.assertTrue(result["block_push"])


if __name__ == "__main__":
    unittest.main()
