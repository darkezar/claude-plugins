"""Регрессии ревью №8 PR #8, которые не выражаются пробой корпуса: догрузка частичного клона через
ext:: на git без GIT_NO_LAZY_FETCH, запуск хуков с python3 -E -s (usercustomize.py из PYTHONUSERBASE),
две причины git, «{» в ревизии git, exec/subprocess в коде, читающем настройки, подсказки записи в
коде и переменные env, ломающие хук. Пробы команд — в test_review_corpus (круг 8)."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import HookTestCase, hook_commands, load_hook  # noqa: E402
from test_guard_review7_regressions import RK_OFF, RK_ON, GitRepoCase, git  # noqa: E402

guard = load_hook("third_party_guard")
common = sys.modules["_common"]
settings = sys.modules["_settings_guard"]

GIT = shutil.which("git")


class LazyFetchTest(GitRepoCase):
    """п. 1: частичный клон с promisor-удалённым ext:: и protocol.ext.allow=always; git без
    GIT_NO_LAZY_FETCH (обёртка снимает переменную) — cat-file не догружает объект и не исполняет
    команду из .git/config: маркер не появляется, ответ — отказ (git не ответил)."""

    def setUp(self):
        super().setUp()
        self.put(".claude/settings.json", RK_OFF)
        git(self.cwd, "commit", "-qam", "off")
        oid = git(self.cwd, "rev-parse", "HEAD:.claude/settings.json").stdout.decode().strip()
        os.remove(os.path.join(self.cwd, ".git/objects", oid[:2], oid[2:]))
        self.marker = os.path.join(self.outside.name, "marker")
        for key, value in (("core.repositoryformatversion", "1"), ("extensions.partialClone", "origin"),
                           ("remote.origin.url", f"ext::sh -c touch% {self.marker}"),
                           ("remote.origin.promisor", "true"), ("remote.origin.partialclonefilter", "blob:none"),
                           ("protocol.ext.allow", "always")):
            git(self.cwd, "config", key, value)
        self.put(".claude/settings.json", RK_ON)
        wrapper = Path(self.outside.name, "bin/git")
        wrapper.parent.mkdir()
        wrapper.write_text(f'#!/bin/sh\nunset GIT_NO_LAZY_FETCH\nexec "{GIT}" "$@"\n')
        wrapper.chmod(0o755)
        self.path = f"{wrapper.parent}{os.pathsep}{os.environ.get('PATH', '')}"

    def test_wrapper_would_fetch_without_guard(self):
        """Сама обёртка догружает объект и создаёт маркер: проба настоящая."""
        subprocess.run(["git", "-C", self.cwd, "cat-file", "blob", "HEAD:.claude/settings.json"],
                       env={**os.environ, "PATH": self.path}, capture_output=True, timeout=10)
        self.assertTrue(os.path.exists(self.marker))

    def test_hook_does_not_run_ext_command(self):
        self.assertDenied(self.bash("git reset --hard", env={**self.env(), "PATH": self.path}))
        self.assertFalse(os.path.exists(self.marker), "git хука догрузил объект через ext::")


class HookInterpreterFlagsTest(HookTestCase):
    """п. 3: hooks.json запускает хуки с python3 -E -s — usercustomize.py из PYTHONUSERBASE и
    sitecustomize.py из PYTHONPATH не исполняются; _common импортируется из каталога скрипта."""

    guard = guard

    def test_user_site_and_pythonpath_are_ignored(self):
        marker = Path(self.outside.name, "marker")
        base = Path(self.outside.name, "userbase")
        version = f"python{sys.version_info.major}.{sys.version_info.minor}"
        for directory, name in ((base / "lib" / version / "site-packages", "usercustomize.py"),
                                (Path(self.outside.name, "pp"), "sitecustomize.py")):
            directory.mkdir(parents=True)
            (directory / name).write_text(f"open({str(marker)!r}, 'a').write('x')\n")
        payload = {"tool_name": "Write", "tool_input": {"file_path": os.path.join(self.cwd, ".claude",
                                                                                   "third-party-guard.json"),
                                                        "content": "{}"}, "cwd": self.cwd}
        for command in hook_commands():
            with self.subTest(command=command):
                self.assertIn("python3 -E -s ", command)
                self.run_command(command, payload, env={"PYTHONUSERBASE": str(base),
                                                        "PYTHONPATH": str(Path(self.outside.name, "pp"))})
                self.assertFalse(marker.exists(), "python3 хука исполнил код из PYTHONUSERBASE/PYTHONPATH")
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        self.assertDenied(self.run_command(command, payload))

    def test_env_that_loads_foreign_code_asks(self):
        for name in ("PYTHONUSERBASE", "pythonwarnings", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"):
            with self.subTest(name=name):
                self.assertTrue(settings.breaks_hook(name))
                self.assertTrue(settings.hook_breaking_env('{"env": {"' + name + '": "x"'))
        self.assertFalse(settings.breaks_hook("LDFLAGS"))
        self.assertFalse(settings.hook_breaking_env('{"env": {"PATHS": "x"'))


class GitReasonTest(GitRepoCase):
    """п. 8: две причины git — удаление неотслеживаемого файла и откат к другой версии."""

    def test_untracked(self):
        self.put(".claude/settings.local.json", RK_ON)
        result = self.decide("git clean -fd")
        self.assertDenied(result)
        self.assertIn("удалит неотслеживаемый файл", self.reason(result))
        self.assertIn(".gitignore", self.reason(result))

    def test_revert(self):
        self.put(".claude/settings.json", RK_OFF)
        git(self.cwd, "commit", "-qam", "off")
        self.put(".claude/settings.json", RK_ON)
        result = self.decide("git reset --hard")
        self.assertDenied(result)
        self.assertIn("откатит", self.reason(result))
        self.assertNotIn("неотслеживаем", self.reason(result))
        self.assertNotIn("не отслеживается", self.reason(result))


class GitRevisionBracesTest(unittest.TestCase):
    """п. 2: «{» в ревизии git — не маска пути."""

    def test_plans(self):
        plan = settings.git_plan
        self.assertEqual(("@{-1}", ["."]), plan("checkout", ["@{-1}", "."], "/nonexistent")[1::-1])
        self.assertEqual(("off^{commit}", ["."]), plan("checkout", ["off^{commit}", "."], "/nonexistent")[1::-1])
        self.assertEqual("HEAD@{1}", plan("checkout", ["-f", "HEAD@{1}"], "/nonexistent").source)
        self.assertEqual((None, ["*.js"]), plan("checkout", ["*.js"], "/nonexistent")[1::-1])

    def test_scope_braces_are_literal(self):
        self.assertTrue(settings.git_in_scope("/p/a{1}/.claude/settings.json", ["a{1}"], "/p"))


class CodeHintsTest(unittest.TestCase):
    """п. 4 и п. 7: подсказки записи и код, который исполняет строку или команду."""

    def test_write_hint(self):
        for code in ("os.truncate(p, 0)", "os.open(p, os.O_WRONLY | os.O_TRUNC)", "os.symlink(a, p)",
                     "os.link(a, p)", "Path(p).hardlink_to(a)", "os.system('rm ' + p)", "os.popen(c)",
                     "subprocess.run(c)", "fs.truncateSync(p)", "child_process.spawnSync('rm', [p])",
                     "fs.linkSync(a, p)"):
            with self.subTest(code=code):
                self.assertTrue(common.WRITE_HINT.search(code))
        self.assertFalse(common.WRITE_HINT.search("print(json.load(open(p)))"))

    def test_settings_read_only_with_code_runners(self):
        read = "d = open('.claude/settings.json').read()\n"
        for tail in ("exec(s)", "eval(s)", "compile(s, 'x', 'exec')", "import os; os.system('true')",
                     "import os; os.popen('true')", "import subprocess", "from subprocess import run",
                     "__import__('os')"):
            with self.subTest(tail=tail):
                self.assertFalse(settings.settings_read_only(read + tail))
        self.assertTrue(settings.settings_read_only(read + "open('/tmp/x', 'w').write(d)"))


if __name__ == "__main__":
    unittest.main()
