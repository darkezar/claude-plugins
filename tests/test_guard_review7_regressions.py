"""Регрессии ревью №7 PR #8, которые не выражаются пробой корпуса: хук не отдаёт git ревизию-опцию из
команды агента (--output=файл) и не исполняет код репозитория (хуки .git, фильтры, fsmonitor), поиск
git вне текущего каталога, run_git без ответа, модель perl -pi на записях с \\n (сверка с настоящим
perl), семантика checkout -f, причина отказа для .claude проекта, ленивый glob, пределы раскрытия
фигурных скобок, разбор опций git и clean -e, текстовая страховка, чтение настроек кодом Python и
числа проб корпуса в CHANGELOG. Пробы команд — в test_review_corpus (круг 7)."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import ROOT, HookTestCase, hook_commands, load_hook  # noqa: E402

guard = load_hook("third_party_guard")
pm_guard = load_hook("package_manager_guard")
common = sys.modules["_common"]
sed = sys.modules["_sed"]
settings = sys.modules["_settings_guard"]

GIT = shutil.which("git")
PERL = shutil.which("perl")
RK_ON = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": true}}\n'
RK_OFF = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": false}}\n'
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "XDG_CONFIG_HOME": os.devnull}


def git(root, *argv):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *argv], cwd=root,
                          env=GIT_ENV, check=True, capture_output=True)


@unittest.skipUnless(GIT, "нет git в PATH")
class GitRepoCase(HookTestCase):
    """Проект — настоящий репозиторий (ветка main) с настройками, где включён review-kit; HOME — пустой."""

    guard = guard

    def setUp(self):
        super().setUp()
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.home = home.name
        git(self.cwd, "init", "-q", "-b", "main")
        self.put(".claude/settings.json", RK_ON)
        self.put("src/a.js", "x\n")
        git(self.cwd, "add", "-A")
        git(self.cwd, "commit", "-qm", "init")

    def env(self):
        return {"HOME": self.home, "CLAUDE_CONFIG_DIR": ""}

    def decide(self, command):
        return self.bash(command, env=self.env())

    def assertNotCrashed(self, result):
        if result is not None:
            self.assertNotIn("упал", self.reason(result))


class GitArgumentInjectionTest(GitRepoCase):
    """п. 1 (КРИТИЧНО): значение --source=/-s и любая ревизия из команды, похожая на опцию, не уходит в
    git: на 664ed48 git restore --source=--output=<файл> . обнулял файл до вопроса человеку."""

    def setUp(self):
        super().setUp()
        self.victim = os.path.join(self.outside.name, "victim.txt")
        Path(self.victim).write_text("precious\n")

    def commands(self):
        victim = self.victim
        return [f"git restore --source=--output={victim} .", f"git restore -s --output={victim} .",
                f"git restore -s--output={victim} .", f"git restore --sou=--output={victim} .",
                "git restore --source=-- .", "git restore --source=-c .", "git restore -s --upload-pack=x .",
                f"git reset --hard --end-of-options --output={victim}",
                f"git checkout -f --end-of-options --output={victim}",
                f"git restore --source='HEAD --output={victim}' .", "git restore --source=$'HEAD\\t-c' ."]

    def test_option_like_revision_denied_without_git(self):
        for command in self.commands():
            with self.subTest(command=command):
                result = self.decide(command)
                self.assertEqual("precious\n", Path(self.victim).read_text())  # на 664ed48 — пустой файл
                self.assertDenied(result)
                self.assertNotCrashed(result)

    def test_through_hooks_json_command(self):
        """Хук настоящей командой из hooks.json, как его запускает Claude Code."""
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        for bash in self.commands()[:4]:
            with self.subTest(command=bash):
                payload = {"tool_name": "Bash", "tool_input": {"command": bash}, "cwd": self.cwd}
                result = self.run_command(command, payload, env=self.env())
                self.assertEqual("precious\n", Path(self.victim).read_text())
                self.assertDenied(result)

    def test_revision_is_never_passed_as_option(self):
        calls = []
        real = settings.run_git

        def spy(top, argv):
            calls.append(argv)
            return real(top, argv)

        with mock.patch.object(settings, "run_git", spy):
            for command in self.commands() + ["git reset --hard main", "git restore -s HEAD~0 ."]:
                self.decide(command)
        self.assertTrue(calls)
        for argv in calls:
            self.assertFalse([a for a in argv[1:] if a.startswith("-") and a not in
                              ("-z", "-s", "--", "--verify", "--quiet", "--end-of-options", "--others", "--ignored",
                               "--exclude-standard")], argv)
            self.assertIn(argv[0], ("ls-files", "ls-tree", "cat-file", "rev-parse"))


class GitRunsNoRepositoryCodeTest(GitRepoCase):
    """п. 2: проверка не исполняет код из .git проекта: хук post-index-change, core.hooksPath, фильтр
    clean/smudge из .git/config с .gitattributes, core.fsmonitor."""

    COMMANDS = ("git reset --hard", "git checkout .", "git restore .", "git stash", "git clean -fdx", "git stash -u",
                "git checkout -f", "git checkout -f main", "git restore --source=HEAD .")

    def setUp(self):
        super().setUp()
        self.marker = os.path.join(self.outside.name, "marker")
        script = f"#!/bin/sh\necho \"$0 $*\" >> '{self.marker}'\ncat\n"
        hooks = Path(self.cwd, ".git/hooks")
        alternative = Path(self.outside.name, "hooks")
        alternative.mkdir()
        for directory in (hooks, alternative):
            for name in ("post-index-change", "post-checkout", "reference-transaction", "fsmonitor"):
                Path(directory, name).write_text(script)
                Path(directory, name).chmod(0o755)
        git(self.cwd, "config", "filter.x.clean", f"sh -c 'echo clean >> {self.marker}; cat'")
        git(self.cwd, "config", "filter.x.smudge", f"sh -c 'echo smudge >> {self.marker}; cat'")
        git(self.cwd, "config", "diff.x.textconv", f"sh -c 'echo textconv >> {self.marker}; cat' --")
        git(self.cwd, "config", "core.fsmonitor", str(Path(hooks, "fsmonitor")))
        Path(self.cwd, ".gitattributes").write_text("*.json filter=x diff=x\n")
        self.put(".claude/settings.json", RK_ON.replace('"opus"', '"sonnet"'))  # отличается от HEAD
        self.put(".claude/settings.local.json", RK_ON)  # не отслеживается

    def test_no_marker(self):
        for command in self.COMMANDS:
            with self.subTest(command=command):
                self.assertNotCrashed(self.decide(command))
                self.assertFalse(os.path.exists(self.marker), Path(self.marker).read_text()
                                 if os.path.exists(self.marker) else "")

    def test_no_marker_with_repository_hooks_path(self):
        git(self.cwd, "config", "core.hooksPath", str(Path(self.outside.name, "hooks")))
        for command in self.COMMANDS:
            with self.subTest(command=command):
                self.assertNotCrashed(self.decide(command))
                self.assertFalse(os.path.exists(self.marker))


class CheckoutForceTest(GitRepoCase):
    """п. 4: checkout -f/switch -f откатывают всё дерево к целевой ревизии. Неотслеживаемый файл,
    которого в ней нет, git оставляет, а тот, что в ней есть, — перезаписывает: хук предсказывает то же,
    что потом делает настоящий git."""

    def branch(self, name, files):
        git(self.cwd, "checkout", "-q", "-b", name, "main")
        for relative, content in files.items():
            self.put(relative, content)
        git(self.cwd, "add", "-A")
        git(self.cwd, "commit", "-qm", name)
        git(self.cwd, "checkout", "-q", "main")

    def test_tracked_settings_reverted_to_disabled_version(self):
        self.branch("old", {".claude/settings.json": RK_OFF})
        for command in ("git checkout -f old", "git checkout --force old", "git switch -f old",
                        "git switch --discard-changes old", "git switch --disc old"):
            with self.subTest(command=command):
                self.assertDenied(self.decide(command))
        self.assertIsNone(self.decide("git checkout -f main"))

    def test_untracked_settings_absent_from_target_stay(self):
        self.branch("plain", {"src/b.js": "y\n"})
        self.put(".claude/settings.local.json", RK_ON)
        self.assertIsNone(self.decide("git checkout -f plain"))
        git(self.cwd, "checkout", "-q", "-f", "plain")
        self.assertEqual(RK_ON, Path(self.cwd, ".claude/settings.local.json").read_text())

    def test_untracked_settings_present_in_target_are_overwritten(self):
        self.branch("other", {".claude/settings.local.json": RK_OFF})
        self.put(".claude/settings.local.json", RK_ON)
        self.assertDenied(self.decide("git checkout -f other"))
        git(self.cwd, "checkout", "-q", "-f", "other")
        self.assertEqual(RK_OFF, Path(self.cwd, ".claude/settings.local.json").read_text())

    def test_tracked_settings_missing_in_target_are_removed(self):
        git(self.cwd, "checkout", "-q", "--orphan", "bare")
        git(self.cwd, "rm", "-rqf", ".")
        self.put("src/c.js", "z\n")
        git(self.cwd, "add", "-A")
        git(self.cwd, "commit", "-qm", "bare")
        git(self.cwd, "checkout", "-q", "-f", "main")
        self.assertDenied(self.decide("git checkout -f bare"))
        git(self.cwd, "checkout", "-q", "-f", "bare")
        self.assertFalse(os.path.exists(Path(self.cwd, ".claude/settings.json")))


class RunGitTest(GitRepoCase):
    """п. 5, п. 14: git ищется только в абсолютных каталогах PATH; без ответа git — отказ
    (неуверенность защиты настроек)."""

    def test_git_lookup_skips_current_and_relative_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory, "git.exe" if os.name == "nt" else "git")
            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)
            previous = os.getcwd()
            os.chdir(directory)
            try:
                for path in ("", ".", os.pathsep.join(["", ".", "bin", "./"])):
                    with self.subTest(path=path), mock.patch.dict(os.environ, {"PATH": path}):
                        self.assertIsNone(settings.git_executable())
            finally:
                os.chdir(previous)
            with mock.patch.dict(os.environ, {"PATH": os.pathsep.join([".", directory])}):
                self.assertEqual(str(fake), settings.git_executable())

    def test_run_git_options_environment_and_stdin(self):
        seen = {}

        def fake_run(argv, **kwargs):
            seen.update(argv=argv, **kwargs)
            return subprocess.CompletedProcess(argv, 0, b"", b"")

        environment = {"GIT_DIR": "/x", "GIT_CONFIG_PARAMETERS": "'core.pager=x'", "git_work_tree": "/y",
                       "PAGER": "x", "GIT_EXTERNAL_DIFF": "x"}
        with mock.patch.dict(os.environ, environment), mock.patch.object(settings.subprocess, "run", fake_run):
            self.assertEqual((0, b""), settings.run_git(self.cwd, ["ls-files", "-z", "--", "a"]))
        argv = seen["argv"]
        self.assertTrue(os.path.isabs(argv[0]))
        self.assertEqual(settings.GIT_SAFE_OPTIONS, argv[1:1 + len(settings.GIT_SAFE_OPTIONS)])
        for option in ("core.hooksPath=/dev/null", "core.fsmonitor=false", "protocol.allow=never"):
            self.assertIn(option, argv)
        self.assertIn("--literal-pathspecs", argv)
        self.assertEqual(subprocess.DEVNULL, seen["stdin"])
        self.assertFalse(seen.get("shell"))
        self.assertFalse([k for k in seen["env"] if k.upper().startswith("GIT_") and k not in
                          ("GIT_NO_LAZY_FETCH", "GIT_TERMINAL_PROMPT", "GIT_ALLOW_PROTOCOL")])
        self.assertEqual("", seen["env"]["GIT_ALLOW_PROTOCOL"])
        self.assertNotIn("PAGER", seen["env"])

    def test_run_git_without_answer(self):
        with mock.patch.dict(os.environ, {"PATH": ""}):
            self.assertIsNone(settings.run_git(self.cwd, ["ls-files"]))
        for error in (subprocess.TimeoutExpired("git", 1), OSError("boom")):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(settings.subprocess, "run", side_effect=error):
                self.assertIsNone(settings.run_git(self.cwd, ["ls-files"]))

    def test_no_answer_or_failure_denies(self):
        self.put(".claude/settings.json", RK_ON.replace('"opus"', '"sonnet"'))
        for answer in (None, (128, b""), (1, b"")):
            with self.subTest(answer=answer), mock.patch.object(settings, "run_git", return_value=answer):
                for command in ("git reset --hard", "git checkout .", "git clean -fdx", "git checkout -f main"):
                    self.assertDenied(self.decide(command))
        with mock.patch.dict(os.environ, {"PATH": ""}):
            self.assertDenied(self.bash("git reset --hard", env={**self.env(), "PATH": ""}))


class RemoveReasonTest(HookTestCase):
    """п. 8: отказ при удалении настроек .claude проекта говорит про .claude проекта, а не про ~/.claude."""

    guard = guard

    def test_project_reason(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.put(".claude/settings.local.json", RK_ON)
        Path(home.name, ".claude").mkdir()
        Path(home.name, ".claude/settings.json").write_text(RK_ON)
        env = {"HOME": home.name, "CLAUDE_CONFIG_DIR": ""}
        for command in ("rm .claude/settings.local.json", "find . -name '*.json' -delete", "rm -f .claude/$X"):
            with self.subTest(command=command):
                result = self.bash(command, env=env)
                self.assertDenied(result)
                self.assertIn(".claude проекта", self.reason(result))
                self.assertNotIn("~/.claude ($CLAUDE_CONFIG_DIR)", self.reason(result))
        result = self.bash("rm ~/.claude/settings.json", env=env)
        self.assertDenied(result)
        self.assertIn("~/.claude ($CLAUDE_CONFIG_DIR)", self.reason(result))


class LazyGlobTest(HookTestCase):
    """п. 10: маска операнда перебирается лениво (iglob), без полного списка."""

    guard = guard

    def test_whole_filesystem_mask(self):
        with mock.patch.object(settings.glob, "glob", side_effect=AssertionError("glob.glob строит весь список")):
            started = time.monotonic()
            result = self.bash("npm run lint -- '/*/*/*/*/*/*'", env={"HOME": self.outside.name})
            self.assertIsNone(result, result and self.reason(result))
            self.assertLess(time.monotonic() - started, 2.0)

    def test_overflow_falls_back_to_mask_directory(self):
        paths, overflow = settings.expand_mask(str(ROOT) + "/*/*")
        self.assertLessEqual(len(paths), settings.MAX_EXPAND)
        self.assertEqual("/a/b", settings.mask_base("/a/b/*/c"))
        self.assertEqual("/", settings.mask_base("/*/x"))


class BraceLimitsTest(HookTestCase):
    """п. 11: незакрытые скобки не ищутся квадратично, раскрытие больше 256 КБ — отказ защиты настроек у
    third_party_guard (команду не разобрать) и ask у package_manager_guard."""

    guard = guard

    def test_unbalanced_word_stays(self):
        command = "echo " + "{a," * 8000
        started = time.monotonic()
        self.assertEqual(command, common.expand_braces(command))
        self.assertLess(time.monotonic() - started, 0.5)

    def test_blow_up_is_too_complex(self):
        command = "echo " + " ".join(["x{1..255}"] * 370)
        with self.assertRaises(common.TooComplex):
            common.expand_braces(command)
        # С ревью №8 PR #16 и package_manager_guard: не разобрал — отказ.
        for module, expected in ((guard, "deny"), (pm_guard, "deny")):
            with self.subTest(hook=module.__name__):
                self.guard = module
                result = self.bash(command)
                self.assertDecision(expected, result, "хук промолчал")
                self.assertIn("фигурных скобок", self.reason(result))
                self.assertNotIn("упал", self.reason(result))

    def test_many_braced_words_are_bounded(self):
        command = " ".join(["echo"] + ["{a," * 64 + "x" * 830] * 250)
        with self.assertRaises(common.TooComplex):
            common.expand_braces(command)

    def test_ordinary_expansion_unchanged(self):
        self.assertEqual("mv a.json a.json.bak", common.expand_braces("mv a.json{,.bak}"))


class PerlRecordsTest(unittest.TestCase):
    """п. 3, 12, 17: perl -pi моделируется на записях $_ вместе с \\n (с -l — без), образцы и замены —
    в диалекте perl (\\d внутри класса, $1, & — литерал). Сверка с настоящим perl."""

    TEXT = '{"enabledPlugins": {"review-kit@darkezar": true}}\n'
    CASES = [
        (["-pi", "-e", r"s/true(?=}}\s)/false/"], TEXT),
        (["-pi", "-e", r"s/true}}\n/false}}\n/"], TEXT),
        (["-pi", "-e", r"s/true}}\s+/false}}\n/"], TEXT),
        (["-lpi", "-e", r"s/true}}$/false}}/"], TEXT),
        (["-lpi", "-e", r"s/true}}\n/false}}/"], TEXT),
        (["-pi", "-e", r"s/\n//"], "a\nb\nc"),
        (["-pli", "-e", r"s/x/y/"], "ax\nbx"),
        (["-pi", "-e", r"s/[\d.]+/X/g"], "v1.2 and 33\n"),
        (["-pi", "-e", r"s/[^\d\s]+/_/g"], "ab 12 cd\n"),
        (["-pi", "-e", r"s/[t\d]rue,/false,/"], '{"a": true, "b": 1}\n'),
        (["-pi", "-e", r"s/\d+/N/; s#a\.b#$&!&#"], "a.b 12\n"),
        (["-pi", "-e", r"s/(\w+)@(\w+)/$2 at ${1} \1/"], "me@host\n"),
        (["-pi", "-e", r"s/[]x]/Y/g"], "a]bx\n"),
        (["-pi", "-e", r"s/[\]-]/Z/g"], "a]b-c\n"),
        (["-pi", "-e", r"s/\<a/Q/"], "<a b\n"),
        (["-pi", "-e", r"s/a$/E/"], "a\na"),
    ]

    def model(self, args, text):
        call, commands = sed.perl_inplace(args + ["f"])
        return sed.apply_sed(text, commands, call.extended, records=call.records)

    def test_newline_is_part_of_record(self):
        for args, text in self.CASES[:3]:
            with self.subTest(script=args[-1]):
                self.assertEqual(self.TEXT.replace("true", "false"), self.model(args, text))

    def test_digit_class_inside_brackets(self):
        self.assertEqual("vX and X\n", self.model(["-pi", "-e", r"s/[\d.]+/X/g"], "v1.2 and 33\n"))

    @unittest.skipUnless(PERL, "нет perl")
    def test_matches_real_perl(self):
        for args, text in self.CASES:
            with self.subTest(script=args[-1]), tempfile.TemporaryDirectory() as directory:
                path = Path(directory, "f")
                path.write_text(text)
                subprocess.run([PERL] + args + [str(path)], check=True)
                self.assertEqual(path.read_text(), self.model(args, text))

    def test_perl_dialect_is_not_converted_to_sed(self):
        self.assertFalse(hasattr(sed, "perl_pattern") or hasattr(sed, "perl_replacement"))
        for args in (["-pi", "-e", r"s/a\z/b/"], ["-pi", "-e", r"s/[\h]/b/"], ["-pi", "-e", r"s/a/$x/"],
                     ["-pi", "-e", r"s/a/\Ub/"], ["-pi", "-e", r"s/@x/b/"], ["-l0pi", "-e", r"s/a/b/"]):
            with self.subTest(args=args):
                self.assertIsNone(sed.perl_inplace(args + ["f"]))


class GitPlanTest(unittest.TestCase):
    """п. 1, 4, 7: разбор опций git (сокращения длинных, связки коротких, --end-of-options), план
    отката для checkout -f/switch -f, git clean -e."""

    def test_arguments(self):
        flags, values, positional, after, dashes = settings.git_arguments(
            "restore", ["--sou=HEAD~1", "-SW", "--", "."])
        self.assertEqual({"staged", "worktree"}, flags)
        self.assertEqual({"source": ["HEAD~1"]}, values)
        self.assertEqual(([], ["."], True), (positional, after, dashes))
        self.assertEqual({"exclude": [".claude"]}, settings.git_arguments("clean", ["-fdxe", ".claude"])[1])
        self.assertEqual({"exclude": [".claude"]}, settings.git_arguments("clean", ["-fdxe.claude"])[1])
        self.assertEqual(["--output=x"], settings.git_arguments("reset", ["--hard", "--end-of-options",
                                                                          "--output=x"])[2])

    def test_force_plans(self):
        plan = settings.git_plan
        self.assertEqual("old", plan("checkout", ["-f", "old"], "/nonexistent").source)
        self.assertEqual("HEAD", plan("checkout", ["-f"], "/nonexistent").source)
        self.assertEqual("@{-1}", plan("checkout", ["-f", "-"], "/nonexistent").source)
        self.assertEqual("old", plan("switch", ["--discard-changes", "old"], "/nonexistent").source)
        self.assertEqual("start", plan("switch", ["-f", "-c", "new", "start"], "/nonexistent").source)
        self.assertIsNone(plan("checkout", ["old"], "/nonexistent"))
        self.assertIsNone(plan("switch", ["old"], "/nonexistent"))

    def test_clean_excludes(self):
        self.assertEqual([".claude"], settings.git_plan("clean", ["-fdx", "-e", ".claude"], "/x").excludes)
        plan = settings.git_plan("clean", ["-fdX", "-e", ".claude"], "/x")
        self.assertEqual(([], {"??", "!!"}), (plan.excludes, plan.untracked))
        for pattern in (".claude", ".claude/", "/.claude", "*.json", ".claude/*", "settings.local.json"):
            with self.subTest(pattern=pattern):
                self.assertTrue(settings.git_excluded(".claude/settings.local.json", [pattern]))
        for pattern in ("src", "/settings.local.json", "!.claude", "**/.claude", "\\.claude", "*/x"):
            with self.subTest(pattern=pattern):
                self.assertFalse(settings.git_excluded(".claude/settings.local.json", [pattern]))

    def test_revision_words(self):
        for word in ("HEAD", "main", "HEAD~2", "v1.0^{commit}", "@{-1}", "origin/main"):
            self.assertTrue(settings.git_revision(word), word)
        for word in ("", "-", "--output=x", "-c", "HEAD x", "HEAD\t", "a\nb", "a\x7f"):
            self.assertFalse(settings.git_revision(word), repr(word))


class FindMaybeTest(unittest.TestCase):
    """п. 15: действие find, до которого доходит только через -mtime и подобное, — «не точно»."""

    def test_sure_and_maybe(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "s.json")
            Path(path).write_text("{}")
            sure = settings.FindExpression(["-type", "f", "-delete"]).acts_on(path, directory, ".")
            maybe = settings.FindExpression(["-type", "f", "-mtime", "+7", "-delete"]).acts_on(path, directory, ".")
            self.assertEqual([((), True)], sure)
            self.assertEqual([((), False)], maybe)


class TextInsuranceTest(unittest.TestCase):
    """п. 9: отказ — только при review-kit в тексте; --all и неизвестное имя — ask; print — данные."""

    def test_verdicts(self):
        others = lambda: {"debug-kit"}  # noqa: E731
        phrase = settings.plugin_phrase
        self.assertEqual(("deny", "plugin"), phrase("setsid claude plugin disable review-kit", others))
        self.assertEqual(("ask", "plugin-text"), phrase("setsid claude plugin disable --all", others))
        self.assertEqual(("ask", "plugin-text"), phrase("make ARGS='claude plugin remove foo'", others))
        self.assertEqual(("ask", "plugin-text"), phrase("x claude plugin marketplace remove m", others))
        self.assertIsNone(phrase("setsid claude plugin disable debug-kit", others))
        self.assertIsNone(phrase("wp plugin uninstall akismet", others))

    def test_prints_are_data(self):
        code = "print('claude plugin remove foo'); os.system('ls')"
        self.assertNotIn("plugin remove", settings.without_prints(code))
        self.assertIn("os.system", settings.without_prints(code))
        self.assertIn("plugin disable", settings.without_prints("print('a'); os.system('claude plugin disable x')"))
        self.assertEqual("x = 'claude plugin remove", settings.without_prints("x = 'claude plugin remove"))


class SettingsCodeAndEnvTest(unittest.TestCase):
    """п. 6, 7: env, которое подменяет ~/.claude или git, — ask; код Python, который только читает
    настройки, их не пишет."""

    def test_hook_breaking_env(self):
        for name in ("HOME", "CLAUDE_CONFIG_DIR", "GIT_DIR", "GIT_WORK_TREE", "GIT_EXEC_PATH", "GIT_CONFIG",
                     "GIT_CONFIG_GLOBAL", "GIT_CONFIG_KEY_0", "git_dir", "PATH"):
            with self.subTest(name=name):
                self.assertTrue(settings.hook_breaking_env('{"env": {"' + name + '": "x"}}'))
                self.assertTrue(settings.hook_breaking_env('{"env": {"' + name + '": "x"'))
        self.assertFalse(settings.hook_breaking_env('{"env": {"DEBUG": "1", "GITHUB_TOKEN": "x"}}'))

    def test_read_only_python(self):
        reads = ("import json; d = json.load(open('.claude/settings.json')); open('/tmp/x', 'w').write(str(d))",
                 "from pathlib import Path; Path('/tmp/o').write_text((Path.home() / '.claude' / 'settings.json')"
                 ".read_text())",
                 "import io; io.open('.claude/settings.json', 'rb').read(); open('/tmp/x', 'a')")
        writes = ("p = '.claude/settings.json'; open(p, 'w')", "open('.claude/settings.json', 'r+')",
                  "open(p := '.claude/settings.json'); open(p, 'w')", "open('.claude/settings.json', mode=m)",
                  "exec(\"open('.claude/settings.json', 'w')\")", "open('.claude/settings.json', **kw)", "x(")
        for code in reads:
            self.assertTrue(settings.settings_read_only(code), code)
        for code in writes:
            self.assertFalse(settings.settings_read_only(code), code)

    def test_zip_and_xxd_parts(self):
        self.assertEqual(("a.zip", [], False, False), settings.zip_parts(["-qr9", "a.zip", ".claude", "-x", "*.log"]))
        self.assertEqual(("a.zip", [], True, False), settings.zip_parts(["-rm", "a.zip", "x"]))
        self.assertEqual(("a.zip", ["o.zip"], False, True), settings.zip_parts(["-TT", "cmd", "-O", "o.zip", "a.zip"]))
        self.assertEqual(["in", "out"], settings.xxd_operands(["-c", "8", "in", "out"]))


class ChangelogCountsTest(unittest.TestCase):
    """п. 13: числа проб корпуса в CHANGELOG совпадают с закреплёнными в test_review_corpus."""

    def test_counts(self):
        import test_review_corpus
        text = (ROOT / "CHANGELOG.md").read_text()
        found = re.findall(r"круг (\d) в `tests/test_review_corpus\.py` \((\d+) проб", text)
        self.assertTrue(found)
        for number, count in found:
            with self.subTest(round=number):
                self.assertEqual(test_review_corpus.EXPECTED_SIZE[int(number)], int(count))


if __name__ == "__main__":
    unittest.main()
