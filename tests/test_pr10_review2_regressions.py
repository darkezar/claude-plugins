"""Регрессии ревью №2 PR #10 (0.11.0): незакрытая $( не теряет последний символ команды; сбой защиты
настроек — отказ с предупреждением; поздний таймаут не превращает вычисленный отказ в пропуск;
Edit файла больше 1 МБ применяется к файлу; большой текст команды не прерывает проверку копий; малый
добавленный текст большого файла проверяется целиком."""

import io
import json
import os
import sys
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import HookTestCase, load_hook  # noqa: E402

guard = load_hook("third_party_guard")
pm_guard = load_hook("package_manager_guard")
common = sys.modules["_common"]
settings = sys.modules["_settings_guard"]

CDN = '<script src="https://cdn.example.com/x.js"></script>'
RK_ON = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": true}}\n'
# Незакрытая $( за «#»: bash считает остаток строки комментарием и выполняет следующую строку.
UNCLOSED = "true # $(\n"
FILLER = "<p>x</p>\n" * (common.MAX_SCAN // 9 + 1)


class GuardCase(HookTestCase):
    guard = guard

    def home(self):
        return {"HOME": self.outside.name, "CLAUDE_CONFIG_DIR": ""}


class UnclosedSubstitutionTest(GuardCase):
    """Н1: при незакрытой $( хвост команды разбирался без последнего символа: хук видел settings.jso,
    .claud, index.ph и пропускал запись в настройки, удаление ~/.claude и подключение CDN."""

    def test_unclosed_substitution_keeps_whole_tail(self):
        self.assertEqual(["\necho x > a.json"], common.hide_substitutions(UNCLOSED + "echo x > a.json")[1])
        self.assertEqual(["cat a"], common.hide_substitutions("echo $(cat a")[1])
        self.assertEqual(["ls"], common.hide_substitutions("echo $(ls) b")[1])

    def test_settings_writes_after_unclosed_substitution_are_denied(self):
        self.put(".claude/settings.json", RK_ON)
        self.put(".claude/settings.local.json", RK_ON)
        Path(self.outside.name, ".claude").mkdir()
        Path(self.outside.name, ".claude/settings.json").write_text(RK_ON)
        for tail in ("echo '{\"disableAllHooks\":true}' > .claude/settings.json",
                     "rm -rf ~/.claude",
                     f"mv {self.outside.name}/s .claude/settings.json",
                     "echo '{\"env\": {\"PATH\": \"/tmp/x\"}, \"enabledPlugins\": {\"review-kit@darkezar\": true}}' "
                     "> .claude/settings.local.json",
                     "git checkout HEAD~3 -- .claude/settings.json"):
            with self.subTest(tail=tail):
                self.assertDenied(self.bash(UNCLOSED + tail, env=self.home()))

    def test_connections_after_unclosed_substitution_are_denied(self):
        Path(self.outside.name, "cdn.html").write_text(CDN + "\n")
        self.put("index.php", "<html><head></head><body></body></html>\n")
        for tail in (f"cp {self.outside.name}/cdn.html index.php",
                     "sed -i 's#</head>#<script src=https://cdn.example.com/x.js></script></head>#' index.php"):
            with self.subTest(tail=tail):
                result = self.bash(UNCLOSED + tail)
                self.assertDenied(result)
                self.assertIn("cdn.example.com", self.reason(result))

    def test_package_manager_guard_sees_line_after_comment(self):
        # Проверка неизменности: у package_manager_guard свой лексер, он убирает комментарий до конца строки.
        self.guard = pm_guard
        self.put("node_modules/jquery/dist/jquery.min.js", "x")
        self.assertDenied(self.bash(UNCLOSED + "cp node_modules/jquery/dist/jquery.min.js public/js/"))


class SettingsGuardCrashTest(GuardCase):
    """В2: исключение защиты настроек, кроме пределов, уходило в общий обработчик — пропуск с
    пометкой. Теперь отказ с предупреждением пользователю."""

    def assertCrashDenied(self, result):
        self.assertDenied(result)
        self.assertIn("не успел или не смог проверить", self.reason(result))
        self.assertIn("упал: RuntimeError", self.reason(result))
        self.assertIn("review-kit: хук third_party_guard не сработал (упал: RuntimeError), действие отклонено",
                      result.get("systemMessage", ""))

    def test_crash_of_settings_guard_is_denied_with_warning(self):
        with mock.patch.object(guard, "guard_claude", side_effect=RuntimeError("boom")):
            for name, run in (("Bash", lambda: self.bash("true")),
                              ("Write", lambda: self.write("README.md", "x\n")),
                              ("Edit", lambda: self.edit("README.md", "x", "y")),
                              ("MultiEdit", lambda: self.multiedit("README.md", [{"old_string": "x",
                                                                                 "new_string": "y"}]))):
                with self.subTest(tool=name):
                    self.put("README.md", "x\n")
                    self.assertCrashDenied(run())

    def test_crash_inside_command_walk_without_findings_is_denied(self):
        with mock.patch.object(settings.ClaudeGuard, "command", side_effect=RuntimeError("boom")):
            self.assertCrashDenied(self.bash("ls .claude"))


class GuardCrashKeepsFoundTest(GuardCase):
    """Т1 (а), проверка неизменности: ClaudeGuard.verdict() при сбое отдаёт уже найденное — внутренний
    ask «не видно» становится отказом со своей причиной, а не «упал»."""

    def test_found_unseen_before_crash_is_denied(self):
        self.put(".claude/settings.json", RK_ON)
        original = settings.ClaudeGuard.command

        def command(self_, simple, name, *args):
            if name == "boom":
                raise RuntimeError("boom")
            return original(self_, simple, name, *args)

        out = self.outside.name
        with mock.patch.object(settings.ClaudeGuard, "command", command):
            result = self.bash(f"jq '.model=\"x\"' .claude/settings.json > {out}/s && "
                               f"mv {out}/s .claude/settings.json && boom")
        self.assertDenied(result)
        self.assertIn("содержимое, которое хук не видит", self.reason(result))
        self.assertNotIn("systemMessage", result)


class LateTimeoutTest(GuardCase):
    """В1: поздний таймаут не заменяет вычисленный отказ защиты настроек пропуском с пометкой.
    Сигнал моделируется вызовом time_budget.fire() без настоящего таймера."""

    def setUp(self):
        super().setUp()
        self.timers = mock.patch.object(common.signal, "setitimer")
        self.setitimer = self.timers.start()
        self.addCleanup(self.timers.stop)

    @staticmethod
    def expire_outer():
        """Срок внешнего бюджета вышел; fire() — сигнал, который пришёл."""
        common.time_budget.active[0].deadline = time.monotonic() - 1
        common.time_budget.fire()

    def test_signal_after_inner_budget_does_not_turn_deny_into_mark(self):
        """(а) Внешний бюджет истёк внутри внутреннего (модель sed): по выходе из внутреннего он не
        взводится заново, и второй сигнал в обработчике отказа ничего не поднимает."""
        after_expiry = []

        def guard_with_inner_budget(*_):
            with common.time_budget(10, error=common.SlowRegex):
                after_expiry.append(len(self.setitimer.call_args_list))
                self.expire_outer()

        real_limit = guard.guard_limit

        def late_limit(error):
            common.time_budget.fire()  # ещё один сигнал, пока decide отвечает отказом
            return real_limit(error)

        with mock.patch.object(guard, "guard_claude", guard_with_inner_budget), \
                mock.patch.object(guard, "guard_limit", late_limit):
            result = self.bash("true")
        self.assertDenied(result)
        self.assertIn("не успел или не смог проверить", self.reason(result))
        rearmed = [c.args[1] for c in self.setitimer.call_args_list[after_expiry[0]:] if c.args[1]]
        self.assertEqual([], rearmed, "сработавший внешний бюджет взведён заново")

    def test_signal_between_guard_block_and_return_keeps_deny(self):
        """(б) Сигнал после выхода из deny_on_timeout, до return вычисленного отказа."""
        state = {"exited": False, "fired": False}

        class LateVerdict(tuple):
            def __bool__(self):
                if state["exited"] and not state["fired"]:
                    state["fired"] = True
                    LateTimeoutTest.expire_outer()
                return True

        real_exit = common.deny_on_timeout.__exit__

        def exit_and_mark(self_, *args):
            state["exited"] = True
            return real_exit(self_, *args)

        with mock.patch.object(guard, "guard_claude", return_value=LateVerdict(("deny", "отказ защиты"))), \
                mock.patch.object(common.deny_on_timeout, "__exit__", exit_and_mark):
            result = self.bash("true")
        self.assertTrue(state["fired"])
        self.assertDenied(result)
        self.assertEqual("отказ защиты", self.reason(result))

    def test_signal_after_decide_returned_keeps_deny(self):
        """(б) Сигнал после возврата из decide, до выхода из бюджета run_hook."""
        real_evaluate = common.evaluate

        def late_evaluate(*args):
            result = real_evaluate(*args)
            self.expire_outer()
            return result

        with mock.patch.object(guard, "guard_claude", return_value=("deny", "отказ защиты")), \
                mock.patch.object(common, "evaluate", late_evaluate):
            result = self.bash("true")
        self.assertDenied(result)
        self.assertEqual("отказ защиты", self.reason(result))

    def test_watchdog_after_guard_deny_keeps_deny(self):
        """(в) Без SIGALRM: защита вернула отказ и вышла из deny_on_timeout, сторож сработал до
        output.send — его ответ тоже отказ."""
        state, exits = {}, []

        class Timer:
            def __init__(self, _seconds, function):
                state["watchdog"] = function

            def start(self):
                pass

            def cancel(self):
                pass

        real_evaluate = common.evaluate

        def late_evaluate(*args):
            result = real_evaluate(*args)
            state["watchdog"]()
            return result

        out = io.StringIO()
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "true"}, "cwd": self.cwd}).encode()
        with mock.patch.object(common, "alarm_usable", return_value=False), \
                mock.patch.object(common.threading, "Timer", Timer), \
                mock.patch.object(os, "_exit", side_effect=exits.append), \
                mock.patch.object(guard, "guard_claude", return_value=("deny", "отказ защиты")), \
                mock.patch.object(common, "evaluate", late_evaluate), \
                mock.patch.dict(os.environ, self.environment()), \
                mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")), \
                redirect_stdout(out):
            guard.main()
        lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(1, len(lines))
        self.assertDenied(lines[0])
        self.assertEqual("отказ защиты", self.reason(lines[0]))
        self.assertEqual([0], exits)

    def test_previous_timeout_verdict_is_restored(self):
        """П3: выход из deny_on_timeout без отказа возвращает прежнее значение, а не None."""
        outer = ("deny", "внешний")
        common.deny_on_timeout.verdict = outer
        try:
            with common.deny_on_timeout("внутренний"):
                self.assertEqual(("deny", "внутренний"), common.deny_on_timeout.verdict)
            self.assertIs(outer, common.deny_on_timeout.verdict)
        finally:
            common.deny_on_timeout.verdict = None


class LargeFileEditTest(GuardCase):
    """Н2: Edit и MultiEdit файла больше MAX_SCAN не применялись к файлу — сравнивались только
    old_string и new_string, и снятый с подключения комментарий проходил молча."""

    def test_uncommenting_connection_in_large_file_is_denied(self):
        self.put("public/index.html", "<!-- " + CDN + " -->\n" + FILLER)
        result = self.edit("public/index.html", "<!-- <script", "<script")
        self.assertDenied(result)
        self.assertIn("cdn.example.com", self.reason(result))

    def test_uncommenting_multiline_block_in_large_file_is_marked(self):
        text = "<!--\n" + CDN + "\n-->\n" + FILLER
        self.put("public/index.html", text)
        result = self.multiedit("public/index.html", [{"old_string": "<!--\n", "new_string": ""},
                                                      {"old_string": "\n-->", "new_string": ""}])
        self.assertAsks(result)
        self.assertIn(f"({len(text)} символов)", self.reason(result))

    def test_edit_of_file_over_read_limit_is_marked(self):
        self.put("public/index.html", "<p>x</p>\n" * (common.MAX_READ // 9 + 1))
        result = self.edit("public/index.html", "<p>x</p>", "<p>y</p>")
        self.assertAsks(result)
        self.assertIn("слишком большая", self.reason(result))

    def test_duplicate_of_existing_connection_in_large_file_is_denied(self):
        # Проверка неизменности: дубль существующего подключения виден по самим old_string/new_string.
        self.put("public/index.html", CDN + "\n" + FILLER)
        self.assertDenied(self.edit("public/index.html", "<p>x</p>", CDN, replace_all=False))


class LargeCommandTextTest(GuardCase):
    """Н3: текст команды больше MAX_SCAN без подключения в первом 1 МБ прерывал проверку: копия
    страницы с CDN после большого heredoc проходила с пометкой вместо отказа."""

    def test_copy_after_large_heredoc_is_denied(self):
        Path(self.outside.name, "cdn.html").write_text(CDN + "\n")
        command = ("cat > public/notes.html <<'EOF'\n" + FILLER + "EOF\n"
                   f"cp {self.outside.name}/cdn.html public/index.html")
        result = self.bash(command)
        self.assertDenied(result)
        self.assertIn("cdn.example.com", self.reason(result))

    def test_large_heredoc_alone_stays_marked(self):
        result = self.bash("cat > public/notes.html <<'EOF'\n" + FILLER + "EOF\n")
        self.assertAsks(result)
        self.assertIn("не целиком", self.reason(result))


class SmallChangeOfLargeTextTest(GuardCase):
    """П1: несколько добавленных строк большого файла проверены целиком — это не «правка слишком
    большая (15 символов)», а обычный ответ по ним."""

    def test_small_harmless_copy_over_large_page_passes(self):
        self.put("public/index.html", FILLER)
        source = Path(self.outside.name, "big.html")
        source.write_text(FILLER + "<p>hello</p>\n")
        self.assertIsNone(self.bash(f"cp {source} public/index.html"))

    def test_small_harmless_edit_of_large_page_passes(self):
        # Проверка неизменности: правка большого файла, применённая к нему (Н2), не даёт лишней пометки.
        self.put("public/index.html", FILLER)
        self.assertIsNone(self.edit("public/index.html", "<p>x</p>", "<p>hello</p>"))

    def test_large_added_text_reason_has_its_size(self):
        source = Path(self.outside.name, "big.html")
        source.write_text(FILLER)
        result = self.bash(f"cp {source} public/index.html")
        self.assertAsks(result)
        self.assertIn(f"({len(FILLER)} символов)", self.reason(result))


class LargeCopyTest(GuardCase):
    """Т1 (в), проверка неизменности: копия большого файла идёт через introduced_in_large."""

    def test_large_copy_with_connection_in_head_is_denied(self):
        source = Path(self.outside.name, "big.html")
        source.write_text(CDN + "\n" + FILLER)
        result = self.bash(f"cp {source} public/index.html")
        self.assertDenied(result)
        self.assertIn("cdn.example.com", self.reason(result))

    def test_large_copy_over_existing_page_checks_added_lines(self):
        self.put("public/index.html", FILLER)
        source = Path(self.outside.name, "big.html")
        source.write_text(FILLER + CDN + "\n")
        self.assertDenied(self.bash(f"cp {source} public/index.html"))


if __name__ == "__main__":
    unittest.main()
