"""Регрессии ревью №1 PR #10 (0.11.0, хуки без окна подтверждения): пропуск с пометкой остался только
для неуверенности в содержимом страниц и подключений, а неуверенность защиты настроек и плагина —
отказ; слишком большая команда — отказ; большой текст проверяется по первым MAX_SCAN символам;
сбой хука предупреждает пользователя (systemMessage); причина ask написана как «уже выполнено»."""

import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import HOOKS_DIR, HookTestCase, hook_commands, load_hook, verdict  # noqa: E402

guard = load_hook("third_party_guard")
pm_guard = load_hook("package_manager_guard")
common = sys.modules["_common"]

GIT = shutil.which("git")
CDN = '<script src="https://cdn.example.com/x.js"></script>'
RK_ON = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": true}}\n'
RK_OFF = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": false}}\n'
PREFIX = "Действие выполнено без проверки хука: "
# Наполнитель длиннее MAX_COMMAND (256 КБ) в самой команде, а не в теле heredoc.
FILLER = "echo '" + "x" * 270_000 + "' > /dev/null && "


class GuardCase(HookTestCase):
    guard = guard

    def assertNoWarning(self, result):
        self.assertNotIn("systemMessage", result)

    def assertWarned(self, result, hook_name):
        self.assertIn("systemMessage", result, "пользователь не узнал, что хук не сработал")
        self.assertIn(f"review-kit: хук {hook_name} не сработал", result["systemMessage"])
        self.assertIn("действие выполнено без проверки", result["systemMessage"])
        self.assertNotIn("permissionDecision", result["hookSpecificOutput"], "сбой открыл окно подтверждения")


class TooLargeCommandTest(GuardCase):
    """S1: Bash больше MAX_COMMAND раньше отвечал ask до защиты настроек, то есть с 0.11.0 проходил:
    хвостом после 270 тыс. символов выключались хуки, правился файл исключений, подключался CDN."""

    def test_tail_after_huge_filler_is_denied(self):
        self.put(".claude/settings.json", RK_ON)
        for tail in ("echo '{\"disableAllHooks\": true}' > .claude/settings.json",
                     "echo '{\"allow_hosts\": [\"cdn.example.com\"]}' > .claude/third-party-guard.json",
                     f"echo '{CDN}' > public/index.html"):
            with self.subTest(tail=tail):
                result = self.bash(FILLER + tail)
                self.assertDenied(result)
                self.assertIn("слишком большая", self.reason(result))
                self.assertIn("Write/Edit", self.reason(result))

    def test_large_heredoc_body_is_not_the_command_size(self):
        # Тела heredoc в предел команды не входят: большой текст страницы через heredoc — не отказ.
        result = self.bash("cat > public/notes.html <<'EOF'\n" + "<p>x</p>\n" * 40_000 + "EOF\n")
        self.assertIsNone(result)


class SettingsGuardDeniesWhenUnsureTest(GuardCase):
    """S2: неуверенность защиты настроек и плагина — отказ, а не пропуск с пометкой: правку .claude и
    ~/.claude ревью не видит."""

    def test_env_path_in_settings_is_denied(self):
        content = '{"env": {"PATH": "/tmp/x"}, "enabledPlugins": {"review-kit@darkezar": true}}'
        result = self.write(".claude/settings.json", content)
        self.assertDenied(result)
        self.assertIn("PATH", self.reason(result))
        self.assertIn("скажи пользователю", self.reason(result))

    def test_unseen_settings_written_through_tmp_is_denied(self):
        self.put(".claude/settings.json", RK_ON)
        result = self.bash("jq '.model=\"x\"' .claude/settings.json > /tmp/s && mv /tmp/s .claude/settings.json")
        self.assertDenied(result)
        self.assertIn("не видит", self.reason(result))
        self.assertIn("Write или Edit", self.reason(result))

    def test_unclear_disable_all_hooks_is_denied(self):
        result = self.write(".claude/settings.json", '{"disableAllHooks": 1}')
        self.assertDenied(result)
        self.assertIn("не понял", self.reason(result))

    def test_unmodeled_command_on_settings_is_denied(self):
        self.put(".claude/settings.json", RK_ON)
        result = self.bash("yq -i '.model = \"x\"' .claude/settings.json")
        self.assertDenied(result)
        self.assertIn("не разбирает", self.reason(result))

    def test_plugin_text_without_name_is_denied_with_rephrase_hint(self):
        result = self.bash("firejail claude plugin disable --all")
        self.assertDenied(result)
        self.assertIn("перефразируй", self.reason(result))

    def test_allowed_scenarios_still_pass(self):
        self.put(".claude/settings.json", RK_ON)
        for command in ("cat .claude/settings.json", "jq . .claude/settings.json",
                        "git commit -m 'docs: claude plugin remove foo'",
                        "grep -n disableAllHooks .claude/settings.json"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.assertIsNone(self.write("README.md", "Выключить: claude plugin disable review-kit@darkezar\n"))
        self.assertIsNone(self.write(".claude/settings.json",
                                     '{"model": "sonnet", "enabledPlugins": {"review-kit@darkezar": true}}'))

    def test_limits_inside_settings_guard_are_denied(self):
        for error in (common.TooLarge(5_000_000), common.OverBudget(), common.TooComplex("раскрытие скобок")):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(guard, "guard_claude", side_effect=error):
                result = self.bash("true")
                self.assertDenied(result)
                self.assertIn("не успел или не смог проверить", self.reason(result))

    def test_watchdog_inside_settings_guard_denies(self):
        """Без SIGALRM бюджет держит поток-сторож: пока идёт защита настроек, он отвечает отказом."""
        out, exits = io.StringIO(), []
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "true"}, "cwd": self.cwd}).encode()
        patches = [mock.patch.object(common, "BUDGET_SECONDS", 0.2),
                   mock.patch.object(guard, "guard_claude", side_effect=lambda *a: time.sleep(1.5)),
                   mock.patch.object(os, "_exit", side_effect=exits.append),
                   mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")),
                   mock.patch.dict(os.environ, self.environment())]
        for patch in patches:
            patch.start()
        try:
            with redirect_stdout(out):
                worker = threading.Thread(target=guard.main)
                worker.start()
                worker.join(10)
                time.sleep(0.1)
        finally:
            for patch in reversed(patches):
                patch.stop()
        lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(1, len(lines))
        self.assertDenied(lines[0])
        self.assertIn("не уложился", self.reason(lines[0]))
        self.assertEqual([0], exits)


@unittest.skipUnless(GIT, "нет git в PATH")
class GitRevertOfSettingsTest(GuardCase):
    """S2: git, который откатит настройки к версии, где review-kit выключен, — отказ."""

    def git(self, *argv):
        env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *argv], cwd=self.cwd,
                       env=env, check=True, capture_output=True)

    def test_reset_hard_to_disabled_settings_is_denied(self):
        self.git("init", "-q", "-b", "main")
        self.put(".claude/settings.json", RK_OFF)
        self.git("add", "-A")
        self.git("commit", "-qm", "off")
        self.put(".claude/settings.json", RK_ON)
        result = self.bash("git reset --hard", env={"CLAUDE_CONFIG_DIR": ""})
        self.assertDenied(result)
        self.assertIn("откатит", self.reason(result))
        self.assertIsNone(self.bash("git status", env={"CLAUDE_CONFIG_DIR": ""}))


class LargeTextHeadTest(GuardCase):
    """S3: текст больше MAX_SCAN раньше не проверялся вовсе (ask, то есть пропуск): подключение в
    первой строке большой страницы проходило."""

    def big_page(self, first):
        return first + "\n" + "<p>x</p>\n" * (guard.MAX_SCAN // 9 + 1)

    def test_write_with_cdn_in_first_line_is_denied(self):
        result = self.write("public/index.html", self.big_page(CDN))
        self.assertDenied(result)
        self.assertIn("cdn.example.com", self.reason(result))

    def test_heredoc_with_cdn_in_first_line_is_denied(self):
        result = self.bash("cat > public/index.html <<'EOF'\n" + self.big_page(CDN) + "EOF\n")
        self.assertDenied(result)

    def test_edit_of_large_file_adding_cdn_is_denied(self):
        self.put("public/index.html", self.big_page("<p>start</p>"))
        result = self.edit("public/index.html", "<p>start</p>", CDN)
        self.assertDenied(result)

    def test_large_text_without_connection_stays_marked(self):
        result = self.write("public/index.html", self.big_page("<p>start</p>"))
        self.assertAsks(result)
        self.assertIn("слишком большая", self.reason(result))
        self.assertNoWarning(result)

    def test_commented_connection_in_head_is_not_denied(self):
        result = self.write("public/index.html", self.big_page("<!-- " + CDN + " -->"))
        self.assertAsks(result)


class FailureWarningTest(GuardCase):
    """S4: сбой хука, битый вход, таймаут и _fallback — systemMessage пользователю; обычный ask по
    содержимому и отказ его не дают. B1: причина ask начинается с «Действие выполнено без проверки»."""

    def test_crash_warns_user(self):
        for module, target in ((guard, "check"), (pm_guard, "check")):
            with self.subTest(hook=module.HOOK_NAME), \
                    mock.patch.object(module, target, side_effect=RuntimeError("boom")):
                self.guard = module
                result = self.bash("true")
                self.assertWarned(result, module.HOOK_NAME)
                self.assertIn("упал: RuntimeError", result["systemMessage"])
                self.assertTrue(self.reason(result).startswith(PREFIX))

    def test_unreadable_input_warns_user(self):
        for command in hook_commands():
            with self.subTest(command=command):
                result = self.run_command(command, None, raw=b"{not json")
                self.assertIn("systemMessage", result)
                self.assertIn("вход не разобран", result["systemMessage"])
                self.assertNotIn("permissionDecision", result["hookSpecificOutput"])

    def test_time_budget_warns_user(self):
        with mock.patch.object(common, "BUDGET_SECONDS", 0.3), \
                mock.patch.object(guard, "check", side_effect=lambda *args: time.sleep(5)):
            result = self.bash("true")
        self.assertWarned(result, "third_party_guard")
        self.assertIn("не уложился", result["systemMessage"])

    def test_missing_shared_modules_warn_user(self):
        lonely = Path(self.outside.name, "hooks")
        lonely.mkdir()
        payload = {"tool_name": "Bash", "tool_input": {"command": "true"}, "cwd": self.cwd}
        for name in ("third_party_guard", "package_manager_guard"):
            with self.subTest(hook=name):
                shutil.copy(HOOKS_DIR / f"{name}.py", lonely)
                result = self.run_command(f'python3 "{lonely}/{name}.py"', payload)
                self.assertWarned(result, name)
                self.assertIn("ModuleNotFoundError", result["systemMessage"])
                self.assertTrue(self.reason(result).startswith(PREFIX))

    def test_content_ask_has_prefix_and_no_warning(self):
        result = self.bash("cp $(ls) public/x.html")
        self.assertAsks(result)
        self.assertNoWarning(result)
        reason = self.reason(result)
        self.assertTrue(reason.startswith(PREFIX), reason[:80])
        self.assertIn("убери его через Edit", reason)
        self.assertIn("Write или Edit", reason)

    def test_deny_has_no_warning(self):
        result = self.write("public/index.html", CDN)
        self.assertDenied(result)
        self.assertNoWarning(result)

    def test_output_stays_ascii(self):
        out = io.StringIO()
        with redirect_stdout(out):
            common.emit("ask", "причина", common.failure_warning("x", "упал: E"))
        self.assertTrue(out.getvalue().isascii())
        parsed = json.loads(out.getvalue())
        self.assertEqual(PREFIX + "причина", parsed["hookSpecificOutput"]["additionalContext"])
        self.assertEqual("review-kit: хук x не сработал (упал: E), действие выполнено без проверки",
                         parsed["systemMessage"])


class VerdictRejectsPromptTest(unittest.TestCase):
    """B2: проверка тестов не принимает старый permissionDecision "ask" — он открывает окно."""

    def test_permission_ask_fails(self):
        with self.assertRaises(AssertionError):
            verdict({"hookEventName": "PreToolUse", "permissionDecision": "ask", "permissionDecisionReason": "x"})

    def test_hook_output_never_asks_for_permission(self):
        output = common.hook_output("ask", "x", "w")["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", output)
        self.assertEqual(("ask", PREFIX + "x"), verdict(output))


if __name__ == "__main__":
    unittest.main()
