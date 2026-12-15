"""Регрессии ревью №5 PR #8, которые не выражаются пробой корпуса: запасной сторож бюджета без
SIGALRM, вложенный бюджет замены sed, построчная модель sed и причина ask при найденной записи
в настройки. Пробы команд — в test_review_corpus (круг 5)."""

import io
import json
import os
import signal
import sys
import threading
import time
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import HookTestCase, load_hook  # noqa: E402

guard = load_hook("third_party_guard")
common = sys.modules["_common"]
sed = sys.modules["_sed"]


class FallbackWatchdogTest(HookTestCase):
    """Без SIGALRM (Windows, не главный поток) бюджет держит поток-сторож: в срок он сам выводит
    ask и завершает процесс, а решение проверки, пришедшее позже, второй раз не выводится."""

    guard = guard

    def run_slow(self, in_thread, signal_module=None):
        slow = [guard.Finding("x", "", "x", False, "deny")]
        out, exits = io.StringIO(), []
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "true"}, "cwd": self.cwd}).encode()
        patches = [mock.patch.object(common, "BUDGET_SECONDS", 0.2),
                   mock.patch.object(guard, "check", side_effect=lambda *a: time.sleep(1.5) or slow),
                   mock.patch.object(os, "_exit", side_effect=exits.append),
                   mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8")),
                   mock.patch.dict(os.environ, self.environment())]
        if signal_module is not None:
            patches.append(mock.patch.object(common, "signal", signal_module))
        for patch in patches:
            patch.start()
        try:
            with redirect_stdout(out):
                started = time.monotonic()
                if in_thread:
                    worker = threading.Thread(target=guard.main)
                    worker.start()
                    worker.join(10)
                else:
                    guard.main()
                elapsed = time.monotonic() - started
                time.sleep(0.1)  # сторож, если бы он сработал позже, успел бы дописать
        finally:
            for patch in reversed(patches):
                patch.stop()
        lines = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        return lines, exits, elapsed

    def assert_watchdog_answered(self, lines, exits):
        self.assertEqual(1, len(lines), "решение выведено не один раз")
        self.assertAsks(lines[0])
        self.assertIn("не уложился", self.reason(lines[0]))
        self.assertIn("не сработал", lines[0].get("systemMessage", ""))  # пользователь узнаёт о пропуске
        self.assertEqual([0], exits)

    def test_budget_outside_main_thread_asks_in_time(self):
        lines, exits, _ = self.run_slow(in_thread=True)
        self.assert_watchdog_answered(lines, exits)

    def test_budget_without_setitimer_asks_in_time(self):
        stub = types.SimpleNamespace(SIGALRM=14, SIG_DFL=0, signal=lambda *a: None)  # нет setitimer
        lines, exits, _ = self.run_slow(in_thread=False, signal_module=stub)
        self.assert_watchdog_answered(lines, exits)


@unittest.skipUnless(hasattr(signal, "setitimer"), "вложенные бюджеты держит SIGALRM: на Windows его нет")
class NestedBudgetTest(unittest.TestCase):
    """Внутренний бюджет (замена sed) срабатывает своим исключением, а внешний после него взведён
    на остаток и срабатывает в свой срок."""

    def test_inner_budget_fires_and_outer_keeps_its_deadline(self):
        started = time.monotonic()
        with self.assertRaises(common.OverBudget) as outer:
            with common.time_budget(0.6):
                with self.assertRaises(common.SlowRegex):
                    with common.time_budget(0.1, why="inner", error=common.SlowRegex):
                        time.sleep(1)
                self.assertLess(time.monotonic() - started, 0.6)  # внутренний сработал раньше внешнего
                time.sleep(3)
        self.assertNotIsInstance(outer.exception, common.SlowRegex)
        self.assertLess(time.monotonic() - started, 2.5)  # внешний взведён на остаток, а не снят

    def test_slow_sed_model_is_stopped_by_inner_budget(self):
        line = "a" * 4000
        commands = sed.sed_commands(r"s/[a-z]*[a-z]*[a-z]*[a-z]*Z/y/")
        started = time.monotonic()
        with self.assertRaises(common.SlowRegex):
            sed.apply_sed(line + "\n", commands, False)
        self.assertLess(time.monotonic() - started, sed.SED_SECONDS + 1.5)


class SedModelTest(unittest.TestCase):
    """sed -i моделируется построчно: d, p, -n, q, a/i/c и «!» меняют, что окажется в файле."""

    TEXT = "{\n  \"model\": \"opus\",\n  \"enabledPlugins\": {\n    \"review-kit@darkezar\": true\n  }\n}\n"

    def run_sed(self, script, quiet=False):
        return sed.apply_sed(self.TEXT, sed.sed_commands(script), False, quiet)

    def test_delete_print_quit_and_text_commands(self):
        self.assertNotIn("review-kit", self.run_sed("/review-kit/d"))
        self.assertEqual("  \"model\": \"opus\",\n", self.run_sed("/model/p", quiet=True))
        self.assertEqual("{\n  \"model\": \"opus\",\n", self.run_sed("2q"))
        self.assertEqual("{\n", self.run_sed("2Q"))
        self.assertNotIn("review-kit", self.run_sed("/review-kit/c\\    \"x\": 1"))
        self.assertIn("review-kit", self.run_sed("/review-kit/!d"))
        self.assertEqual(1, self.run_sed("/review-kit/!d").count("\n"))
        self.assertTrue(self.run_sed("1i // x").startswith("// x\n{"))
        self.assertTrue(self.run_sed("$a // x").endswith("}\n// x\n"))

    def test_later_substitution_sees_earlier_one(self):
        # Литерал второй замены появляется только после первой: раньше он проверялся по исходному тексту.
        after = self.run_sed('s/"opus"/"x": 1/; s/"x": 1/"disableAllHooks": true/')
        self.assertIn('"disableAllHooks": true', after)

    def test_cost_counts_only_any_char_repeats(self):
        self.assertEqual(0, sed.any_char_repeats(sed.sed_regex("foo_([a-z]+)_([a-z]+)", True).pattern))
        self.assertEqual(0, sed.any_char_repeats(sed.sed_regex('class="[^"]*"', False).pattern))
        self.assertEqual(0, sed.any_char_repeats(sed.sed_regex(" +", True).pattern))
        self.assertEqual(4, sed.any_char_repeats(sed.sed_regex(".*.*.*.*Z", False).pattern))
        self.assertEqual(2, sed.any_char_repeats(sed.sed_regex(r"\(.*\)\(.\{2,\}\)Z", False).pattern))

    def test_ordinary_sed_on_large_files_runs_quickly(self):
        listing = "".join(f"<li>foo_{'abc' * (i % 5 + 30)}_{'def' * (i % 3 + 30)}</li>\n" for i in range(3500))
        minified = "".join(f'<div   class="c{i} row"><span  class="t">x</span></div>' for i in range(2600))
        self.assertGreater(len(minified), 140_000)
        for text, script, extended in ((listing, r"s/foo_([a-z]+)_([a-z]+)/bar_\2_\1/g", True),
                                       (minified, "s/ +/ /g", True), (minified, 's/class="[^"]*"//g', False)):
            with self.subTest(script=script):
                started = time.monotonic()
                after = sed.apply_sed(text, sed.sed_commands(script), extended)
                self.assertIsNotNone(after)
                self.assertNotEqual(text, after)
                # Обычно 0,05–0,2 с; 3 с — запас для машины под нагрузкой, а не предел модели.
                self.assertLess(time.monotonic() - started, 3)


class GuardFirstTest(HookTestCase):
    """Защита настроек и плагина проверяется первой и со своим бюджетом чтения."""

    guard = guard

    def big_sources(self):
        big = Path(self.outside.name, "big")
        big.mkdir()
        for i in range(5):
            (big / f"b{i}.js").write_text("var a = 1;\n" * 85_000)  # вместе больше бюджета чтения 4 МБ
        return big

    def test_found_disable_is_denied_even_if_copy_is_too_large(self):
        big = self.big_sources()
        decision = self.bash(f"cp {big}/*.js public/js/ && claude plugin disable review-kit")
        self.assertDenied(decision)
        self.assertIn("review-kit", self.reason(decision))

    def test_unseen_settings_denied_even_if_copy_is_too_large(self):
        """Неуверенность защиты настроек — отказ сразу, без проверки подключений (с 0.11.0)."""
        big = self.big_sources()
        decision = self.bash(f"git show HEAD:s.json > .claude/settings.json && cp {big}/*.js public/js/")
        self.assertDenied(decision)
        self.assertIn("не видит", self.reason(decision))
        self.assertIn("settings*.json", self.reason(decision))


if __name__ == "__main__":
    unittest.main()
