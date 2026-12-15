"""Регрессии ревью №6 PR #8, которые не выражаются пробой корпуса: раскрытие фигурных скобок,
оценка перебора sed (литеральное начало образца, запуск без SIGALRM), ссылка на несуществующую
группу, сохранение найденного отказа при сбое проверки, разбор printf, find, perl и строгий JSON
настроек. Пробы команд — в test_review_corpus (круг 6)."""

import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import HookTestCase, load_hook  # noqa: E402

guard = load_hook("third_party_guard")
common = sys.modules["_common"]
sed = sys.modules["_sed"]
settings = sys.modules["_settings_guard"]


class BraceExpansionTest(unittest.TestCase):
    """{a,b} и {1..3} вне кавычек раскрываются до разбора слов, как в bash (п. 3)."""

    def test_expands_like_bash(self):
        cases = {
            "mv ~/.claude/settings.json{,.bak}": "mv ~/.claude/settings.json ~/.claude/settings.json.bak",
            "cp a/{b,c{d,e}}.html x": "cp a/b.html a/cd.html a/ce.html x",
            "echo {1..3} {c..a} {10..1..4}": "echo 1 2 3 c b a 10 6 2",
            'echo "{a,b}"x{1,2}': 'echo "{a,b}"x1 "{a,b}"x2',
            "echo ${HOME}/{x,y}": "echo ${HOME}/x ${HOME}/y",
        }
        for command, expected in cases.items():
            with self.subTest(command=command):
                self.assertEqual(expected, common.expand_braces(command))

    def test_leaves_quoted_and_plain_braces(self):
        for command in ("echo '{\"a\": 1, \"b\": 2}' > x", "find . -exec rm {} +", "{ echo a; }", "X={a,b} cmd",
                        "echo \\{a,b\\}", "echo {1..100000}", "awk '{print $1, $2}' f"):
            with self.subTest(command=command):
                self.assertEqual(command, common.expand_braces(command))

    def test_parsed_words_are_expanded(self):
        words = [c.words for c in common.parse_commands("mv .claude/settings.local.json{,.off}")]
        self.assertEqual([["mv", ".claude/settings.local.json", ".claude/settings.local.json.off"]], words)


class SedCostTest(unittest.TestCase):
    """Оценка перебора: строки без литерального начала образца не считаются (п. 16); без SIGALRM
    регулярка с ненулевой оценкой не запускается (п. 10)."""

    LINE = '<div class="c">x</div>' * 20_000  # 440 КБ одной строкой

    def test_absent_literal_prefix_costs_nothing(self):
        sed.check_cost(sed.sed_regex("<script.*</script>", False), [self.LINE])
        after = sed.apply_sed(self.LINE + "\n", sed.sed_commands("s#<script.*</script>##"), False)
        self.assertEqual(self.LINE + "\n", after)

    def test_present_literal_prefix_still_counts(self):
        with self.assertRaises(common.SlowRegex):
            sed.check_cost(sed.sed_regex("<div.*.*Z", False), [self.LINE])

    def run_in_thread(self, script, text):
        """apply_sed не в главном потоке — там SIGALRM не действует, как на Windows."""
        result = {}

        def work():
            try:
                result["text"] = sed.apply_sed(text, sed.sed_commands(script), False)
            except common.SlowRegex as error:
                result["slow"] = error

        worker = threading.Thread(target=work)
        worker.start()
        worker.join(10)
        return result

    def test_without_sigalrm_costly_regex_is_not_run(self):
        self.assertIn("slow", self.run_in_thread("s/a.*b/x/", "a" * 50 + "\n"))
        self.assertEqual({"text": "b" * 50 + "\n"}, self.run_in_thread("s/a/b/g", "a" * 50 + "\n"))


class SedGroupTest(unittest.TestCase):
    """Ссылка на группу, которой нет в образце, — замена не моделируется (п. 14)."""

    def test_missing_group_is_not_modeled(self):
        self.assertIsNone(sed.apply_sed("abc\n", sed.sed_commands(r"s/a/\1/"), False))
        self.assertIsNone(sed.apply_sed("abc\n", sed.sed_commands(r"s/\(a\)/\2/"), False))
        self.assertEqual("bac\n", sed.apply_sed("abc\n", sed.sed_commands(r"s/\(a\)\(b\)/\2\1/"), False))


class VerdictKeepsDenyTest(HookTestCase):
    """Сбой проверки дальше в команде не отменяет уже найденный отказ (п. 14)."""

    guard = guard

    def test_deny_survives_failure_later_in_command(self):
        with mock.patch.object(settings.ClaudeGuard, "find", side_effect=RuntimeError("сбой")):
            decision = self.bash("claude plugin disable review-kit; find . -delete")
        self.assertDenied(decision)
        self.assertIn("review-kit", self.reason(decision))

    def test_failure_without_deny_is_denied(self):
        # С 0.11.0 (ревью №2 PR #10, В2) сбой защиты настроек без найденного — отказ, а не пропуск.
        with mock.patch.object(settings.ClaudeGuard, "find", side_effect=RuntimeError("сбой")):
            decision = self.bash("find . -delete")
        self.assertDenied(decision)
        self.assertIn("упал: RuntimeError", self.reason(decision))
        self.assertIn("действие отклонено", decision["systemMessage"])


class PrintfTest(unittest.TestCase):
    """printf: формат без подстановок или с одной %s/%b — содержимое видно, иначе — нет (п. 11)."""

    def test_visible_formats(self):
        self.assertEqual('{"a": 1}\n', settings.printf_text(["%s\\n", '{"a": 1}']))
        self.assertEqual("x\ny\n", settings.printf_text(["%s\\n", "x", "y"]))
        self.assertEqual("a\tb\n", settings.printf_text(["%b", "a\\tb\\n"]))
        self.assertEqual("100%\n", settings.printf_text(["100%%\\n"]))
        self.assertEqual("", settings.printf_text(["-v", "x", "%s", "y"]))

    def test_other_formats_are_unseen(self):
        self.assertIsNone(settings.printf_text(["%d\\n", "5"]))
        self.assertIsNone(settings.printf_text(["%s %s", "a", "b"]))


class FindExpressionTest(unittest.TestCase):
    """Выражение find вычисляется на охраняемом пути: -not, -o, -prune, -maxdepth (п. 9)."""

    START = "/p"
    SETTINGS = "/p/.claude/settings.local.json"

    def acts(self, *expression, path=SETTINGS):
        return bool(settings.FindExpression(expression).acts_on(path, self.START, "."))

    def test_filters(self):
        self.assertTrue(self.acts("-name", "*.json", "-delete"))
        self.assertFalse(self.acts("-name", "*.pyc", "-delete"))
        self.assertFalse(self.acts("-name", "*.json", "-not", "-path", "./.claude/*", "-delete"))
        self.assertTrue(self.acts("(", "-name", "*.md", "-o", "-name", "*.json", ")", "-delete"))
        self.assertFalse(self.acts("-maxdepth", "1", "-name", "*.json", "-delete"))
        self.assertFalse(self.acts("-name", "*.json", "-print"))

    def test_prune_only_without_depth(self):
        pruned = ("-path", "./.claude", "-prune", "-o", "-name", "*.json", "-exec", "rm", "{}", "+")
        self.assertFalse(self.acts(*pruned))
        # -delete включает -depth: -prune не действует, find заходит и в .claude.
        self.assertTrue(self.acts("-path", "./.claude", "-prune", "-o", "-name", "*.json", "-delete"))

    def test_unknown_primary_is_not_parsed(self):
        with self.assertRaises(ValueError):
            settings.FindExpression(["-frobnicate", "-delete"])


class PerlTest(unittest.TestCase):
    """perl -pi -e 's/…/…/' моделируется движком sed; остальное — нет (п. 18). С ревью №7 команды
    несут образец и замену в диалекте perl ($1, а не \\1), а переводит их sed_regex/sed_replacement."""

    def test_simple_substitutions(self):
        call, commands = settings.perl_inplace(["-pi", "-e", "s#/a.js#https://x.example/a.js#g; s/(b)/$1$1/",
                                                "f.html"])
        self.assertEqual(["f.html"], call.files)
        self.assertEqual([("s", "/a.js", "https://x.example/a.js", "g", ""), ("s", "(b)", "$1$1", "", "")],
                         commands)
        self.assertEqual("https://x.example/a.js bb\n",
                         sed.apply_sed("/a.js b\n", commands, call.extended, records=call.records))

    def test_unmodeled_perl(self):
        for args in (["-0777", "-pi", "-e", "s/a/b/", "f"], ["-pi", "-e", "s/a/b/e", "f"],
                     ["-pi", "-e", "s/a/$x/", "f"], ["-ni", "-e", "print", "f"], ["-pi", "-e", "s{a}{b}", "f"]):
            with self.subTest(args=args):
                self.assertIsNone(settings.perl_inplace(args))


class SettingsParseTest(unittest.TestCase):
    """Настройки разбираются строго (п. 13); у review-kit всё, кроме true, — выключение (п. 8)."""

    def test_strict_json(self):
        self.assertIsNone(settings.parse_json('﻿{"a": 1}'))
        self.assertIsNone(settings.parse_json('{"a": NaN}'))
        self.assertIsNone(settings.parse_json('{"a": -Infinity}'))
        self.assertEqual({"a": 1}, settings.parse_json('{"a": 1}'))

    def test_any_value_but_true_disables(self):
        for value in ("false", "0", "null", '"true"', "[]", "{}"):
            with self.subTest(value=value):
                marks, _ = settings.disabling_settings('{"enabledPlugins": {"review-kit@x": ' + value + "}}")
                self.assertTrue(marks)
        marks, understood = settings.disabling_settings('{"enabledPlugins": {"review-kit@x": true}}')
        self.assertFalse(marks)
        self.assertTrue(understood)


class PluginAreaTest(unittest.TestCase):
    """В маркетплейсе с review-kit защищены его плагин и marketplace.json; другие плагины — ask (п. 1)."""

    def test_other_plugin_of_marketplace_asks(self):
        with mock.patch.object(settings, "has_review_kit", return_value=True):
            directory = "/h/.claude/plugins"
            market = directory + "/marketplaces/darkezar"
            area = settings.plugin_area
            self.assertEqual("plugin-other", area(market + "/plugins/debug-kit/x.md", {directory}))
            self.assertEqual("plugin-other", area(market + "/README.md", {directory}))
            self.assertEqual("plugin", area(market + "/plugins/review-kit/hooks/x.py", {directory}))
            self.assertEqual("plugin", area(market + "/.claude-plugin/marketplace.json", {directory}))
            self.assertEqual("plugin", area(market + "/plugins", {directory}))
            self.assertEqual("plugin", area(market, {directory}))


if __name__ == "__main__":
    unittest.main()
