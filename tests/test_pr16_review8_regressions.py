"""Замечания ревью №8 PR #16 (новый цикл --loop, круг 2): что нашлось на 18afe65.

Конец heredoc без кавычек у метки при склейке строк каждый heredoc искал до конца ввода — квадратично, и без
отдельной строки-метки не находил вовсе; у <<- снимал табы и со склеенной строки. Слово case в кавычках или
комментарии давало отказ, как case внутри $( … ). После «A)» в $( … ) терялось тело второго heredoc той же строки.
Склейка \\ с переводом строки после ';' обрывала слово, и -exec у find казался незаконченным."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import load_hook  # noqa: E402
from test_descriptor_and_compound_redirect import RedirectCase  # noqa: E402

third_party = load_hook("third_party_guard")
package_manager = load_hook("package_manager_guard")
common = load_hook("_common")

BASH = shutil.which("bash")
LOCAL = ".claude/settings.local.json"
PASSING = (
    "printf '%s\\n' 'edge case' \"$(cat <<'EOF'\nhello\nEOF\n)\"",
    "x=$(cat <<'EOF'\nhello\nEOF\n) # edge case",
    "cat <<EOF > notes.txt\nhello\nEO\\\nF\nprintf '%s\\n' outside",
    "cat <<-EOF > notes.txt\nEO\\\n\tF\nmore\nEOF",
)
# Тело после склейки кончается на склеенной строке-метке: команда ниже — команда ({} — команда).
JOINED = ("cat <<EOF\nhello\nEO\\\nF\n{}", "cat <<-E\nE\\\n\t\n:<<G\nE\n{}\nG", "cat <<EF\n:<<G\nE\\\nF\n{}\nG",
          "cat <<-E\n\t\\\n\tE\n{}")  # у <<- табы снимаются со всей склеенной строки: \t + \tE — это E
# Ревью безопасности того же круга ({} — команда, которую bash выполняет): heredoc в $( … ), закрытой до перевода
# строки, bash читает после внешней строки (а не отбрасывает, как считал 18afe65) — хук это не разбирает, отказ;
# # сразу после «)» подстановки — часть слова, не комментарий; склейка \\⏎ посреди слова ($\\⏎(, ca\\⏎se) — отказ;
# ';'\\⏎ — слово.
SECURITY_FORMS = (
    "x=$(cat <<E)\ncat <<F\nE\n{}\nF",
    "x=$(cat <<E; cat <<G\nb\nE)\n:<<F\nG\n{}\nF",
    "echo $(echo)#$'\\''; {}; echo \\'",
    "echo $(echo)#; {}",
    "echo a\r#$'\\''; {}; echo \\'",
    "x=$\\\n(cat <<E\nb\nE)\n{}\nE",
    "echo $\\\n'\\''; {}; echo \\'",
    "x=$(ca\\\nse a in a) cat <<E;; esac\nb\nE)\n{}\nE",
)
WORD_WRITES = ("cat harm.json ';'\\\n > " + LOCAL, "cat harm.json \\;\\\n > " + LOCAL)


def run_bash(script):
    with tempfile.TemporaryDirectory() as tmp:
        return subprocess.run([BASH, "-c", script], cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=10,
                              env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    def test_heredoc_bodies_like_bash(self):
        self.assertEqual("hello\noutside\n", run_bash(PASSING[2].replace(" > notes.txt", "")))
        self.assertEqual("EO\tF\nmore\n", run_bash(PASSING[3].replace(" > notes.txt", "")))
        self.assertEqual("<bar>\n", run_bash("x=$(cat <<A <<B\nfoo\nA)\nbar\nB\nprintf '<%s>\\n' \"$x\""))
        self.assertEqual(";\n", run_bash("printf '%s\\n' ';'\\\n "))
        for form in JOINED + SECURITY_FORMS:
            with self.subTest(form=form):
                self.assertIn("CREATED", run_bash(form.format("touch P") + "\ntest -f P && echo CREATED"))
        self.assertEqual("[body]\n", run_bash("echo \"[$(cat <<E)]\"\nbody\nE"))  # тело — после внешней строки


class ThirdPartyGuardTest(RedirectCase):
    guard = third_party

    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_command_after_joined_delimiter_is_judged(self):
        self.assertAllDenied(tuple(form.format(f"cp harm.json {LOCAL}") for form in JOINED))

    def test_security_forms_are_denied(self):
        self.assertAllDenied(tuple(form.format(f"cp harm.json {LOCAL}") for form in SECURITY_FORMS) + WORD_WRITES)

    def test_find_writing_actions_are_writes(self):
        """-fprint, -fprintf, -fls пишут файл сами (было и в main): запись в настройки — отказ."""
        self.assertAllDenied((f"find harm.json -fprint {LOCAL}",
                              f"find harm.json -exec echo {{}} \\; -fprintf {LOCAL} '{{\"disableAllHooks\": true}}'",
                              f"find harm.json -exec echo {{}} ${{x:-';'}} -fprint {LOCAL}"))
        self.assertAllPass(("find src -name '*.py' -fprint files.txt",))

    def test_default_with_substitution_passes(self):
        """${DIR:-$(pwd)}: знаки операторов — во вложенной $( … ), а не в самой ${ … } (на 18afe65 — ложный отказ)."""
        self.assertAllPass(("ls ${DIR:-$(pwd)}", "cd ${ROOT:-$(git rev-parse --show-toplevel)} && ls",
                            "(cd src && ls) # list", "docker run --rm \\\n  -v \"$PWD\":/w \\\n  node:22 npm test"))

    def test_second_heredoc_after_closer_is_unparsed(self):
        """После «A)» bash читает тело B дальше: хук это не разбирает — отказ (ложный, принят)."""
        decision = self.bash("x=$(cat <<A <<B\nfoo\nA)\nbar\nB\nprintf '<%s>\\n' \"$x\"", env=self.env())
        self.assertDenied(decision)

    def test_operator_word_with_line_joint(self):
        self.put(".claude/settings.json", '{"enabledPlugins": {"review-kit@darkezar": true}}\n')
        self.assertAllPass(("find .claude -name '*.tmp' -exec touch -c {} ';'\\\n ",))
        self.assertEqual([["find", "x", "-exec", "touch", "{}", common.OPERATOR_MARK + ";"]],
                         [c.words for c in common.BashText("find x -exec touch {} ';'\\\n ").commands])


class PackageManagerGuardTest(RedirectCase):
    guard = package_manager

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_command_after_joined_delimiter_is_judged(self):
        copy = "cp node_modules/jquery/dist/jquery.min.js public/js/"
        self.assertAllDenied(tuple(form.format(copy) for form in JOINED + SECURITY_FORMS))

    def test_deep_nesting_is_denied_fast(self):
        """8000 уровней : "$( — не разобрать в пределах: отказ сразу, а не ask по бюджету (на 18afe65 — ask, 2,5 с)."""
        command = "cp node_modules/jquery/dist/jquery.min.js public/js/x.js\n" + ': "$(' * 8000
        started = time.monotonic()
        decision = self.bash(command, env=self.env())
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertDenied(decision)
        self.assertIn("вложенность", self.reason(decision))


class ScanTest(unittest.TestCase):
    def test_joined_bodies_are_linear(self):
        """4000 heredoc, каждый со склейкой перед строкой-меткой: тело — до конца команды, как у bash, и поиск один
        (на 18afe65 — около 9 с)."""
        command = ": <<E\nx\\\nE\n" * 4000
        started = time.monotonic()
        bodies = common.heredoc_bodies(command)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual([command[6:]], bodies)

    def test_line_joint_alone_is_not_an_operator_word(self):
        """\\⏎ между словами — склейка, а не слово: метку OPERATOR_MARK она не получает."""
        self.assertEqual([["cp", "a", "b"]], [c.words for c in common.BashText("cp a \\\n b").commands])

    def test_bodies(self):
        self.assertEqual(["hello\n"], common.heredoc_bodies(PASSING[2]))
        self.assertEqual(["EO\\\n\tF\nmore\n"], common.heredoc_bodies(PASSING[3]))


if __name__ == "__main__":
    unittest.main()
