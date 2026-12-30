"""Замечания ревью №7 PR #16 (новый цикл --loop, круг 1): что нашлось на 6d255e7.

Метка OPERATOR_MARK меняла слово, где знаки операторов в кавычках — только часть (';'x), а $ в метке heredoc в
кавычках (<<"PRICE$") давал отказ. heredoc во вложенных $( … ) и стык текста команды с телами при длинном списке
опций разбирались квадратично. Пустую метку <<'' хук не узнавал, а в теле heredoc без кавычек у метки не склеивал
строки по \\ с переводом строки, как bash, и искал конец не там."""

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
settings = load_hook("_settings_guard")

BASH = shutil.which("bash")
LOCAL = ".claude/settings.local.json"
PASSING = (
    "printf '%s' '{}' > './;x'; cp ';'x " + LOCAL,
    "printf '%s' '{}' > 'x;'; cp x';' " + LOCAL,
    "cat <<\"PRICE$\" > notes.txt\nhello\nPRICE$",
    "cat <<'' > notes.txt\nhello\n\necho done",
    "cat <<EOF > notes.txt\none \\\nEOF\ntwo\nEOF",
    "cat <<E > notes.txt\nE)\ncp harm.json " + LOCAL + "\nE",  # E) кончает тело только внутри $( … )
)
# Склейка строк в теле heredoc без кавычек у метки: bash кончает тело не там, где строка равна метке ({} — команда).
JOINED = (
    "cat <<EOF\nx\\\nEOF\n'\nEOF\n{} # '",
    "cat <<EOF\nEO\\\nF\n{}\nEOF",
    "cat <<EX\nE\\\nX\n{}\nEX",
)
# Ревью безопасности того же круга ({} — команда, которую bash выполняет): heredoc в $( … ), закрытой на той же
# строке, на 6d255e7 подхватывала следующая $( (регрессия; с ревью №8 — отказ: тело bash читает после внешней
# строки); E) внутри $( … ) кончает тело;
# $(( … ), закрытая одной скобкой, — подстановка с подоболочкой; слово из кусков-операторов (''\;); ; в ${…}.
SECURITY_FORMS = (
    "echo $(:<<E)\nE\nx=$(\n{}\nE\n)",
    "echo $(:<<E)\nE\ndiff <(\n{}\nE\n) /dev/null",
    "x=$(cat <<E)\nbody\nE\ny=$(\n{}\nE\n)",
    "x=$(cat <<E\nbody\nE)\n{}\nE",
    "cat <<E; x=$((echo a)\n{}\n)\nE",
)
OPERATOR_PIECES = ("''\\;", '""\\;', "''\\|")
# Слова комментария лексер считал словами команды: у cp и mv цель — последний операнд, и копия уходила «в каталог
# #». Было и в main; второе прочтение — без комментариев — теперь при любом комментарии ({} — команда записи).
COMMENTED = ("{} #", "{} # restore", "{} #note", "{} #\necho x")
# case внутри $( … ) рядом с heredoc: «)» шаблона проход принимал за конец подстановки и прятал команду в тело.
CASE_FORMS = ("cat <<E; x=$(case a in a)\n{}\n;; esac)\nE", ": <<E; : $(case a in a)\n{};; esac)\nE")


def run_bash(script):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "a").write_text("A\n")
        return subprocess.run([BASH, "-c", script], cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=10,
                              env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    def test_heredoc_bodies_like_bash(self):
        self.assertEqual("hello\n", run_bash("cat <<\"PRICE$\"\nhello\nPRICE$"))
        self.assertEqual("hello\n", run_bash("cat <<''\nhello\n\necho done > /dev/null"))
        self.assertEqual("one EOF\ntwo\n", run_bash("cat <<EOF\none \\\nEOF\ntwo\nEOF"))
        self.assertEqual("E)\ntouch P\n", run_bash("cat <<E\nE)\ntouch P\nE"))
        for form in JOINED + SECURITY_FORMS + CASE_FORMS:
            with self.subTest(form=form):
                result = run_bash(form.format("touch P") + "\ntest -f P && echo CREATED")
                self.assertIn("CREATED", result, "bash не выполнил команду")
        self.assertEqual("A\n", run_bash("cp a P # restore\ncat P"))
        for word in OPERATOR_PIECES:
            with self.subTest(word=word):
                self.assertEqual("A\nB\n", run_bash(f"printf 'B\\n' > {word}; cat a {word} > b; cat b"))
        script = "mkdir d; touch d/x.json; find d -name '*.json' -exec true {} ${x:-;} -delete; ls d"
        self.assertEqual("", run_bash(script), "-delete после ${x:-;} не выполнился")

    def test_operator_word_is_a_file_name(self):
        """cat читает и второй файл — с именем из знаков операторов (в ревью №6 тест этого не проверял)."""
        for word in ("';'", "'\n'", "'|'", "'&&'", '";"', "'>'", "'('", "\\;", "\\|", "\\&\\&"):
            with self.subTest(word=word):
                self.assertEqual("A\nB\n", run_bash(f"printf 'B\\n' > {word}; cat a {word} > b; cat b"))


class ThirdPartyGuardTest(RedirectCase):
    guard = third_party

    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_joined_body_lines_are_judged(self):
        self.assertAllDenied(tuple(form.format(f"cp harm.json {LOCAL}") for form in JOINED))
        self.assertAllDenied((f"cat <<'' > {LOCAL}\n{{\"disableAllHooks\": true}}\n\necho done",))

    def test_security_forms_are_denied(self):
        self.assertAllDenied(tuple(form.format(f"cp harm.json {LOCAL}") for form in SECURITY_FORMS + CASE_FORMS))
        self.assertAllDenied(tuple(f"cat harm.json {word} > {LOCAL}" for word in OPERATOR_PIECES))

    def test_comment_after_write_is_not_an_operand(self):
        self.assertAllDenied(tuple(form.format(f"{verb} harm.json {LOCAL}") for form in COMMENTED
                                   for verb in ("cp", "mv", "cp -f")))
        self.assertAllPass(("cp notes.md docs/ # backup", "ls # list", "git status # check\necho done"))

    def test_find_action_after_hidden_exec_end(self):
        """; из подстановки ($';', ${x:-;}) кончает -exec у bash, и -delete за ним выполняется (было и в main)."""
        self.put(".claude/settings.json", '{"enabledPlugins": {"review-kit@darkezar": true}}\n')
        self.assertAllDenied(("find .claude -name '*.json' -exec echo {} $';' -delete",
                              "find .claude -name '*.json' -exec echo {} ${x:-;} -delete"))
        self.assertAllPass(("find src -name '*.py' -exec grep -l foo {} \\;", "echo ${x:-default} ${#x} ${x//a/b}",
                            "x=$(cat <<'EOF'\nit's\nEOF\n); echo \"$x\"", "echo $((1 + 2)); x=$(( (3) * 2 ))"))


class PackageManagerGuardTest(RedirectCase):
    guard = package_manager

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_joined_body_lines_are_judged(self):
        copy = "cp node_modules/jquery/dist/jquery.min.js public/js/"
        self.assertAllDenied(tuple(form.format(copy) for form in JOINED + SECURITY_FORMS + CASE_FORMS))


class ScanTest(unittest.TestCase):
    def test_operator_word_keeps_the_word(self):
        self.assertEqual([["cp", ";x", "b"]], [c.words for c in common.BashText("cp ';'x b").commands])
        marked = [c.words for c in common.BashText("cat a ';'").commands]
        self.assertEqual([["cat", "a", common.OPERATOR_MARK + ";"]], marked)

    def test_bodies(self):
        self.assertEqual(["hello\n"], common.heredoc_bodies("cat <<\"PRICE$\"\nhello\nPRICE$"))
        self.assertEqual(["hello\n"], common.heredoc_bodies("cat <<''\nhello\n\necho done"))
        self.assertEqual(["one\\\nEOF\ntwo\n"], common.heredoc_bodies("cat <<EOF\none\\\nEOF\ntwo\nEOF"))
        self.assertEqual(["one\\\nEOF\ntwo\n"], common.heredoc_bodies("cat <<-EOF\none\\\nEOF\ntwo\n\tEOF"))
        self.assertEqual(["x\\\\\n"], common.heredoc_bodies("cat <<EOF\nx\\\\\nEOF"))  # \\\\ — не склейка

    def test_body_phrases_skip_state_at_the_joint(self):
        """-s в конце текста команды пропускает первое слово тел, как в plugin_phrase(текст + '\\n' + тела)."""
        def others():
            return {"other"}
        for text, bodies in (("claude plugin disable -s", "user other"), ("claude plugin disable", "-s user other")):
            with self.subTest(text=text):
                self.assertEqual(settings.plugin_phrase(text + "\n" + bodies, others),
                                 settings.BodyPhrases(bodies, others).verdict(text))

    def test_nested_substitutions_are_linear(self):
        """16 000 вложенных : <<E; : "$( — перевод строки смотрит только свою глубину (на 6d255e7 — около 4 с)."""
        command = ': <<E; : "$(\n' * 16_000 + ')"\n' * 16_000 + 'E\n'
        started = time.monotonic()
        common.heredoc_bodies(command)
        self.assertLess(time.monotonic() - started, 1.0)

    def test_joints_with_long_options_are_linear(self):
        """2000 команд кончаются на claude plugin, тела — disable и 4000 опций: слова тел обходятся один раз
        (на 6d255e7 — около 1,3 с)."""
        def others():
            return {"other"}
        phrases = settings.BodyPhrases("disable " + " ".join("-x" for _ in range(4000)) + " other", others)
        started = time.monotonic()
        verdicts = {phrases.verdict(f"awk -v i={i} x claude plugin") for i in range(2000)}
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertEqual({settings.plugin_phrase("x claude plugin\ndisable -x other", others)}, verdicts)


if __name__ == "__main__":
    unittest.main()
