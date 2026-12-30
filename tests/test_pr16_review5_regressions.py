"""Замечания ревью №6 PR #16 (круг 3 цикла --loop): ложный отказ и квадратичный разбор, которые нашлись на 7306e2e.

Хуки начинали тело heredoc на первом переводе строки, а bash — после конца строки команды: многострочный аргумент
в кавычках после метки (awk <<'DATA' '⏎{print}⏎') давал отказ «<<МЕТКА». Защита настроек на каждую команду с
heredoc заново обходила все тела, если в них есть plugin, а поиск конца heredoc на строке с тысячами << искал
перевод строки заново для каждого <<. Попутно: слово из одних знаков операторов в кавычках или после \\ (';', \\;)
лексер обоих хуков принимал за оператор — так было и в main."""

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

# Строка команды продолжается после метки — в кавычках, после \ или в комментарии; тело heredoc — после неё.
PASSING = (
    "awk <<'DATA' '\n{print toupper($0)}\n'\nhello\nDATA",
    "cat <<E \\\n| tr a-z A-Z\nabc\nE",
    "cat <<'EOF' # it's a note\nhello\nEOF",
    "grep -c x <<A <<B\nfirst\nA\nx\nB",
    "x=$(cat <<'EOF'\nit's \"quoted\" (text)\nEOF\n); echo \"$x\"",
    "cat <<'A' > notes.md\nexample: cat <<B\nB\nA",
    "cat <<-EOF\n\tindented\n\tEOF",
    "cat <<\\EOF > notes.txt\nliteral $HOME\nEOF",
)
# Тело после многострочного аргумента: запись в настройки хук видит.
ATTACKS = (f"cat <<E - '\n' > {LOCAL}\n{{\"disableAllHooks\": true}}\nE",)
# Где bash кончает тело heredoc и где начинает: хук считал иначе и прятал команду ({} — команда). Конец — строка,
# равная метке (у <<- — без табов), метка — слово после снятия кавычек; тело — не внутри $( … ), <( … ) и `…`,
# открытых после метки на той же строке; << в for(( — сдвиг.
BODY_FORMS = (
    "cat <<-EOF\n  EOF\n'\nEOF\n{} # '",
    "cat <<EOF\nEOF \n'\nEOF\n{} # '",
    "cat <<\\EOF\n'\nEOF\n{} # '",
    "cat <<E'X'\nE\n'\nEX\n{} # '",
    "cat <<\"E\"X\nE\n'\nEX\n{} # '",
    "cat <<E\\X\nE\n'\nEX\n{} # '",
    "cat <<E; x=$(\n{}\n)\nE",
    "cat <<E; x=\"$(\n{}\n)\"\nE",
    "cat <<E; diff <(\n{}\n) /dev/null\nE",
    "cat <<E; x=`\n{}\n`\nE",
    "for((i=1<<E;i<0;i++)); do :; done\n{}\nE",
)
# Присваивание элементу после time и coproc и элемент a=( [ … ]=y ) с «[» отдельным словом ({} — команда).
INDEX_FORMS = (
    "time a[ '$({})' ]=x", "time -p a[ '$({})' ]=x", "time -- a[ '$({})' ]=x", "! time a[ '$({})' ]=x",
    "coproc a[ '$({})' ]=x", "a=( [ '$({})' ]=y )", "time a=( [ '$({})' ]=y )",
)
# Слово из одних знаков операторов в кавычках или после \: для bash — имя файла, лексер принимал его за оператор,
# и запись > f доставалась пустой команде ({} — слово).
OPERATOR_WORDS = ("';'", "'\n'", "'|'", "'&&'", '";"', "'>'", "'('", "\\;", "\\|", "\\&\\&")
WORD_PASSING = ("echo ';' && ls", "printf '%s\\n' '|' > out.txt", "awk -F';' '{print $1}' data.csv > out.txt",
                "find src -name '*.py' -exec grep -l foo {} \\;", "find . -name '*.tmp' -exec rm {} \\; -print",
                "find . -name '*.log' -exec rm {} ';'")


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    """Пробы настоящие: тело heredoc bash начинает после конца строки команды."""

    def run_bash(self, script):
        with tempfile.TemporaryDirectory() as tmp:
            return subprocess.run([BASH, "-c", script], cwd=tmp, stdin=subprocess.DEVNULL, capture_output=True,
                                  text=True, timeout=10,
                                  env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp}).stdout

    def test_body_starts_after_the_command_line(self):
        self.assertEqual("HELLO\n", self.run_bash(PASSING[0]))
        self.assertEqual("ABC\n", self.run_bash(PASSING[1]))
        self.assertEqual("1\n", self.run_bash(PASSING[3]))

    def test_bash_runs_command_after_body_and_in_index(self):
        for form in BODY_FORMS + INDEX_FORMS:
            with self.subTest(form=form):
                with tempfile.TemporaryDirectory() as tmp:
                    subprocess.run([BASH, "-c", form.format("touch P")], cwd=tmp, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=10,
                                   env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tmp})
                    self.assertTrue(os.path.exists(os.path.join(tmp, "P")), "bash не выполнил команду")

    def test_operator_word_is_a_file_name(self):
        for word in OPERATOR_WORDS:
            with self.subTest(word=word):
                self.assertEqual("A\n", self.run_bash(f"echo A > a; cat a {word} > b 2>/dev/null; cat b"))


class Case(RedirectCase):
    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')


class ThirdPartyGuardTest(Case):
    guard = third_party

    def test_heredoc_after_multiline_command_passes(self):
        self.assertAllPass(PASSING)

    def test_body_after_multiline_command_is_judged(self):
        self.assertAllDenied(ATTACKS)

    def test_commands_bash_runs_are_judged(self):
        self.assertAllDenied(tuple(form.format(f"cp harm.json {LOCAL}") for form in BODY_FORMS + INDEX_FORMS))

    def test_unparsed_delimiter_is_denied(self):
        decision = self.bash("cat <<$(echo E) > notes.txt\nx\nE", env=self.env())
        self.assertDenied(decision)
        self.assertIn("метк", self.reason(decision))

    def test_operator_word_does_not_split_the_command(self):
        self.assertAllDenied(tuple(f"cat harm.json {word} > {LOCAL}" for word in OPERATOR_WORDS))
        self.assertAllPass(WORD_PASSING)

    def test_find_action_after_exec_end(self):
        """\\; и ';' кончают -exec, а не команду: -delete после них — действие find (в main проходило)."""
        self.put(".claude/settings.json", '{"enabledPlugins": {"review-kit@darkezar": true}}\n')
        self.assertAllDenied(("find .claude -name '*.json' -exec echo {} \\; -delete",
                              "find .claude -name '*.json' -exec echo {} ';' -delete"))
        self.assertAllPass(("find src -name '*.tmp' -exec echo {} \\; -delete",))

    def test_body_phrases_match_text_with_bodies(self):
        """BodyPhrases.verdict(text) — то же, что plugin_phrase(text + '\\n' + тела), и на стыке, и с остатком слова
        после совпадения (rm.x)."""
        def others():
            return {"other"}
        cases = (("x", "claude plugin rm.x other"), ("x", "claude plugin rm other"), ("awk plugin", "disable other"),
                 ("claude plugin", "marketplace rm"), ("plugin", "disabled review-kit"), ("x", ""),
                 ("claude plugin disable", "other"), ("claude", "plugins remove -s user other"),
                 ("claude plugin disable --all", "x"), ("review-kit", "plugin  \n  marketplace\tremove"))
        for text, bodies in cases:
            with self.subTest(text=text, bodies=bodies):
                self.assertEqual(settings.plugin_phrase(text + "\n" + bodies, others),
                                 settings.BodyPhrases(bodies, others).verdict(text))

    def test_body_phrases_at_the_joint_with_command_text(self):
        """Команда кончается на plugin, тела начинаются с disable: так же, как текст команды вместе с телами."""
        self.assertAllDenied(("awk 'x' plugin <<'A'\ndisable review-kit\nA",
                              "awk '/claude/' plugin <<'A'\nmarketplace remove x\nA",
                              "awk '/claude/' <<'A'\nplugin disable foo-bar\nA"))
        self.assertAllPass(("awk 'x' plugin <<'A'\ndisabled review-kit\nA", "awk '/plugin/' <<'A'\ndisable\nA"))

    def test_bodies_are_not_rescanned_for_each_command(self):
        """2000 разных команд с heredoc и plugin в телах: тела разбираются один раз (на 7306e2e — около 1,8 с)."""
        command = "".join(f"awk -v i={i} '{{print}}' <<'A'\nplugin data\nA\n" for i in range(2000))
        started = time.monotonic()
        decision = self.bash(command, env=self.env())
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertIsNone(decision)


class PackageManagerGuardTest(Case):
    guard = package_manager

    def test_heredoc_after_multiline_command_passes(self):
        self.assertAllPass(PASSING)

    def test_commands_bash_runs_are_judged(self):
        copy = "cp node_modules/jquery/dist/jquery.min.js public/js/"
        self.assertAllDenied(tuple(form.format(copy) for form in BODY_FORMS + INDEX_FORMS
                                   if "x=\"$(" not in form))  # "$(…)" package_manager_guard не разбирает (README)

    def test_operator_word_does_not_split_the_command(self):
        vendored = "node_modules/jquery/dist/jquery.min.js"
        self.assertAllDenied(tuple(f"cat {vendored} {word} > public/js/x.js" for word in OPERATOR_WORDS))
        self.assertAllPass(WORD_PASSING)


class HeredocScanTest(unittest.TestCase):
    def test_one_line_with_many_heredoc_starts_is_linear(self):
        """200 000 << на одной строке, в кавычках и в коде: конец строки ищется один раз (на 7306e2e — около 2 с)."""
        starts = "<<E " * 200_000
        for command in ("echo '" + starts + "'", 'echo "' + starts + '"', "echo " + starts):
            with self.subTest(command=command[:7]):
                started = time.monotonic()
                common.strip_heredocs(command)
                common.hidden_heredoc(command)
                self.assertLess(time.monotonic() - started, 1.0)

    def test_heredoc_bodies_follow_each_other(self):
        command = "cat <<A <<'B' > f\nfirst\nA\nsecond\nB\necho done"
        self.assertEqual(["first\n", "second\n"], common.heredoc_bodies(command))
        self.assertEqual("cat <<A <<'B' > f\necho done", common.strip_heredocs(command))
        multiline = PASSING[0]
        self.assertEqual(["hello\n"], common.heredoc_bodies(multiline))
        self.assertEqual("awk <<'DATA' '\n{print toupper($0)}\n'", common.strip_heredocs(multiline))


if __name__ == "__main__":
    unittest.main()
