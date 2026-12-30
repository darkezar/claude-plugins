"""Замечания ревью №4 PR #16 (круг 2 цикла --loop): обходы и ложные отказы, которые нашлись на 71fca71.

Хуки пропускали присваивание элементу с индексом, разбитым пробелами (a[1 + $1]=x), считали телом heredoc строки
после <<МЕТКА в кавычках, комментарии, после \\, в арифметике и после <<< (bash их выполняет), а $'…\\'…' лексер
закрывал на \\'. Защита настроек судила слова одной команды с heredoc вместе со словами другой, package_manager_guard
относил вывод >&2 внутри составной команды и bash -c '…' к её файлу."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import load_hook  # noqa: E402
from test_descriptor_and_compound_redirect import RedirectCase  # noqa: E402

third_party = load_hook("third_party_guard")
package_manager = load_hook("package_manager_guard")

BASH = shutil.which("bash")
LOCAL = ".claude/settings.local.json"
VENDORED = "node_modules/jquery/dist/jquery.min.js"
HARMFUL = f"cp harm.json {LOCAL}"
COPY = f"cp {VENDORED} public/js/"

# Индекс присваивания, разбитый пробелами: bash вычисляет его арифметически ({} — команда внутри $(…)).
INDEX_FORMS = (
    "set -- 'b[$({})]'\na[1 + $1]=x",
    "set -- 'b[$({})]'\na[ $1 ]=x",
    "a[1 + '$({}; printf 2)']=x",
    "a[ '$({})' ]=x",
    "x=1 a[ '$({})' ]=x",
    "for i in 1; do a[ '$({})' ]+=x; done",
)
# <<МЕТКА, которое bash не считает heredoc: следующие строки он выполняет ({} — команда).
HEREDOC_FORMS = (
    "git log -1 # see <<EOF\n{}\nEOF",
    "echo ok # <<'E' \\\n{}\nE",
    "echo '<<E'\n{}\nE",
    'echo "<<E"\n{}\nE',
    "echo \\<<E\n{}\nE",
    "echo $((1<<E))\n{}\nE",
    'echo "$(echo "<<E")"\n{}\nE',
    "echo ${{x/<<E/}}\n{}\nE",
)
# Склейка строки после <<МЕТКА: bash продолжает команду, а хук принимал следующую строку за тело ({} — файл).
CONTINUED = ("cat <<E \\\n> {}\n{{\"disableAllHooks\": true}}\nE",)
# Остальные формы, где bash выполняет команду ({}), а хук её не видел.
OTHER_FORMS = (
    "echo $'\\''; {}; echo \\'",
    "echo $'a\\'b'\n{}\n'",
    "cat <<<E\n{}\nE",
)
PASSING = (
    "gh pr create --draft --title t --body \"$(cat <<'EOF'\nit's (done) \"ok\" <<x\nEOF\n)\"",
    "git commit -m \"$(cat <<'EOF'\nfix: it's done\nEOF\n)\"", "cat <<'EOF' > notes.md\n# Title <<x\nEOF",
    "python3 - <<'PY'\nprint('a <<b')\nPY", "git commit -m $'it\\'s fixed'", "echo $((1<<2)); x=$(( 3 << 1 ))",
    "cat <<EOF | grep -c x\nx $(date)\nEOF", "x=\"$(cat <<EOF\n$HOME\nEOF\n)\"; echo \"$x\"",
    "echo 'see <<EOF in docs'", "a[1]=x; a[2]+=y; echo ${a[1]}", "cat <<< ready",
)
# Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): <<МЕТКА в кавычках или арифметике
# и строка-метка ниже.
ACCEPTED = ("echo '<<EOF'\nls\nEOF", "echo $((1<<E))\nls\nE")


def run_bash(script, cwd):
    """Настоящий bash во временном каталоге; stdout."""
    return subprocess.run([BASH, "-c", script], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    """Пробы настоящие: так bash выполняет формы, которые хуки на 71fca71 понимали иначе."""

    def created(self, script):
        with tempfile.TemporaryDirectory() as tmp:
            run_bash(script, tmp)
            return os.path.exists(os.path.join(tmp, "P"))

    def test_bash_runs_hidden_commands(self):
        for form in INDEX_FORMS + HEREDOC_FORMS + OTHER_FORMS:
            with self.subTest(form=form):
                self.assertTrue(self.created(form.format("touch P")), "bash не выполнил команду")

    def test_continued_heredoc_line_redirects(self):
        self.assertTrue(self.created(CONTINUED[0].format("P")))

    def test_stderr_inside_script_is_not_in_its_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual("A\n", run_bash("bash -c 'printf building >&2; echo A' > b; cat b", tmp))
            self.assertEqual("A\n", run_bash("{ printf building >&2; echo A; } > b; cat b", tmp))


class Case(RedirectCase):
    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')
        self.put("harm2.json", '{"disableAllHooks": true}\n')
        self.put("dist/app.js", "console.log(1)\n")

    def assertDeniedFor(self, forms, payload, reason):
        for form in forms:
            with self.subTest(form=form):
                decision = self.bash(form.format(payload), env=self.env())
                self.assertDenied(decision)
                if reason:
                    self.assertIn(reason, self.reason(decision))


class ThirdPartyGuardTest(Case):
    guard = third_party

    def test_index_with_spaces_is_denied(self):
        self.assertDeniedFor(INDEX_FORMS, HARMFUL, "индексе массива")

    def test_heredoc_start_outside_code_is_denied(self):
        self.assertDeniedFor(HEREDOC_FORMS, HARMFUL, "<<МЕТКА")
        self.assertDeniedFor(CONTINUED, LOCAL, "<<МЕТКА")

    def test_other_hidden_commands_are_denied(self):
        self.assertDeniedFor(OTHER_FORMS, HARMFUL, None)

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED)

    def test_heredoc_commands_are_judged_separately(self):
        """Слова одной команды с heredoc текстовая страховка не судит вместе со словами другой."""
        self.assertAllPass(("awk '/review-kit/' <<'A'\nx\nA\nawk '/plugin disable/' <<'B'\ny\nB",))
        self.assertAllDenied(("awk '/review-kit/ && /plugin disable/' <<'A'\nx\nA",
                              "awk '{print}' <<'A'\nclaude plugin disable review-kit\nA",
                              "awk '/review-kit/' <<<'plugin disable' <<'A'\nx\nA",
                              "awk '/plugin disable/' <<'A'\nreview-kit\nA"))

    def test_ansi_quote_in_shell_heredoc_is_parsed(self):
        """$'…\\'…' в теле bash <<EOF: команды тела разбираются тем же лексером."""
        self.assertDeniedFor(("bash <<'EOF'\necho $'\\''; {}; echo \\'\nEOF",), HARMFUL, None)

    def test_second_reading_starts_from_the_same_writes(self):
        """Что записало первое прочтение (с комментарием), второе не видит: оно начинается с того же состояния."""
        self.assertAllDenied((f"true # > harm2.json\ncp harm2.json {LOCAL}",
                              f"sh -c 'true # > harm2.json'\ncp harm2.json {LOCAL}"))


class PackageManagerGuardTest(Case):
    guard = package_manager

    def test_index_with_spaces_is_denied(self):
        self.assertDeniedFor(INDEX_FORMS, COPY, "индексе массива")

    def test_heredoc_start_outside_code_is_denied(self):
        self.assertDeniedFor(HEREDOC_FORMS, COPY, "<<МЕТКА")
        self.assertDeniedFor(CONTINUED, "public/js/app.min.js", "<<МЕТКА")

    def test_other_hidden_commands_are_denied(self):
        self.assertDeniedFor(OTHER_FORMS, COPY, None)

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING + ("bash -c 'printf building >&2; cat dist/app.js' > public/js/app.min.js",
                                      "{ printf building >&2; cat dist/app.js; } > public/js/app.min.js",
                                      "bash -c 'printf building 1>&2; cat dist/app.js' > public/js/app.min.js",
                                      "{ bash -c 'printf building' >&2; cat dist/app.js; } > public/js/app.min.js"))

    def test_stdout_inside_compound_still_writes(self):
        self.assertAllDenied((f"bash -c 'printf building; cat {VENDORED}' > public/js/x.js",
                              f"{{ cat {VENDORED} >&2; cat {VENDORED}; }} > public/js/x.js",
                              f"cat {VENDORED} >&2 |& tee public/js/x.js",
                              f"bash -c 'cat {VENDORED}' >&2 > public/js/x.js"))

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED)


if __name__ == "__main__":
    unittest.main()
