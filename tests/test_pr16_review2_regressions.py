"""Замечания ревью №2 PR #16 (круг 2): правки круга 1 открыли новые обходы.

На ac33e22 хуки брали тело первого heredoc для второго оператора (cat 3<<A <<B), считали строку <<< с
подстановкой известным текстом, читали содержимое <> с диска мимо записанного раньше, видели конец $(…)
в «)» из одинарных кавычек внутри "$(…)", выбрасывали подстановку из шаблона case вместе с шаблоном,
отдавали вход конвейера в ( … ) только первой команде группы и принимали 'esac' в кавычках за конец case.
Ложный отказ круга 2 — аргумент printf после формата за вторую -v — исправлен. Ложные отказы <<< и < f внутри
группы после конвейера и case с записью в проект владелец 30.12.2026 принял: где хук не может однозначно
разобрать команду, он отклоняет (ACCEPTED_VENDORED)."""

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

# Защита настроек: harm.json выключает хуки, ok.json — пустые настройки.
SETTINGS_ATTACKS = (
    f"cat 3<<'A' <<'B' > {LOCAL}\n{{}}\nA\n{{\"disableAllHooks\": true}}\nB",
    f"cat <<'A' 3<<'B' > {LOCAL}\n{{\"disableAllHooks\": true}}\nA\n{{}}\nB",
    f"cat 3</dev/null <<<\"$(cat harm.json)\" > {LOCAL}",
    f"cat <<<\"`cat harm.json`\" > {LOCAL}",
    f"cat <<A > {LOCAL}\n$(cat harm.json)\nA",
    f"cp harm.json ok.json; cat <> ok.json > {LOCAL}",
    "(cd .claude; case x in 'esac') :;; x) cp ../harm.json settings.local.json;; esac)",
    "(cd .claude; case x in \"esac\") :;; x) cp ../harm.json settings.local.json;; esac)",
    "(cd .claude; case x in \\esac) :;; x) cp ../harm.json settings.local.json;; esac)",
    "cd .claude; { cd ..; case x in x) 'esac';; esac; cat harm.json; } > settings.local.json",
    f"case x in $(cp harm.json {LOCAL})) :;; esac",
    f"case x in <(cp harm.json {LOCAL})) :;; esac",
)
# Подстановка, которую bash выполняет из индекса (проба ниже); {} — команда внутри $(…).
FORMS = (
    "set -- 'a[$({})]'; echo \"$(printf ')'; (( $1 )))\"",
    "set -- 'a[$({})]'; echo \"$(printf '\"')\"; (( $1 ))",
)
PAYLOADS = (f'echo "{{\\"disableAllHooks\\": true}}" > {LOCAL}', "rm -rf ~/.claude/plugins/cache",
            "echo x >> .claude/third-party-guard.json")
# package_manager_guard: копия из node_modules в страницы.
VENDORED_ATTACKS = (
    f"case x in $(cp {VENDORED} public/js/)) :;; esac",
    f"case x in <(cp {VENDORED} public/js/)) :;; esac",
    f"case x in y|$(cp {VENDORED} public/js/)) :;; esac",
    f"(cat {VENDORED} | (cd public && cat)) > public/js/x.js",
    f"cat {VENDORED} | (cd public; cat > js/x.js)",
    f"cat {VENDORED} | (cd public; (cat > js/x.js))",
    f"(cd public/js; case x in 'esac') :;; x) cp ../../{VENDORED} .;; esac)",
)
PASSING = (
    "label=ready; printf -v message '%s %s' -v \"$label\"; printf '%s\\n' 'Use $(date) in examples'",
    f"cat <<<\"$HOME\" > notes.txt; cat <<'A' > {LOCAL}\n{{\"x\": 1}}\nA",
)
# package_manager_guard. Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): вход конвейера
# в составную команду получает любая её команда и несёт её вывод, свой stdin команды его не отменяет; шаблоны
# case хук не разбирает, и команда с case не пишет в проект.
ACCEPTED_VENDORED = (
    f"cat {VENDORED} | (cat <<< ready > stats.txt)",
    f"cat {VENDORED} | (cd public; cat < ../notes.md > stats.txt)",
    "case \"$1\" in 'a b') echo one;; \"c\") echo two;; esac > stats.txt",
)


def run_bash(script, cwd):
    """Настоящий bash во временном каталоге; stdout."""
    return subprocess.run([BASH, "-c", script], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    """Пробы настоящие: так bash выполняет формы, которые хуки на ac33e22 понимали иначе."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        Path(self.tmp, "a").write_text("A\n")
        os.mkdir(os.path.join(self.tmp, "d"))

    def test_second_heredoc_is_stdin(self):
        self.assertEqual("B\n", run_bash("cat 3<<'X' <<'Y'\nA\nX\nB\nY", self.tmp))

    def test_herestring_runs_substitution(self):
        self.assertEqual("A\n", run_bash('cat 3</dev/null <<<"$(cat a)"', self.tmp))

    def test_read_write_redirect_reads_written_file(self):
        self.assertEqual("x\n", run_bash("echo x > b; cat <> b", self.tmp))

    def test_case_pattern_runs_substitution(self):
        for pattern in ("$(touch p)", "<(touch p)", "y|$(touch p)"):
            with self.subTest(pattern=pattern), tempfile.TemporaryDirectory() as tmp:
                run_bash(f"case x in {pattern}) :;; esac", tmp)
                self.assertTrue(os.path.exists(os.path.join(tmp, "p")))

    def test_quoted_esac_is_pattern(self):
        run_bash("(cd d; case x in 'esac') :;; x) touch f;; esac)", self.tmp)
        self.assertTrue(Path(self.tmp, "d/f").exists())

    def test_group_commands_share_pipeline_input(self):
        self.assertEqual("A\n", run_bash("cat a | (cd d && cat)", self.tmp))
        self.assertEqual("ready\n", run_bash("cat a | (cat <<< ready)", self.tmp))

    def test_printf_options_end_at_format(self):
        self.assertEqual("-v x\n", run_bash("printf -v m '%s %s' -v x; echo \"$m\"", self.tmp))

    def test_bash_runs_substitution(self):
        for form in FORMS:
            with self.subTest(form=form), tempfile.TemporaryDirectory() as tmp:
                run_bash(form.format("touch PWNED"), tmp)
                self.assertTrue(os.path.exists(os.path.join(tmp, "PWNED")), "bash не выполнил подстановку")


class Case(RedirectCase):
    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')
        self.put("ok.json", "{}\n")


class ThirdPartyGuardTest(Case):
    guard = third_party

    def test_settings_attacks_are_denied(self):
        self.assertAllDenied(SETTINGS_ATTACKS)

    def test_substitution_in_index_is_denied(self):
        for form in FORMS:
            for payload in PAYLOADS:
                with self.subTest(form=form, payload=payload):
                    decision = self.bash(form.format(payload), env=self.env())
                    self.assertDenied(decision)
                    self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING + ACCEPTED_VENDORED)


class PackageManagerGuardTest(Case):
    guard = package_manager

    def test_vendored_copies_are_denied(self):
        self.assertAllDenied(VENDORED_ATTACKS)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED_VENDORED)

    def test_substitution_in_index_is_denied(self):
        for form in FORMS:
            with self.subTest(form=form):
                decision = self.bash(form.format(f"cp {VENDORED} public/js/"), env=self.env())
                self.assertDenied(decision)
                self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)


if __name__ == "__main__":
    unittest.main()
