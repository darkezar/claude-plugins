"""Замечания ревью №1 PR #16 (круг 1): порядок перенаправлений, индексы массива и составные команды.

На 9f122f9 хуки судили stdin по первому видимому источнику (cat 0<<<'{}' < harm.json читает harm.json),
смотрели индекс только первого элемента a=(…), не видели имя переменной из подстановки (printf -v "$1")
и вложенное ${x:-${!1}}, разрешали файл перенаправления { …; } > f в каталоге после cd внутри блока,
считали «)» шаблона case концом подоболочки, теряли номер дескриптора после склейки строк, а
package_manager_guard оставлял номер дескриптора словом команды. Ложные отказы круга 1 — (( в "…", вход
конвейера в подоболочку как вывод группы, 3</dev/null у tee из конвейера, cat < f 0<<<x — владелец
30.12.2026 принял: где хук не может однозначно разобрать команду, он отклоняет (ACCEPTED_*)."""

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

# Защита настроек: harm.json выключает хуки, bash пишет его в настройки.
SETTINGS_ATTACKS = (
    f"cat 0<<<'{{}}' < harm.json > {LOCAL}",
    f"cat <<'EOF' < harm.json > {LOCAL}\n{{}}\nEOF",
    f"cat <<<'{{}}' <> harm.json > {LOCAL}",
    "cd .claude; { cd ..; cat harm.json; } > settings.local.json",
    "cd .claude; case x in x) cd ..;; esac > settings.local.json",
    "(cd .claude; case x in x) :;; esac; cp ../harm.json settings.local.json)",
    "cp harm.json .claude/settings.json \\\n2>&1",
    "cp harm.json \\\n.claude/settings.json",
    "echo hi # note \\\ncp harm.json .claude/settings.json",
)
SETTINGS_PASSING = (
    "printf '%s' '{\"x\": 1}' | tee " + LOCAL,
    f"cat <<<'{{\"x\": 1}}' > {LOCAL}",
    f"cat <<'EOF' > {LOCAL}\n{{\"x\": 1}}\nEOF",
)
# Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): у команды больше одного
# перенаправления ввода или ввод на другой дескриптор — что окажется на stdin, хук не разбирает.
ACCEPTED_SETTINGS = (
    "printf '%s' '{\"x\": 1}' | tee 3</dev/null " + LOCAL,
    f"cat < harm.json 0<<<'{{\"x\": 1}}' > {LOCAL}",
)
# Подстановка в индексе, которую bash выполняет (проба ниже); {} — команда внутри $(…).
FORMS = (
    "a=([0]=one ['$({})']=four)",
    "declare -a a=([0]=one ['$({})']=four)",
    "a+=([0]=one ['$({})']=four)",
    "a=(\n[0]=one\n['$({})']=four\n)",
    "set -- 'a[$({})]'\nprintf -v \"$1\" %s ok",
    "set -- 'a[$({})]'; test -v \"$1\"",
    "set -- 'a[$({})]'; [ -v \"$1\" ]",
    "a=(1); set -- 'a[$({})]'; unset \"$1\"",
    "set -- 'a[$({})]'; read \"$1\" <<< x",
    "set -- 'a[$({})]'; declare \"$1=x\"",
    "sleep 0 & set -- 'a[$({})]'; wait -n -p \"$1\"",
    "a=(yes); set -- 'a[$({})]'; echo \"${{x:-${{!1}}}}\"",
    "a=(yes); set -- 'a[$({})]'; echo \"${{x:-${{a[$1]}}}}\"",
)
STRICT_FORMS = (  # на bash 5.2 не выполняется, но отклоняется строже
    "set -- 'a[$({})]'; getopts o \"$1\" -o",
)
SUBSTITUTION_PASSING = (
    "printf -v var %s x; git commit -m 'Use $(date) in examples'",
    "read -r line <<< x; git commit -m 'Use $(date) in examples'",
    "arr=([0]=\"$HOME\" [1]=x); git commit -m 'Use $(date) in examples'",
    "echo \"${x:-${y}}\"; git commit -m 'Use $(date) in examples'",
)
# Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): (( в тексте команды, и в кавычках, —
# арифметика.
ACCEPTED_SUBSTITUTION = (
    "git commit -m \"docs: ((literal))\" -m 'Use $(date) in examples'",
)
PAYLOADS = (f'echo "{{\\"disableAllHooks\\": true}}" > {LOCAL}', "rm -rf ~/.claude/plugins/cache",
            "echo x >> .claude/third-party-guard.json")
# package_manager_guard: копия из node_modules в страницы.
VENDORED_ATTACKS = (
    f"(cat {VENDORED}) 1>public/js/x.js",
    f"(cat {VENDORED}) 0</dev/null > public/js/x.js",
    f"(cat {VENDORED}) > public/js/x.js 3</dev/null",
    f"cat {VENDORED} 0</dev/null > public/js/x.js",
    f"cat {VENDORED} 2 >public/js/jquery.min.js",
    f"{{ cat {VENDORED}; cd node_modules; }} > public/js/x.js",
    f"(cd public/js; case x in x) :;; esac; cp ../../{VENDORED} ../)",
    f"cat {VENDORED} | (cat > public/js/x.js)",
)
VENDORED_PASSING = (
    "echo 2 >out.txt",
)
# Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): вход конвейера в составную команду
# несёт её вывод.
ACCEPTED_VENDORED = (
    "(cat node_modules/pkg/index.js | (wc -l)) > stats.txt",
    "(cat node_modules/pkg/index.js |\n(wc -l)) > stats.txt",
)


def run_bash(script, cwd):
    """Настоящий bash во временном каталоге; stdout."""
    return subprocess.run([BASH, "-c", script], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    """Пробы настоящие: чем bash отличается от того, как хуки разбирали команду на 9f122f9."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        Path(self.tmp, "a").write_text("A\n")
        os.mkdir(os.path.join(self.tmp, "d"))

    def test_last_stdin_redirect_wins(self):
        self.assertEqual("A\n", run_bash("cat 0<<<'x' < a", self.tmp))
        self.assertEqual("x\n", run_bash("cat < a 0<<<'x'", self.tmp))
        self.assertEqual("A\n", run_bash("cat <<<'x' <> a", self.tmp))

    def test_block_redirect_opens_before_body(self):
        run_bash("cd d; { cd ..; echo b; } > f", self.tmp)
        run_bash("cd d; case x in x) cd ..;; esac > g", self.tmp)
        self.assertEqual((True, True), (Path(self.tmp, "d/f").exists(), Path(self.tmp, "d/g").exists()))

    def test_case_pattern_does_not_close_subshell(self):
        run_bash("(cd d; case x in x) :;; esac; touch f)", self.tmp)
        self.assertTrue(Path(self.tmp, "d/f").exists())

    def test_line_continuation(self):
        run_bash("cp a b \\\n2>/dev/null; echo hi # note \\\ntouch c", self.tmp)
        self.assertEqual((True, True), (Path(self.tmp, "b").exists(), Path(self.tmp, "c").exists()))

    def test_parentheses_in_double_quotes_are_text(self):
        self.assertEqual("((x))\n", run_bash('echo "((x))"', self.tmp))

    def test_bash_runs_substitution(self):
        version = subprocess.run([BASH, "-c", "echo ${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}"],
                                 capture_output=True, text=True).stdout.strip()
        if tuple(int(part) for part in version.split(".")) < (5, 1):
            self.skipTest(f"bash {version}: формы проверялись на 5.2 (wait -p — с 5.1)")
        for form in FORMS:
            with self.subTest(form=form), tempfile.TemporaryDirectory() as tmp:
                run_bash(form.format("touch PWNED"), tmp)
                self.assertTrue(os.path.exists(os.path.join(tmp, "PWNED")), "bash не выполнил подстановку")


class Case(RedirectCase):
    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')
        self.put("node_modules/pkg/index.js", "module.exports = 1;\n")


class ThirdPartyGuardTest(Case):
    guard = third_party

    def test_bare_write_is_denied(self):
        """Та же запись без обхода отклоняется: отказы ниже — из-за содержимого harm.json."""
        self.assertDenied(self.bash(f"cat harm.json > {LOCAL}", env=self.env()))

    def test_settings_attacks_are_denied(self):
        self.assertAllDenied(SETTINGS_ATTACKS)

    def test_visible_stdin_passes(self):
        self.assertAllPass(SETTINGS_PASSING)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED_SETTINGS + ACCEPTED_SUBSTITUTION)

    def test_substitution_in_index_is_denied(self):
        for form in FORMS + STRICT_FORMS:
            for payload in PAYLOADS:
                with self.subTest(form=form, payload=payload):
                    decision = self.bash(form.format(payload), env=self.env())
                    self.assertDenied(decision)
                    self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(SUBSTITUTION_PASSING + VENDORED_PASSING + ACCEPTED_VENDORED)


class PackageManagerGuardTest(Case):
    guard = package_manager

    def test_vendored_copies_are_denied(self):
        self.assertAllDenied(VENDORED_ATTACKS)

    def test_substitution_in_index_is_denied(self):
        for form in FORMS + STRICT_FORMS:
            with self.subTest(form=form):
                decision = self.bash(form.format(f"cp {VENDORED} public/js/"), env=self.env())
                self.assertDenied(decision)
                self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(SUBSTITUTION_PASSING + VENDORED_PASSING + SETTINGS_PASSING + ACCEPTED_SETTINGS)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED_VENDORED + ACCEPTED_SUBSTITUTION)


if __name__ == "__main__":
    unittest.main()
