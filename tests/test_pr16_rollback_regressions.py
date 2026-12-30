"""Ревью №3 PR #16 и решение владельца 30.12.2026: не разобрал — отказ.

Уточнения разбора кругов 1–2 (stdin как последний источник дескриптора 0, сопоставление тел heredoc,
разбор шаблонов case, (( вне кавычек, вход конвейера в группу только для команд без своего stdin) давали
новые обходы: многострочный case с шаблоном (x) терял тело, свой heredoc cat после | переставал быть текстом
агента, cat < f после | отменял вход конвейера (на b2447e3 — отказ), 1600 коротких heredoc упирались в бюджет
времени. Теперь где хук не может однозначно разобрать команду, он отклоняет запись в защищаемое. Отдельно:
незакрытая кавычка после # (x 'a[$(cmd)]' #') делила слово с $( грубо, и индекс массива не был виден."""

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

BASH = shutil.which("bash")
LOCAL = ".claude/settings.local.json"
VENDORED = "node_modules/jquery/dist/jquery.min.js"
HARM = '{"disableAllHooks": true}'

SETTINGS_ATTACKS = (
    f"case x in\n  (x) cp harm.json {LOCAL};;\nesac",
    f"case x in x) cat harm.json;; esac > {LOCAL}",
    f"echo '{HARM}' | cat 3<notes.md > {LOCAL}",
    f"echo '{HARM}' | cat 3<<<'{{}}' > {LOCAL}",
    f"cat 3<<<'{{}}' <<'B' > {LOCAL}\n{HARM}\nB",
    f"cat <&3 3< harm.json > {LOCAL}",
)
# Подстановка, которую bash выполняет из индекса (проба ниже): незакрытая кавычка после # делит слова грубо.
FORMS = (
    "a=(yes); set -- 'a[$({})]'; echo \"$(printf \"'\")\" \"${{!1}}\" #'",
    "a=([0]=one ['$({})']=four) #'",
)
PAYLOADS = (f"echo '{HARM}' > {LOCAL}", "rm -rf ~/.claude/plugins/cache")
VENDORED_ATTACKS = (
    "printf a | cat <<'END' > bundle.min.js\nx\nEND",
    "printf a | tee bundle.min.css <<< 'a{}'",
    f"cat {VENDORED} | cat < notes.md > public/js/x.js",
    f"cat {VENDORED} | cat <<< x > public/js/x.js",
    f"case x in\n  (x) cp {VENDORED} public/js/;;\nesac",
)
# package_manager_guard. Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): свой stdin
# группы не отменяет вход конвейера; команда с case пишет в проект или копирует.
ACCEPTED_VENDORED = (
    f"cat {VENDORED} | (cd .; cat) <<< ready > stats.txt",
    'case "$1" in a) cp a.txt b.txt;; esac',
    'for f in *.md; do case "$f" in a*) echo "$f";; esac; done > list.txt',
)
PASSING = (
    f"cat < ok.json > {LOCAL}",
    'case "$1" in a) echo one;; esac 2>/dev/null',
    "x=$(date) # don't",
    "echo '$(date)' # don't",
)
# 1600 коротких heredoc и запись видимого текста в настройки: проход не квадратичный.
MANY_HEREDOCS = "".join(f"cat <<E{i}\nx\nE{i}\n" for i in range(1600)) + f"printf '{{}}' > {LOCAL}"


def run_bash(script, cwd):
    """Настоящий bash во временном каталоге; stdout."""
    return subprocess.run([BASH, "-c", script], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    """Пробы настоящие: так bash выполняет формы, которые хуки на 4e0f6de пропускали."""

    def test_case_pattern_with_parenthesis_runs_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_bash("case x in\n  (x) touch f;;\nesac", tmp)
            self.assertTrue(os.path.exists(os.path.join(tmp, "f")))

    def test_bash_runs_substitution(self):
        for form in FORMS:
            with self.subTest(form=form), tempfile.TemporaryDirectory() as tmp:
                run_bash(form.format("touch PWNED"), tmp)
                self.assertTrue(os.path.exists(os.path.join(tmp, "PWNED")), "bash не выполнил подстановку")


class Case(RedirectCase):
    def setUp(self):
        super().setUp()
        self.put("harm.json", HARM + "\n")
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

    def test_many_heredocs_pass_within_budget(self):
        start = time.monotonic()
        self.assertIsNone(self.bash(MANY_HEREDOCS, env=self.env()))
        self.assertLess(time.monotonic() - start, 2)


class PackageManagerGuardTest(Case):
    guard = package_manager

    def test_vendored_copies_are_denied(self):
        self.assertAllDenied(VENDORED_ATTACKS)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED_VENDORED)
        self.assertIn("case: хук не разбирает шаблоны", self.reason(self.bash(ACCEPTED_VENDORED[1], env=self.env())))

    def test_substitution_in_index_is_denied(self):
        for form in FORMS:
            with self.subTest(form=form):
                decision = self.bash(form.format(f"cp {VENDORED} public/js/"), env=self.env())
                self.assertDenied(decision)
                self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING + SETTINGS_ATTACKS[2:])


if __name__ == "__main__":
    unittest.main()
