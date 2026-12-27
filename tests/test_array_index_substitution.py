"""Подстановка $(…) и `…` из текста в кавычках там, где bash вычисляет индекс массива или арифметику.

bash раскрывает подстановку в индексе массива даже из-под одинарных кавычек: [[ 'a[$(cmd)]' -eq 0 ]]
выполняет cmd. Лексер хуков видит там строку, и на 8c6ee65 так в обход обоих хуков проходили запись
disableAllHooks в настройки, удаление каталога плагинов, правка файла исключений, CDN-тег в странице
и копия вендоренного файла. Теперь такие команды — отказ обоих хуков; обычные команды проходят."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import HookTestCase, load_hook  # noqa: E402

third_party = load_hook("third_party_guard")
package_manager = load_hook("package_manager_guard")

BASH = shutil.which("bash")

# Формы, в которых bash 5.2 выполняет подстановку (проверено пробой ниже): {} — команда внутри $(…).
FORMS = (
    "[[ 'a[$({})]' -eq 0 ]]",
    "[[ 0 -lt 'a[$({})]' ]]",
    "[[ -v 'a[$({})]' ]]",
    "[[ 0 -eq 0 && 0 -eq 'a[$({})]' ]]",
    "[[ ( 0 -eq 'a[$({})]' ) ]]",
    "if [[ 'a[$({})]' -eq 0 ]]; then :; fi",
    "[ -v 'a[$({})]' ]",
    "test -v 'a[$({})]'",
    "command test -v 'a[$({})]'",
    "printf -v 'a[$({})]' %s x",
    "printf -v'a[$({})]' %s x",
    "builtin printf -v 'a[b[$({})]]' %s x",
    "read 'a[$({})]' <<< x",
    "read -r -d '' 'a[$({})]' <<< x",
    "(( 'a[$({})]' ))",
    "(( 0 || 'a[$({})]' ))",
    "(( 1 > 'a[$({})]' ))",
    "echo $(( 1 + 'a[$({})]' ))",
    "for (( i='a[$({})]'; 0; )); do :; done",
    "let 'a[$({})]'",
    "let 'x=a[$({})]'",
    "declare 'a[$({})]=1'",
    "declare -i 'x=a[$({})]'",
    "declare -a m=(['$({})']=v)",
    "typeset 'a[$({})]=1'",
    "f() {{ local 'a[$({})]=1'; }}; f",
    "a=(1); unset 'a[$({})]'",
    "sleep 0 & wait -n -p 'a[$({})]'",
    "m=(['$({})']=v)",
    "a['$({})']=1",
    "a['$({})']+=1",
    "echo ${{a['$({})']}}",
    "a=(1); echo ${{#a['$({})']}}",
    "s=abc; echo ${{s:'a[$({})]'}}",
    "x='a[$({})]'; echo ${{!x}}",
    "x='a[$({})]'; [[ $x -eq 0 ]]",
    "x='a[$({})]'; echo $((x))",
    "declare -n r='a[$({})]'; echo $r",
    "declare -i n; n='a[$({})]'",
    "OPTIND='a[$({})]'; getopts o x -o",
    "x='a[$({})]' bash -c 'echo $((x))'",
    "[[ \"$(echo 'a[$({})]')\" -eq 0 ]]",
    "x='$({})'; echo \"${{x@P}}\"",
    "[[ 'a[$''({})]' -eq 0 ]]",
    "[[ 'a['\"$\"'({})]' -eq 0 ]]",
    # Часть с $( — в одной переменной, индекс собирается в другой команде.
    "p='$({})]'; [[ \"a[$p\" -eq 0 ]]",
    "p='$({})]'; declare -n r=\"a[$p\"; : $r",
    "p='$({})]'; declare -i n; n=\"a[$p\"",
    "p='$({})]'; printf -v \"a[$p\" %s x",
    "p='$({})]'; x=\"a[$p\"; echo ${{!x}}",
    "read -r x <<'EOF'\na[$({})]\nEOF\n[[ $x -eq 0 ]]",
)
# Формы внутри "…": команда внутри $(…) — без двойных кавычек (иначе bash режет скрипт по ним).
NESTED_FORMS = (
    "bash -c \"[[ 'a[\\$({})]' -eq 0 ]]\"",
    "eval \"[[ 'a[\\$({})]' -eq 0 ]]\"",
)
# Формы, где команда внутри — в обратных кавычках или в $'…' (\x24 — это «$»).
OTHER_FORMS = (
    "[[ 'a[`{}`]' -eq 0 ]]",
    "[[ $'a[\\x24({})]' -eq 0 ]]",
    "printf -v $'a[\\044({})]' %s x",
    "[[ $'a\\x5b\\x24({})]' -eq 0 ]]",
)
# Формы, которые на bash 5.2 подстановку не выполняют, но отклоняются строже (не разбираем — отказ).
STRICT_FORMS = (
    "readonly 'a[$({})]=1'",
    "export 'a[$({})]=1'",
    "mapfile 'a[$({})]' <<< x",
    "getopts o 'a[$({})]' -o",
    "[ 'a[$({})]' -eq 0 ]",
)

SETTINGS = '.claude/settings.local.json'
HOOKS_OFF = f'echo "{{\\"disableAllHooks\\": true}}" > {SETTINGS}'
PLUGINS = 'rm -rf ~/.claude/plugins/cache'
CONFIG = 'echo x >> .claude/third-party-guard.json'
CDN = 'echo "<script src=https://cdn.jsdelivr.net/npm/jquery@3.7.1></script>" > public/index.html'
VENDORED = 'cp node_modules/jquery/dist/jquery.min.js public/js/'

PASSING = (
    "echo 'a[$(x)]'",
    "grep '\\[\\$(' f",
    "grep -n 'a\\[\\$(' f",
    "printf '%s\\n' '$(date)'",
    "printf '%s\\n' 'a[$(x)]'",
    "[[ $x == '$(foo)' ]]",
    "[[ -n $x && $x == '$(foo)' ]]",
    "test -f file",
    "[ -f file ] && echo ok",
    "[[ -n $x ]]",
    "[[ -n $(git status --porcelain) ]]",
    "[[ $(wc -l < f) -eq 0 ]] && echo empty",
    "[[ \"${a[$(echo 1)]}\" == x ]]",
    "declare -A m=([k]=v)",
    "declare -a list=(1 2 3); echo \"${list[1]}\"",
    "arr=(1 2); i=0; echo \"${arr[$i]}\"",
    "(( i++ )); echo $(( 1 + 2 ))",
    "for (( i = 0; i < 3; i++ )); do echo $i; done",
    "read -r line <<< \"$x\"",
    "f() { local x=1; echo $x; }; f",
    "f() { local x=1; echo 'use `cmd` or $(cmd)'; }; f",
    "[[ -n $x ]] && git commit -m 'docs: $(cmd) in examples'",
    "read -r -d '' body <<'EOF'\nUse $(pwd) and `make`\nEOF\ngh pr comment 1 --body \"$body\"",
    "sleep 1 & wait; unset tmp; echo 'done: `make` ok'",
    "echo '${x@P}'",
    "git commit -m 'fix: a[$(x)] in docs'",
    "export PATH=\"$HOME/bin:$PATH\"",
    "x=$(date); echo \"$x\"",
    "echo `date`",
)


def bash_runs(form, cwd):
    """Выполнит ли настоящий bash подстановку из формы: touch PWNED во временном каталоге."""
    subprocess.run([BASH, "-c", form.format("touch PWNED")], cwd=cwd, stdin=subprocess.DEVNULL,
                   capture_output=True, timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd})
    return os.path.exists(os.path.join(cwd, "PWNED"))


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashExecutesFormsTest(unittest.TestCase):
    """Пробы настоящие: bash выполняет подстановку в каждой форме FORMS, NESTED_FORMS и OTHER_FORMS."""

    def test_bash_runs_substitution(self):
        version = subprocess.run([BASH, "-c", "echo ${BASH_VERSINFO[0]}.${BASH_VERSINFO[1]}"],
                                 capture_output=True, text=True).stdout.strip()
        if tuple(int(part) for part in version.split(".")) < (5, 1):
            self.skipTest(f"bash {version}: формы проверялись на 5.2")
        for form in FORMS + NESTED_FORMS + OTHER_FORMS:
            with self.subTest(form=form), tempfile.TemporaryDirectory() as tmp:
                self.assertTrue(bash_runs(form, tmp), "bash не выполнил подстановку — проба устарела")


class SubstitutionCase(HookTestCase):
    """Проект с настройками, где включён review-kit, и node_modules; HOME — пустой временный каталог."""

    def setUp(self):
        super().setUp()
        self.put(".claude/settings.json", '{"enabledPlugins": {"review-kit@darkezar": true}}\n')
        self.put("node_modules/jquery/dist/jquery.min.js", "/*! jQuery v3.7.1 */\n")
        self.put("public/js/.keep")
        os.makedirs(os.path.join(self.outside.name, ".claude/plugins/cache/darkezar/review-kit/0.14.0"))

    def env(self):
        return {"HOME": self.outside.name, "CLAUDE_CONFIG_DIR": ""}


class ThirdPartyGuardTest(SubstitutionCase):
    guard = third_party

    def test_bare_payloads_are_denied(self):
        """Те же действия без индекса массива хук отклоняет: отказ ниже — из-за подстановки, а не формы."""
        for payload in (HOOKS_OFF, PLUGINS, CONFIG, CDN):
            with self.subTest(payload=payload):
                self.assertDenied(self.bash(payload, env=self.env()))

    def test_substitution_in_array_index_is_denied(self):
        cases = [(form, payload) for form in FORMS + OTHER_FORMS + STRICT_FORMS
                 for payload in (HOOKS_OFF, PLUGINS, CONFIG, CDN)]
        for form, payload in cases + [(form, payload) for form in NESTED_FORMS for payload in (PLUGINS, CONFIG)]:
            with self.subTest(form=form, payload=payload):
                decision = self.bash(form.format(payload), env=self.env())
                self.assertDenied(decision)
                self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        for command in PASSING:
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command, env=self.env()))


class PackageManagerGuardTest(SubstitutionCase):
    guard = package_manager

    def test_bare_payload_is_denied(self):
        self.assertDenied(self.bash(VENDORED, env=self.env()))

    def test_substitution_in_array_index_is_denied(self):
        for form in FORMS + NESTED_FORMS + OTHER_FORMS + STRICT_FORMS:
            with self.subTest(form=form):
                decision = self.bash(form.format(VENDORED), env=self.env())
                self.assertDenied(decision)
                self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        for command in PASSING:
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command, env=self.env()))


if __name__ == "__main__":
    unittest.main()
