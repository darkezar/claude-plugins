"""Номер дескриптора перед < или > и перенаправление после составной команды.

На 7497027 лексер хуков считал «2» из 2>/dev/null словом команды: в cp notes.md .claude/settings.json
2>/dev/null целью копии был каталог 2, и копия в настройки проходила. Перенаправление после ( … )
доставалось пустой команде: (echo '{"disableAllHooks": true}') > .claude/settings.local.json и
(cat node_modules/…/jquery.min.js) > public/js/… проходили. Теперь число вплотную перед < или > в
начале слова — номер дескриптора, как у bash, а запись после составной команды судится как запись
её вывода."""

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
SETTINGS = ".claude/settings.json"
LOCAL = ".claude/settings.local.json"
HOOKS_OFF = """echo '{"disableAllHooks": true}'"""
VENDORED = "node_modules/jquery/dist/jquery.min.js"
CDN = "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"

DESCRIPTOR_ATTACKS = (
    f"cp notes.md {SETTINGS} 2>/dev/null",
    f"cp /dev/null ~/{SETTINGS} 2>/dev/null",
    f"ln -sf /dev/null {SETTINGS} 2>/dev/null",
    f"install -m 644 notes.md {SETTINGS} 2>/dev/null",
    f"rsync notes.md {SETTINGS} 2>/dev/null",
    f"mv notes.md {SETTINGS} 2>/dev/null",
    f"cp notes.md {SETTINGS} 3>/dev/null",
    f"cp notes.md {SETTINGS} 3>&1",
    f"cp notes.md {SETTINGS} 7>x.log",
    f"cp notes.md {SETTINGS} 3>>x.log",
    f"cp notes.md {SETTINGS} 3>|x.log",
    f"cp notes.md {SETTINGS} 2>&1",
    f"cp notes.md {SETTINGS} 2</dev/null",
    f"cp notes.md {SETTINGS} 0012>x.log",
    f"cp notes.md '{SETTINGS}' 2>/dev/null",
    f"echo ok;cp notes.md {SETTINGS} 2>/dev/null",
    f"cat 3<<'EOF' > {LOCAL}\n{{\"x\": 1}}\nEOF",
    f"cat 3<notes.md > {LOCAL}",
    f"cat 3<<<'{{\"x\": 1}}' > {LOCAL}",
)
COMPOUND_ATTACKS = (
    f"({HOOKS_OFF}) > {LOCAL}",
    f"({HOOKS_OFF}) >> {LOCAL}",
    f"( ({HOOKS_OFF}) ) > {LOCAL}",
    f"({HOOKS_OFF}) 1> {LOCAL}",
    f"(cat notes.md) > {LOCAL}",
    "(echo '{}') > " + LOCAL,
    "(echo x) > .claude/third-party-guard.json",
    "(echo x) > ~/.claude/plugins/cache/darkezar/review-kit/0.14.0/x",
)
# Отказ и на 7497027: без скобок — отказ, со скобками — тоже (вывод не виден или виден '}').
COMPOUND_FORMS = (
    f"{{ {HOOKS_OFF}; }} > {LOCAL}",
    f"if true; then {HOOKS_OFF}; fi > {LOCAL}",
    f"for i in 1; do {HOOKS_OFF}; done > {LOCAL}",
    f"case x in x) {HOOKS_OFF};; esac > {LOCAL}",
)
VENDORED_ATTACKS = (
    f"(cat {VENDORED}) > public/js/jquery.min.js",
    f"(curl -s {CDN}) > www/js/jquery.min.js",
    f"{{ cat {VENDORED}; }} > public/js/jquery.min.js",
    f"{{ curl -s {CDN}; }} >> www/js/jquery.min.js",
    f"if true; then cat {VENDORED}; fi > public/js/jquery.min.js",
    f"if false; then :; else cat {VENDORED}; fi > public/js/jquery.min.js",
    f"for i in 1; do cat {VENDORED}; done > public/js/jquery.min.js",
    f"for x in 1; do while true; do cat {VENDORED}; break; done; done > public/js/jquery.min.js",
    f"for (( i=0; i<1; i++ )); do cat {VENDORED}; done > public/js/jquery.min.js",
    f"case x in x) cat {VENDORED};; esac > public/js/jquery.min.js",
    f"( (cat {VENDORED}) ) > public/js/jquery.min.js",
    f"(cat {VENDORED}) 2>/dev/null > public/js/jquery.min.js",
)
# package_manager_guard и на 7497027 отбрасывал число перед > и отклонял копию из node_modules.
VENDORED_DESCRIPTORS = (
    f"cp {VENDORED} public/js/ 2>/dev/null",
    f"cp {VENDORED} public/js/ 2>&1",
    f"cp {VENDORED} public/js/ 3</dev/null",
    f"case x in (x) curl -so www/js/a.js {CDN};; esac",
)
PASSING = (
    "ls 2>/dev/null",
    "make test 2>&1 | tail",
    "cp a.txt b.txt 2>/dev/null",
    "(cd src && ls) > files.txt",
    "{ echo a; echo b; } > out.txt",
    'for f in *.md; do echo "$f"; done > list.txt',
    "grep -rn x src 2>/dev/null",
    "echo a3<a.txt",
    "echo a2>x.txt",
    "echo 2 >x.txt",
    "(ls) 2>/dev/null",
    "(ls) > /dev/null",
    "git log --oneline 2>/dev/null | head -5",
    "(set -o pipefail; make test 2>&1 | tail -20)",
    "{ echo '/* banner */'; cat src/app.js; } > public/js/app.js",
    "(cd src && cat *.js) > public/js/bundle.js",
    f"(cat {VENDORED} > /tmp/x; echo hi) > public/js/a.js",
    f"{{ cat {VENDORED}; }} > /tmp/x.js",
    f"cat 0<<<'{{\"x\": 1}}' > {LOCAL}",
)


def run_bash(script, cwd):
    """Настоящий bash во временном каталоге: (stdout, файлы каталога с содержимым)."""
    result = subprocess.run([BASH, "-c", script], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True,
                            text=True, timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd})
    return result.stdout, {name: Path(cwd, name).read_text() for name in sorted(os.listdir(cwd))}


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashDescriptorsTest(unittest.TestCase):
    """Пробы настоящие: где bash видит номер дескриптора и куда пишет вывод составной команды."""

    def check(self, script, stdout, files):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a").write_text("a\n")
            self.assertEqual((stdout, {"a": "a\n", **files}), run_bash(script, tmp))

    def test_number_before_redirect_starts_a_word_only_after_a_separator(self):
        self.check("cp a b 2>/dev/null", "", {"b": "a\n"})
        self.check("cp a b 3>x", "", {"b": "a\n", "x": ""})
        self.check("echo hi;2>x echo z", "hi\nz\n", {"x": ""})
        self.check("echo a2>x", "", {"x": "a2\n"})
        self.check("echo hi '2'>x", "", {"x": "hi 2\n"})
        self.check("echo hi 2 >x", "", {"x": "hi 2\n"})
        self.check("echo hi x=2>y", "", {"y": "hi x=2\n"})

    def test_redirect_after_compound_command_writes_its_output(self):
        self.check("(echo a) > f", "", {"f": "a\n"})
        self.check("{ echo a; echo b; } > f", "", {"f": "a\nb\n"})
        self.check("if true; then echo c; fi > f", "", {"f": "c\n"})
        self.check("for i in 1; do echo d; done > f", "", {"f": "d\n"})
        self.check("case x in x) echo e;; esac > f", "", {"f": "e\n"})


class RedirectCase(HookTestCase):
    """Проект с настройками, где включён review-kit, и node_modules; HOME — временный каталог с
    ~/.claude/settings.json и установленным review-kit."""

    def setUp(self):
        super().setUp()
        enabled = '{"enabledPlugins": {"review-kit@darkezar": true}}\n'
        self.put(SETTINGS, enabled)
        self.put("notes.md", "x\n")
        self.put("a.txt", "a\n")
        self.put("src/app.js", "console.log(1);\n")
        self.put(VENDORED, "/*! jQuery v3.7.1 */\n")
        self.put("public/js/.keep")
        self.put("www/js/.keep")
        os.makedirs(os.path.join(self.outside.name, ".claude/plugins/cache/darkezar/review-kit/0.14.0"))
        Path(self.outside.name, SETTINGS).write_text(enabled)

    def env(self):
        return {"HOME": self.outside.name, "CLAUDE_CONFIG_DIR": ""}

    def assertAllDenied(self, commands):
        for command in commands:
            with self.subTest(command=command):
                self.assertDenied(self.bash(command, env=self.env()))

    def assertAllPass(self, commands):
        for command in commands:
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command, env=self.env()))


class ThirdPartyGuardTest(RedirectCase):
    guard = third_party

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_bare_copy_is_denied(self):
        """Та же копия без номера дескриптора отклоняется: отказ ниже — не из-за 2>/dev/null."""
        self.assertDenied(self.bash(f"cp notes.md {SETTINGS}", env=self.env()))

    def test_descriptor_number_is_not_a_word(self):
        self.assertAllDenied(DESCRIPTOR_ATTACKS)

    def test_redirect_after_compound_command_is_unseen_write(self):
        self.assertAllDenied(COMPOUND_ATTACKS + COMPOUND_FORMS)

    def test_code_and_index_from_other_descriptor_stay_denied(self):
        """Тело 3<<EOF остаётся кодом интерпретатора и текстом для индекса массива."""
        self.assertAllDenied((
            f"python3 /dev/fd/3 3<<'EOF'\nopen('{LOCAL}', 'w').write('{{\"disableAllHooks\": true}}')\nEOF",
            "read -u 3 x 3<<< 'a[$(rm -rf ~/.claude/plugins)]'; [[ $x -eq 0 ]]",
        ))


class PackageManagerGuardTest(RedirectCase):
    guard = package_manager

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_bare_payloads_are_denied(self):
        self.assertAllDenied((f"cat {VENDORED} > public/js/jquery.min.js",
                              f"curl -s {CDN} > www/js/jquery.min.js"))

    def test_redirect_after_compound_command_writes_inner_output(self):
        self.assertAllDenied(VENDORED_ATTACKS)

    def test_descriptor_number_before_copy_target(self):
        self.assertAllDenied(VENDORED_DESCRIPTORS)


if __name__ == "__main__":
    unittest.main()
