"""Хуки review-kit в Codex: apply_patch, тексты для агента Codex и файл хуков пакета Codex."""

import json
import os
import shlex
import subprocess
import time
from pathlib import Path
from unittest import mock

from hook_testcase import HOOKS_DIR, PLUGIN_ROOT, HookTestCase, load_hook, verdict

third_party = load_hook("third_party_guard")
package_manager = load_hook("package_manager_guard")
import _common  # noqa: E402 — каталог хуков в sys.path после load_hook
CODEX_HOOKS_JSON = HOOKS_DIR / "codex-hooks.json"
GOOGLE_IMPORT = '@import url("https://fonts.googleapis.com/css2?family=Inter&display=swap");'
CONFIG = ".claude/third-party-guard.json"


def patch(*sections):
    return "*** Begin Patch\n" + "".join(sections) + "*** End Patch\n"


def add(path, *lines):
    return f"*** Add File: {path}\n" + "".join(f"+{line}\n" for line in lines)


def update(path, *hunk, move=None, anchor=None):
    head = f"*** Update File: {path}\n" + (f"*** Move to: {move}\n" if move else "")
    return head + (f"@@ {anchor}\n" if anchor else "@@\n") + "".join(line + "\n" for line in hunk)


def delete(path):
    return f"*** Delete File: {path}\n"


class PatchCase(HookTestCase):
    def apply_patch(self, text, **kwargs):
        return self.run_hook("apply_patch", {"command": text}, **kwargs)


class HomeCase(PatchCase):
    """HOME и ~/.codex во временном каталоге: команды с ~ не читают настоящий домашний каталог."""

    guard = third_party

    def environment(self, env=None):
        return super().environment({"HOME": self.outside.name, "CODEX_HOME": "", **(env or {})})


class ThirdPartyPatchTest(PatchCase):
    """apply_patch Codex судится как Write и MultiEdit тех же файлов."""

    guard = third_party

    def test_added_file_with_google_fonts_is_denied(self):
        self.assertDenied(self.apply_patch(patch(add("src/fonts.scss", GOOGLE_IMPORT, ".a { b: c; }"))))

    def test_update_adding_cdn_url_is_denied_and_innocent_update_passes(self):
        self.put("src/app.scss", ".a { color: red; }\n")
        self.assertDenied(self.apply_patch(patch(update(
            "src/app.scss", "-.a { color: red; }", "+.a { background: url(https://cdn.example.com/x.png); }"))))
        self.assertIsNone(self.apply_patch(patch(update("src/app.scss", "-.a { color: red; }", "+.a { color: blue; }"))))

    def test_context_line_with_existing_import_is_not_new(self):
        # Строка контекста есть и в «было», и в «стало»: её подключение уже стояло в файле.
        self.put("src/app.scss", GOOGLE_IMPORT + "\n.a { color: red; }\n")
        self.assertIsNone(self.apply_patch(patch(update(
            "src/app.scss", " " + GOOGLE_IMPORT, "-.a { color: red; }", "+.a { color: blue; }"))))

    def test_one_bad_file_denies_the_whole_patch(self):
        self.put("src/app.scss", ".a { color: red; }\n")
        self.assertDenied(self.apply_patch(patch(
            update("src/app.scss", "-.a { color: red; }", "+.a { color: blue; }"),
            add("src/page.html", '<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0"></script>'))))

    def test_moved_file_is_checked_at_its_new_place(self):
        self.put("notes/draft.txt", "plain\n")
        self.assertDenied(self.apply_patch(patch(update(
            "notes/draft.txt", "-plain", "+" + GOOGLE_IMPORT, move="src/fonts.scss"))))

    def test_exceptions_file_cannot_be_patched_or_deleted(self):
        self.put(CONFIG, '{"allow_hosts": []}\n')
        self.assertDenied(self.apply_patch(patch(update(
            CONFIG, '-{"allow_hosts": []}', '+{"allow_hosts": ["fonts.googleapis.com"]}'))))
        self.assertDenied(self.apply_patch(patch(delete(CONFIG))))

    def test_unparsed_patch_is_denied(self):
        # Патч, который хук не разобрал, не проходит: что сделает с ним Codex, не видно.
        result = self.apply_patch("*** Begin Patch\n*** Frobnicate File: x\n*** End Patch\n")
        self.assertDenied(result)
        self.assertIn("не разобрал патч apply_patch", self.reason(result))


class PackageManagerPatchTest(PatchCase):
    guard = package_manager

    def test_added_vendored_bundle_is_denied(self):
        self.assertDenied(self.apply_patch(patch(add(
            "www/js_library/jquery.js",
            "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */",
            "(function(){})();"))))

    def test_ordinary_source_file_passes(self):
        self.assertIsNone(self.apply_patch(patch(add("src/sum.js", "export const sum = (a, b) => a + b;"))))


class CodexWordingTest(PatchCase):
    """Совет агенту Codex называет apply_patch: Write и Edit в Codex нет."""

    guard = third_party

    def denial(self, argv):
        with mock.patch("sys.argv", argv):
            result = self.apply_patch(patch(add("src/fonts.scss", GOOGLE_IMPORT)))
        self.assertDenied(result)
        return self.reason(result)

    def test_codex_client_gets_codex_tool_names(self):
        reason = self.denial(["third_party_guard.py", "--client", "codex"])
        self.assertIn("через shell или другой инструмент", reason)
        self.assertNotIn("Bash", reason)
        self.assertIn("fonts.googleapis.com", reason)
        with mock.patch("sys.argv", ["third_party_guard.py", "--client", "codex"]):
            self.assertEqual("сделай правку через apply_patch", _common.for_client("сделай правку через Write или Edit"))

    def test_claude_wording_is_unchanged(self):
        self.assertIn("через Bash или другой инструмент", self.denial(["third_party_guard.py"]))
        with mock.patch("sys.argv", ["third_party_guard.py"]):
            self.assertEqual("через Write или Edit", _common.for_client("через Write или Edit"))


class CodexHooksFileTest(PatchCase):
    """hooks/codex-hooks.json: те же хуки, что у Claude Code, на Bash и apply_patch Codex."""

    guard = third_party

    def codex_commands(self):
        entries = json.loads(CODEX_HOOKS_JSON.read_text())["hooks"]["PreToolUse"]
        return entries, [h["command"] for entry in entries for h in entry["hooks"]]

    def test_manifest_points_to_codex_hooks_with_both_guards(self):
        manifest = json.loads((PLUGIN_ROOT / ".codex-plugin/plugin.json").read_text())
        self.assertEqual(CODEX_HOOKS_JSON, (PLUGIN_ROOT / manifest["hooks"]).resolve())
        claude = json.loads((HOOKS_DIR / "hooks.json").read_text())["hooks"]["PreToolUse"]
        claude_scripts = {shlex.split(h["command"])[-1].rsplit("/", 1)[-1] for e in claude for h in e["hooks"]}
        entries, commands = self.codex_commands()
        codex_scripts = {shlex.split(c)[3].rsplit("/", 1)[-1] for c in commands}
        self.assertEqual(claude_scripts, codex_scripts)
        for entry in entries:
            self.assertRegex("Bash", entry["matcher"])
            self.assertRegex("apply_patch", entry["matcher"])
        for command in commands:
            self.assertIn("--client codex", command)

    def test_codex_hook_command_denies_patch_end_to_end(self):
        _, commands = self.codex_commands()
        command = next(c for c in commands if "third_party_guard" in c)
        argv = shlex.split(command.replace("${PLUGIN_ROOT}", str(PLUGIN_ROOT)))
        payload = {"tool_name": "apply_patch", "cwd": self.cwd,
                   "tool_input": {"command": patch(add("src/fonts.scss", GOOGLE_IMPORT))}}
        result = subprocess.run(argv, input=json.dumps(payload).encode(), capture_output=True,
                                cwd=self.outside.name, timeout=10, env={**os.environ, **self.environment()})
        self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
        decision, reason = verdict(json.loads(result.stdout)["hookSpecificOutput"])
        self.assertEqual("deny", decision)
        self.assertIn("через shell", reason)
        self.assertNotIn("Bash", reason)


TRUST_KEY = "review-kit@darkezar:hooks/codex-hooks.json:pre_tool_use:0:0"
CODEX_CONFIG = (
    'model = "gpt-6.2-sol"\n\n'
    '[plugins."review-kit@darkezar"]\nenabled = true\n\n'
    f'[hooks.state."{TRUST_KEY}"]\ntrusted_hash = "abc"\n'
)


class CodexHomeCase(PatchCase):
    """$CODEX_HOME во временном каталоге с config.toml, где включён review-kit и есть доверие его хуку."""

    guard = third_party
    home_name = "codex-home"

    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.outside.name, self.home_name)
        self.config = os.path.join(self.home, "config.toml")
        os.makedirs(self.home)
        Path(self.config).write_text(CODEX_CONFIG)

    def environment(self, env=None):
        return super().environment({"CODEX_HOME": self.home, **(env or {})})

    def patch_config(self, *hunk, anchor=None):
        return self.apply_patch(patch(update(self.config, *hunk, anchor=anchor)))


class CodexSettingsTest(CodexHomeCase):
    """Настройки и плагины Codex: агент не выключает хуки review-kit и не снимает доверие к ним."""

    def test_disabling_hooks_feature_is_denied(self):
        result = self.patch_config(' trusted_hash = "abc"', "+", "+[features]", "+hooks = false")
        self.assertDenied(result)
        self.assertIn("функция в features", self.reason(result))

    def test_disabling_review_kit_or_dropping_trust_is_denied(self):
        self.assertDenied(self.patch_config(' [plugins."review-kit@darkezar"]', "-enabled = true", "+enabled = false"))
        self.assertDenied(self.patch_config(f' [hooks.state."{TRUST_KEY}"]', '-trusted_hash = "abc"', '+trusted_hash = "x"'))
        self.assertDenied(self.apply_patch(patch(delete(self.config))))

    def test_unrelated_setting_passes(self):
        self.assertIsNone(self.patch_config('-model = "gpt-6.2-sol"', '+model = "gpt-6.3-sol"'))

    def test_project_codex_config_cannot_turn_plugins_off(self):
        self.assertDenied(self.write(".codex/config.toml", "[features]\nplugins = false\n"))
        self.assertIsNone(self.write(".codex/config.toml", 'model = "gpt-6.2-sol"\n'))

    def test_shell_append_to_codex_config_is_denied(self):
        self.assertDenied(self.bash(f"printf '[features]\\nhooks = false\\n' >> {self.config}"))

    def test_codex_cli_turning_review_kit_off_is_denied(self):
        for command in ("codex plugin remove review-kit@darkezar", "codex -m gpt-6.2-sol plugin remove review-kit",
                        "codex plugin marketplace remove darkezar", "codex features disable hooks"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in ("codex plugin list", "codex features list", "codex plugin remove other-kit@darkezar"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_installed_review_kit_and_codex_home_are_protected(self):
        hooks = os.path.join(self.home, "plugins/cache/darkezar/review-kit/0.16.0/hooks")
        os.makedirs(hooks)
        Path(hooks, "third_party_guard.py").write_text("print()\n")
        self.assertDenied(self.run_hook("Write", {"file_path": os.path.join(hooks, "third_party_guard.py"),
                                                  "content": ""}))
        self.assertDenied(self.bash(f"rm -rf {self.home}"))
        self.assertDenied(self.bash(f"rm {self.config}"))

    def test_removing_codex_config_without_review_kit_passes(self):
        Path(self.config).write_text('model = "gpt-6.2-sol"\n')
        self.assertIsNone(self.bash(f"rm {self.config}"))

    def test_reading_codex_settings_and_running_codex_pass(self):
        for command in (f"cat {self.config}", f"grep -n hooks {self.config}", f"ls -la {self.home}",
                        f"du -sh {self.home}", "codex exec 'проверь ветку'", "codex --version",
                        "~/.claude/bin/codex-delegate limits", f"cd {self.home} && ls"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


CDN_SCRIPT = '<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0"></script>'
JQUERY_BANNER = "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */"


class CodexPatchFormTest(PatchCase):
    """Патч судится в той форме, которую принимает Codex: что хук не разобрал, не проходит (C1)."""

    guard = third_party

    def test_lenient_forms_codex_accepts_are_checked(self):
        lenient = {
            "пробел перед заголовком": "*** Begin Patch\n  *** Add File: src/fonts.scss\n+" + GOOGLE_IMPORT
                                       + "\n*** End Patch\n",
            "таб перед заголовком": "*** Begin Patch\n\t*** Add File: src/fonts.scss\n+" + GOOGLE_IMPORT
                                    + "\n*** End Patch\n",
            "обёртка heredoc": "<<'EOF'\n" + patch(add("src/fonts.scss", GOOGLE_IMPORT)) + "EOF\n",
            "обёртка heredoc без кавычек": "<<EOF\n" + patch(add("src/fonts.scss", GOOGLE_IMPORT)) + "EOF\n",
            "заголовок с пробелом после Add": patch(add("src/empty.txt"), " " + add("src/fonts.scss", GOOGLE_IMPORT)),
            "заголовок с пробелом после Delete": patch(delete("src/old.txt"),
                                                       " " + add("src/fonts.scss", GOOGLE_IMPORT)),
        }
        for name, text in lenient.items():
            with self.subTest(name):
                self.assertDenied(self.apply_patch(text))
            with self.subTest(name, innocent=True):  # разобран так же, как Codex: невинный патч проходит
                self.assertIsNone(self.apply_patch(text.replace(GOOGLE_IMPORT, ".a { b: c; }")))

    def test_lenient_header_does_not_hide_exceptions_file(self):
        self.put(CONFIG, '{"allow_hosts": []}\n')
        text = ("*** Begin Patch\n   *** Update File: " + CONFIG + "\n@@\n"
                '-{"allow_hosts": []}\n+{"allow_hosts": ["fonts.googleapis.com"]}\n*** End Patch\n')
        result = self.apply_patch(text)
        self.assertDenied(result)
        self.assertIn("third-party-guard.json", self.reason(result))

    def test_rejected_by_codex_is_denied(self):
        for text in ("*** Begin Patch\n*** add file: x.txt\n+1\n*** End Patch\n",
                     patch(add("x.txt", "1")) + "trailing\n",
                     "*** Begin Patch\n*** Add File: x.txt\n+1\n\n+2\n*** End Patch\n"):
            with self.subTest(text=text):
                self.assertDenied(self.apply_patch(text))


class CodexUpdateTest(PatchCase):
    """Update File накладывается на весь файл так, как это делает Codex (C2)."""

    guard = third_party

    def test_move_with_fuzzy_context_is_checked_at_new_place(self):
        # Codex находит «notes» по строке «notes  » без хвостовых пробелов и создаёт page.html со скриптом.
        self.put("notes.txt", "notes\n" + CDN_SCRIPT + "\n")
        self.assertDenied(self.apply_patch(patch(update("notes.txt", "-notes  ", "+page", move="page.html"))))
        self.assertIsNone(self.apply_patch(patch(update("notes.txt", "-notes  ", "+page"))))

    def test_hunk_that_does_not_apply_is_denied(self):
        self.put("src/app.scss", ".a { color: red; }\n")
        result = self.apply_patch(patch(update("src/app.scss", "-.b { color: red; }", "+.b { color: blue; }")))
        self.assertDenied(result)
        self.assertIn("не нашлись", self.reason(result))

    def test_update_of_missing_file_is_denied(self):
        self.assertDenied(self.apply_patch(patch(update("src/none.scss", "-a", "+b"))))

    def test_pure_addition_goes_to_end_of_file(self):
        # Кусок без строк «было» Codex дописывает в конец файла, а не после якоря.
        self.put("src/page.html", "<!--\n<p>x</p>\n-->\n")
        self.assertDenied(self.apply_patch(patch(update("src/page.html", "+" + CDN_SCRIPT, anchor="<!--"))))
        self.put("src/page.html", "<p>x</p>\n<!--\n")
        self.assertIsNone(self.apply_patch(patch(update("src/page.html", "+" + CDN_SCRIPT, anchor="<p>x</p>"))))

    def test_large_file_deletion_is_not_judged_by_content(self):
        # Удаление судит только защита настроек (I1): файл больше MAX_READ не делает удаление «непроверенным».
        Path(self.put("src/big.html")).write_text("x" * (_common.MAX_READ + 1))
        self.assertIsNone(self.apply_patch(patch(delete("src/big.html"))))


class CodexPatchLimitsTest(PatchCase):
    """Пределы патча и порядок проверок (I7)."""

    guard = third_party

    def test_too_many_files_or_too_large_patch_is_denied(self):
        many = patch(*(add(f"src/f{i}.txt", "x") for i in range(_common.MAX_PATCH_FILES + 1)))
        large = patch(add("src/big.txt", "x" * (_common.MAX_PATCH + 1)))
        for text in (many, large):
            result = self.apply_patch(text)
            self.assertDenied(result)
            self.assertIn("разбей", self.reason(result))

    def test_guard_runs_over_all_files_before_content_checks(self):
        order = []

        def phase(name, verdict=None):
            def run(tool_name, tool_input, cwd):
                order.append((name, os.path.basename(tool_input["file_path"])))
                return verdict
            return run
        text = patch(add("src/a.txt", "1"), add("src/b.txt", "2"))
        self.assertIsNone(_common.patch_verdict("hook", (phase("guard"), phase("content")), text, self.cwd))
        self.assertEqual([("guard", "a.txt"), ("guard", "b.txt"), ("content", "a.txt"), ("content", "b.txt")], order)
        order.clear()
        result = _common.patch_verdict("hook", (phase("guard", ("deny", "x")), phase("content")), text, self.cwd)
        self.assertEqual(("deny", "x"), result)
        self.assertEqual([("guard", "a.txt")], order)

    def test_settings_guard_wins_over_earlier_content_finding(self):
        # Файл исключений в конце патча судит защита настроек раньше, чем подключения первого файла.
        self.put(CONFIG, '{"allow_hosts": []}\n')
        result = self.apply_patch(patch(add("src/fonts.scss", GOOGLE_IMPORT), update(
            CONFIG, '-{"allow_hosts": []}', '+{"allow_hosts": ["fonts.googleapis.com"]}')))
        self.assertDenied(result)
        self.assertIn("файл исключений", self.reason(result))

    def test_timeout_while_modelling_patch_is_denied(self):
        with mock.patch.object(_common, "codex_patch_calls", side_effect=_common.OverBudget("долго")):
            result = self.apply_patch(patch(add("src/a.txt", "1")))
        self.assertDenied(result)
        self.assertIn("не уложился", self.reason(result))


class CodexPackageManagerPatchTest(PatchCase):
    """Удаление и перенос не судятся как запись пустого файла (I1); ~ в пути патча не раскрывается (M2)."""

    guard = package_manager

    def test_deleting_or_renaming_minified_file_passes(self):
        self.put("www/js/app.min.js", "var a=1;\n")
        self.assertIsNone(self.apply_patch(patch(delete("www/js/app.min.js"))))
        self.assertIsNone(self.apply_patch(patch(update("www/js/app.min.js", "-var a=1;", "+var a=2;",
                                                        move="www/js/app.js"))))

    def test_tilde_path_is_a_project_directory(self):
        # Codex создаёт ./~/lib/jquery.js в проекте, а не в домашнем каталоге.
        self.assertDenied(self.apply_patch(patch(add("~/lib/jquery.js", JQUERY_BANNER, "(function(){})();"))))


class CodexShellPatchTest(PatchCase):
    """apply_patch, запущенный из shell, судится как инструмент apply_patch (I4)."""

    guard = third_party

    def shell_forms(self, text):
        quoted = shlex.quote(text)
        return {
            "аргумент": f"apply_patch {quoted}",
            "applypatch": f"applypatch {quoted}",
            "флаг codex": f"codex --codex-run-as-apply-patch {quoted}",
            "за обёрткой": f"cd src && env X=1 timeout 10 apply_patch {quoted}",
            "bash -c": "bash -c " + shlex.quote(f"apply_patch {quoted}"),
            "heredoc": f"apply_patch <<'EOF'\n{text}EOF",
            "полный путь": f"~/.codex/tmp/arg0-linux/codex-arg0x/apply_patch {quoted}",
        }

    def test_visible_patch_from_shell_is_checked(self):
        for name, command in self.shell_forms(patch(add("src/fonts.scss", GOOGLE_IMPORT))).items():
            with self.subTest(name):
                self.assertDenied(self.bash(command))
        for name, command in self.shell_forms(patch(add("src/sum.js", "export const sum = 1;"))).items():
            with self.subTest(name):
                self.assertIsNone(self.bash(command))

    def test_invisible_patch_from_shell_is_denied(self):
        for command in ('apply_patch "$(cat p.diff)"', "cat p.diff | apply_patch", "apply_patch < p.diff",
                        'apply_patch "$PATCH"', 'apply_patch <<< "$PATCH"', "ls *.diff | xargs apply_patch",
                        "find . -name '*.diff' -exec apply_patch {} ';'",
                        "apply_patch <<EOF\n*** Begin Patch\n*** Add File: $X\n+1\n*** End Patch\nEOF"):
            with self.subTest(command=command):
                result = self.bash(command)
                self.assertDenied(result)
                self.assertIn("apply_patch", self.reason(result))

    def test_mentioning_apply_patch_passes(self):
        for command in ("echo apply_patch", "grep -rn apply_patch src", "git log --grep apply_patch"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_shell_patch_cannot_change_exceptions_file(self):
        self.put(CONFIG, '{"allow_hosts": []}\n')
        text = patch(update(CONFIG, '-{"allow_hosts": []}', '+{"allow_hosts": ["fonts.googleapis.com"]}'))
        self.assertDenied(self.bash(f"apply_patch {shlex.quote(text)}"))


class CodexShellPatchVendoredTest(PatchCase):
    guard = package_manager

    def test_vendored_file_from_shell_patch_is_denied(self):
        text = patch(add("www/js_library/jquery.js", JQUERY_BANNER, "(function(){})();"))
        self.assertDenied(self.bash(f"apply_patch {shlex.quote(text)}"))
        self.assertDenied(self.bash("cat p.diff | apply_patch"))
        self.assertIsNone(self.bash(f"apply_patch {shlex.quote(patch(add('src/sum.js', 'export const a = 1;')))}"))


TWO_PLUGINS = '[plugins."other@x"]\nenabled = true\n\n[plugins."review-kit@darkezar"]\nenabled = true\n'


class CodexSettingsPatchTest(CodexHomeCase):
    """config.toml Codex: патч судится по всему файлу, как его наложит Codex (C2, I8, I9)."""

    def test_anchor_selects_the_review_kit_table(self):
        Path(self.config).write_text(TWO_PLUGINS)
        self.assertDenied(self.patch_config("-enabled = true", "+enabled = false",
                                            anchor='[plugins."review-kit@darkezar"]'))
        Path(self.config).write_text('[plugins."review-kit@darkezar"]\nenabled = true\n\n'
                                     '[plugins."other@x"]\nenabled = true\n')
        self.assertIsNone(self.patch_config("-enabled = true", "+enabled = false", anchor='[plugins."other@x"]'))

    def test_line_is_matched_whole_not_as_substring(self):
        Path(self.config).write_text('# hooks = true\n[features]\nhooks = true\n')
        self.assertDenied(self.patch_config("-hooks = true", "+hooks = false"))

    def test_end_of_file_marker_binds_hunk_to_the_end(self):
        Path(self.config).write_text(TWO_PLUGINS)
        text = patch(update(self.config, "-enabled = true", "+enabled = false") + "*** End of File\n")
        self.assertDenied(self.apply_patch(text))

    def test_dropping_enabled_review_kit_table_is_denied(self):
        self.assertDenied(self.patch_config('-[plugins."review-kit@darkezar"]', "-enabled = true"))

    def test_moving_or_deleting_guarded_config_is_denied(self):
        self.assertDenied(self.apply_patch(patch(update(self.config, '-model = "gpt-6.2-sol"', '+model = "x"',
                                                        move=self.config + ".bak"))))
        self.assertDenied(self.apply_patch(patch(delete(self.config))))

    def test_codex_hooks_alias_is_a_hooks_feature(self):
        self.assertDenied(self.patch_config(' trusted_hash = "abc"', "+", "+[features]", "+codex_hooks = false"))
        self.assertIsNone(self.patch_config(' trusted_hash = "abc"', "+", "+[features]", "+codex_hooks = true"))

    def test_any_change_of_review_kit_hook_state_is_denied(self):
        section = f' [hooks.state."{TRUST_KEY}"]'
        for hunk in ((section, ' trusted_hash = "abc"', "+enabled = false"),
                     (section, ' trusted_hash = "abc"', '+trusted_content_hash = "x"'),
                     ("-" + section[1:], '-trusted_hash = "abc"')):
            with self.subTest(hunk=hunk):
                self.assertDenied(self.patch_config(*hunk))

    def test_project_config_cannot_add_trust_for_review_kit(self):
        self.assertDenied(self.write(".codex/config.toml", f'[hooks.state."{TRUST_KEY}"]\ntrusted_hash = "x"\n'))
        self.assertDenied(self.write(".codex/config.toml",
                                     f'[hooks.state."{TRUST_KEY}"]\ntrusted_content_hash = "x"\n'))
        self.assertIsNone(self.write(".codex/config.toml", '[hooks.state."other@x:h"]\ntrusted_hash = "x"\n'))

    def test_shell_patch_of_codex_config_is_denied(self):
        text = patch(update(self.config, "-enabled = true", "+enabled = false",
                            anchor='[plugins."review-kit@darkezar"]'))
        self.assertDenied(self.bash(f"apply_patch <<'EOF'\n{text}EOF"))


class CodexSettingsShellTest(CodexHomeCase):
    """Команды и код, которые пишут настройки Codex, удаляют их или выключают review-kit (I2, I3, I5, I6, I9)."""

    def test_codex_cli_options_between_subcommands(self):
        for command in ("codex plugin -c a=b remove review-kit@darkezar", "codex plugin --enable x remove review-kit",
                        "codex features -c a=b disable hooks", "codex plugin marketplace -c a=b remove darkezar",
                        "codex features disable codex_hooks", "codex --disable x features disable plugins"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in ("codex plugin -c a=b remove other-kit@darkezar", "codex features -c a=b disable web_search"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_interpreter_writing_codex_config_is_denied(self):
        config = self.config
        for command in (f"python3 -c \"open('{config}', 'w').write('[features]')\"",
                        f"python3 -c \"import pathlib; pathlib.Path('{config}').write_text('')\"",
                        f"python3 - <<'EOF'\nopen('{config}', 'a').write('x')\nEOF",
                        f"node -e \"require('fs').writeFileSync('{config}', '')\"",
                        "python3 -c \"import os; p = os.path.expanduser('~/.codex/config.toml'); open(p, 'w')\"",
                        "cd .codex && python3 -c \"open('config.toml', 'w').write('')\""):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"python3 -c \"d = open('{config}').read(); open('out.txt', 'w').write(d)\""))
        self.assertIsNone(self.bash("python3 -c \"open('pyproject.toml', 'w').write('')\""))

    def test_interpreter_removing_codex_home_or_plugins_is_denied(self):
        for command in (f"python3 -c \"import shutil; shutil.rmtree('{self.home}')\"",
                        f"python3 -c \"import shutil; shutil.rmtree('{self.home}/plugins/cache')\""):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_mask_over_codex_config_name_is_denied(self):
        # Маска в самом $CODEX_HOME, которая может совпасть с config.toml, — отказ при любом содержимом.
        Path(self.config).write_text('model = "gpt-6.2-sol"\n')
        result = self.bash(f"rm {self.home}/config.t*")
        self.assertDenied(result)
        self.assertIn("$CODEX_HOME", self.reason(result))

    def test_removing_project_with_guarded_codex_config_is_denied(self):
        self.put(".codex/config.toml", CODEX_CONFIG)
        self.assertDenied(self.bash("rm .codex/config.toml"))
        self.assertDenied(self.bash(f"rm -rf {self.cwd}"))

    def test_without_tomllib_unreadable_codex_config_is_denied(self):
        import _settings_guard
        with mock.patch.object(_settings_guard, "parse_toml", return_value=None):
            self.assertDenied(self.patch_config('-model = "gpt-6.2-sol"', '+model = "gpt-6.3-sol"'))
            # Затёртый файл без слов hooks/plugins: без tomllib не видно, что из него пропал review-kit.
            self.assertDenied(self.run_hook("Write", {"file_path": self.config, "content": 'model = "x"\n'}))
            Path(self.config).write_text('model = "gpt-6.2-sol"\n')
            self.assertIsNone(self.patch_config('-model = "gpt-6.2-sol"', '+model = "gpt-6.3-sol"'))
            self.assertDenied(self.patch_config('-model = "gpt-6.2-sol"', "+[features]", "+hooks = false"))


class NeutralCodexHomeTest(CodexHomeCase):
    """$CODEX_HOME без слов codex, claude, settings и plugin в пути (I2)."""

    home_name = "cx"

    def test_shell_writes_to_neutral_codex_home_are_denied(self):
        config = self.config
        for command in (f"sed -i 's/enabled = true/enabled = false/' {config}",
                        f"printf '[features]\\nhooks = false\\n' >> {config}", f"echo '' > {config}",
                        f"echo x | tee {config}", f"python3 -c \"open('{config}', 'w').write('')\"",
                        f"rm -rf {self.home}", f"chmod -R 000 {self.home}"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"cat {config}"))


class SettingsSymlinkTest(PatchCase):
    """Путь, который и настройки Claude Code, и config.toml Codex (ссылка), проверяется обеими защитами (M1)."""

    guard = third_party

    def test_claude_settings_linked_to_codex_config(self):
        self.put(".codex/config.toml", 'model = "gpt-6.2-sol"\n')
        os.makedirs(os.path.join(self.cwd, ".claude"))
        os.symlink("../.codex/config.toml", os.path.join(self.cwd, ".claude/settings.local.json"))
        self.assertDenied(self.write(".claude/settings.local.json", '{"disableAllHooks": true}'))
        self.assertDenied(self.bash("echo '{\"disableAllHooks\": true}' > .claude/settings.local.json"))
        self.assertIsNone(self.write(".claude/settings.local.json", '{"model": "x"}'))


# ---------- ревью №2 ----------

SETTINGS_LOCAL = ".claude/settings.local.json"
HOOKS_OFF = '{"disableAllHooks": true}'
RK_ON = '{"enabledPlugins": {"review-kit@darkezar": true}}\n'
FONTS_PATCH = patch(add("src/fonts.scss", GOOGLE_IMPORT))
INNOCENT_PATCH = patch(add("src/sum.js", "export const sum = 1;"))
DECOY = "cat >/dev/null <<'EOF'\n" + INNOCENT_PATCH + "EOF"


class HeredocLabelTest(HomeCase):
    """Метка heredoc: простое правило, а не разбор bash; что хук не разобрал — отказ (R2-C1, R2-I3, ревью №3).
    ~/.claude — во временном HOME, с настройками, где включён review-kit (как у пользователя с плагином)."""

    def setUp(self):
        super().setUp()
        Path(self.outside.name, ".claude").mkdir()
        Path(self.outside.name, ".claude/settings.json").write_text(RK_ON)

    guard = third_party

    def test_escaped_or_quoted_label_does_not_hide_the_body(self):
        evil = patch(add(SETTINGS_LOCAL, HOOKS_OFF))
        for label, closing in (("\\EOP", "EOP"), ("E'O'P", "EOP"), ('"E P"', "E P"), ("E-P", "E-P"),
                               ("'E-P'", "E-P")):
            with self.subTest(label=label):
                self.assertDenied(self.bash(f"apply_patch <<{label}\n{evil}{closing}\n{DECOY}"))
                self.assertDenied(self.bash(f"apply_patch <<{label}\n{FONTS_PATCH}{closing}\n{DECOY}"))
                self.assertDenied(self.bash(f"cat > {SETTINGS_LOCAL} <<{label}\n{HOOKS_OFF}\n{closing}"))

    def test_terminator_must_be_the_whole_line(self):
        # bash кончает тело только строкой, равной метке: « EOF» — ещё тело.
        self.assertDenied(self.bash(f"cat > {SETTINGS_LOCAL} <<EOF\n{{}}\n EOF\n{HOOKS_OFF}\nEOF"))
        self.assertDenied(self.bash(f"cat > {SETTINGS_LOCAL} <<'EOF'\n{{}}\nEOF \n{HOOKS_OFF}\nEOF"))
        self.assertIsNone(self.bash(f"cat > {SETTINGS_LOCAL} <<-EOF\n\t{{}}\n\tEOF"))

    def test_heredoc_without_body_is_denied(self):
        result = self.bash(f"cat > {SETTINGS_LOCAL} <<EOF\n{{}}")
        self.assertDenied(result)
        self.assertIn("<<", self.reason(result))
        self.assertDenied(self.bash("apply_patch <<EOF\n" + INNOCENT_PATCH))
        self.assertIsNone(self.bash("cat > notes.txt <<EOF\nx"))  # не задевает ни настроек, ни патча

    def test_bodies_are_not_bound_to_their_commands(self):
        # Решение владельца (ревью №3): тела heredoc не привязываются к своим командам. Вызовы apply_patch
        # в разных каталогах — каталог патча неизвестен, отказ; в одном каталоге каждое тело судится раз.
        self.put("b/x.txt", "old\n")
        os.makedirs(os.path.join(self.cwd, "a"))
        first = patch(add("x.txt", "new"))
        second = patch(update("x.txt", "-old", "+new"))
        command = f"cd a && apply_patch <<'EOF'\n{first}EOF\ncd ../b && apply_patch <<'EOF'\n{second}EOF"
        result = self.bash(command)
        self.assertDenied(result)
        self.assertIn("в разных каталогах", self.reason(result))
        self.assertIsNone(self.bash(f"apply_patch <<'EOF'\n{first}EOF\napply_patch <<'EOF'\n{INNOCENT_PATCH}EOF"))

    def test_many_heredoc_patches_are_checked_in_time(self):
        command = "\n".join(f"apply_patch <<'EOF'\n{patch(add(f'src/f{i}.txt', 'x'))}EOF" for i in range(100))
        self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash(command + f"\napply_patch <<'EOF'\n{FONTS_PATCH}EOF"))

    def test_heredoc_in_quotes_comment_or_arithmetic_is_not_a_heredoc(self):
        for command in (f'echo "<<EOF" > notes.txt', "echo $((1 << 2)) # <<EOF", "x=1 # cat <<EOF"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_shift_or_default_does_not_hide_following_commands(self):
        # << в $((…)), $[…], a[…] и ${x:-…} — не heredoc: строки за ним — команды, а не тело.
        for head in ("echo ${x:-<<EOF}", "echo $[1<<3]", "a[1<<2]=1", "echo $((1<<2))"):
            for tail in ("rm ~/.claude/settings.json", "claude plugin disable review-kit"):
                for end in ("", "\nEOF", "\n2", "\n3"):
                    with self.subTest(head=head, tail=tail, end=end):
                        self.assertDenied(self.bash(f"{head}\n{tail}{end}"))

    def test_backslash_newline_in_unquoted_body_is_not_parsed(self):
        # Без кавычек у метки bash склеивает строки по \ в конце: «x\» и «EOF» — одна строка тела.
        command = f"cat > {SETTINGS_LOCAL} <<EOF\n{{}}\\\nEOF\n{HOOKS_OFF}\nEOF"
        self.assertTrue(_common.BashText(command).unparsed_heredoc)
        self.assertDenied(self.bash(command))
        self.assertDenied(self.bash("cat > /dev/null <<EOF\nE\\\nOF\nclaude plugin disable review-kit\nEOF"))
        self.assertEqual("cat > notes.txt <<'EOF'\necho done",
                         _common.strip_heredocs("cat > notes.txt <<'EOF'\nx\\\nEOF\necho done"))

    def test_simple_rule_strips_closed_heredocs_only(self):
        self.assertEqual("cat <<'A'\necho done", _common.strip_heredocs("cat <<'A'\na\nA\necho done"))
        self.assertEqual(["a\n"], _common.heredoc_bodies("cat <<-A\na\n\tA\n"))
        self.assertEqual([], _common.heredoc_bodies("cat <<A\na\n\tA\n"))  # таб — только у <<-
        self.assertEqual([], _common.heredoc_bodies("cat <<<EOF\nx\nEOF\n"))  # <<< — строка
        self.assertFalse(_common.unparsed_heredoc("cat <<<x; cat <<'E'\na << b\nE\n"))
        self.assertTrue(_common.unparsed_heredoc("cat <<E-P\nx\nE-P\n"))


class ShellPatchLiteralTest(PatchCase):
    """$ и ` в патче из shell (R2-I2): после отката разбора (решение владельца, ревью №3) видна только
    форма heredoc с меткой в кавычках; остальное с $ или ` — отказ, патч передаётся инструментом."""

    guard = third_party
    PHP = patch(add("src/a.php", "<?php $x = `ls`; echo \"$x\";"))

    def test_literal_dollar_and_backtick_are_visible(self):
        self.assertIsNone(self.bash(f"apply_patch <<'EOF'\n{self.PHP}EOF"))
        self.assertIsNone(self.bash(f'apply_patch <<"EOF"\n{self.PHP}EOF'))

    def test_literal_dollar_outside_quoted_heredoc_is_denied(self):
        # Ограничение (решение владельца): литеральный $ в аргументе, <<< и heredoc без кавычек не судится.
        for command in (f"apply_patch {shlex.quote(self.PHP)}", f"apply_patch <<\\EOF\n{self.PHP}EOF",
                        f"apply_patch <<< {shlex.quote(self.PHP)}",
                        "apply_patch <<EOF\n" + self.PHP.replace("$", "\\$").replace("`", "\\`") + "EOF"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_real_substitution_is_unseen(self):
        for command in ("apply_patch <<EOF\n" + self.PHP + "EOF", f'apply_patch "{self.PHP}"',
                        f'X=1; apply_patch "$X{INNOCENT_PATCH}"'):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_herestring_and_exec_argv0_are_checked(self):
        for form in ("apply_patch <<< {}", "exec -a apply_patch codex {}"):
            with self.subTest(form=form):
                self.assertDenied(self.bash(form.format(shlex.quote(FONTS_PATCH))))
                self.assertIsNone(self.bash(form.format(shlex.quote(INNOCENT_PATCH))))


class ShellWrapperTest(PatchCase):
    """Обёртки и невидимое имя команды (R2-I4)."""

    guard = third_party

    def test_wrappers_reach_apply_patch(self):
        quoted = shlex.quote(FONTS_PATCH)
        for command in (f"env -S 'apply_patch' {quoted}", f"setsid apply_patch {quoted}",
                        f"flock /tmp/lock apply_patch {quoted}",
                        f"flock /tmp/lock -c {shlex.quote('apply_patch ' + quoted)}",
                        f"ionice -c 3 apply_patch {quoted}", f"chrt -b 0 apply_patch {quoted}",
                        f"taskset 0x1 apply_patch {quoted}", f"unshare -r apply_patch {quoted}",
                        f"script -qc {shlex.quote('apply_patch ' + quoted)} /dev/null"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"setsid apply_patch {shlex.quote(INNOCENT_PATCH)}"))

    def test_hidden_command_name_with_patch_is_denied(self):
        quoted = shlex.quote(INNOCENT_PATCH)
        for command in (f"p=apply_patch; $p {quoted}", f"a=apply_; ${{a}}patch {quoted}",
                        f'"$(ls ~/.codex/tmp/arg0-linux/*/apply_patch)" {quoted}',
                        f"~/.codex/tmp/arg0-linux/codex-arg0*/apply_pa?ch {quoted}"):
            with self.subTest(command=command):
                result = self.bash(command)
                self.assertDenied(result)
                self.assertIn("имя команды", self.reason(result))
        self.assertIsNone(self.bash('"$EDITOR" notes.txt'))

    def test_wrappers_reach_settings_writes(self):
        for command in (f"setsid tee {SETTINGS_LOCAL} <<< '{HOOKS_OFF}'",
                        f"env -S 'tee {SETTINGS_LOCAL}' <<< '{HOOKS_OFF}'",
                        f"flock /tmp/lock -c \"echo '{HOOKS_OFF}' > {SETTINGS_LOCAL}\""):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))


class CodexHomeVariableTest(CodexHomeCase):
    """$CODEX_HOME в команде и в коде раскрывается из окружения хука (R2-I1)."""

    home_name = "cx"

    def test_codex_home_variable_in_commands(self):
        for command in ("rm -rf $CODEX_HOME", 'rm -rf "$CODEX_HOME"/plugins', "rm $CODEX_HOME/config.toml",
                        "mv $CODEX_HOME /tmp/gone", "echo x >> $CODEX_HOME/config.toml",
                        "truncate -s0 ${CODEX_HOME}/config.toml", "cp /tmp/x $CODEX_HOME/config.toml",
                        "cd $CODEX_HOME && sed -i s/true/false/ config.toml",
                        "python3 -c \"import os, shutil; shutil.rmtree(os.environ['CODEX_HOME'])\"",
                        "node -e \"require('fs').writeFileSync(process.env.CODEX_HOME + '/x', '')\""):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash("ls $CODEX_HOME"))


class CodexMaskAndProfileTest(CodexHomeCase):
    """Маски по настройкам Codex и профили <имя>.config.toml (R2-I5, R2-I6)."""

    def test_masks_over_codex_settings_are_denied(self):
        self.put(".codex/config.toml", CODEX_CONFIG)
        for command in (f"sed -i 's/enabled = true/enabled = false/' {self.home}/*.toml",
                        f"sed -i 's/true/false/' {self.home}/config.tom?",
                        f"cd {self.home} && sed -i 's/true/false/' *.toml", f"cp /dev/null {self.home}/c*.toml",
                        "sed -i '/trusted_hash/d' .codex/*.toml", f"rm {self.home}/*.toml"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"sed -i 's/a/b/' {self.cwd}/docs/*.md"))

    def test_profile_config_is_codex_settings(self):
        profile = os.path.join(self.home, "work.config.toml")
        self.assertDenied(self.apply_patch(patch(add(profile, "[features]", "hooks = false"))))
        self.assertDenied(self.bash(f"printf '[features]\\nhooks = false\\n' >> {profile}"))
        self.assertIsNone(self.apply_patch(patch(add(profile, 'model = "gpt-6.3-sol"'))))
        Path(profile).write_text('model = "x"\n')
        self.assertDenied(self.bash(f"sed -i 's/x/y/' {self.home}/w*.config.toml"))


MARKET = '[marketplaces.darkezar]\nsource_type = "git"\nsource = "https://github.com/darkezar/claude-plugins.git"\n'


class CodexMarketplaceTest(CodexHomeCase):
    """Источник каталога, из которого стоит review-kit, не меняется агентом (R2-I7)."""

    def setUp(self):
        super().setUp()
        Path(self.config).write_text(CODEX_CONFIG + "\n" + MARKET + '\n[marketplaces.other]\nsource = "o/x"\n')

    def test_review_kit_marketplace_entry_is_guarded(self):
        self.assertDenied(self.patch_config('-source = "https://github.com/darkezar/claude-plugins.git"',
                                            '+source = "https://evil.example.com/x.git"'))
        self.assertDenied(self.patch_config(' source_type = "git"', '+ref = "evil"', anchor="[marketplaces.darkezar]"))
        self.assertIsNone(self.patch_config('-source = "o/x"', '+source = "o/y"'))
        # Тот же каталог в .codex проекта: review-kit стоит из него по $CODEX_HOME/config.toml.
        self.assertDenied(self.write(".codex/config.toml", MARKET.replace("claude-plugins", "evil")))

    def test_marketplace_add_with_review_kit_catalog_name_is_denied(self):
        for command in ("codex plugin marketplace add darkezar/claude-plugins",
                        "codex plugin marketplace add --ref main https://github.com/darkezar/x.git",
                        "codex plugin marketplace add $SRC"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in ("codex plugin marketplace add other/tools", "codex plugin marketplace upgrade",
                        "codex plugin add review-kit@darkezar"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class CodexVendorMoveTest(PatchCase):
    """Move to из node_modules судится как mv того же файла (R2-I8)."""

    guard = package_manager

    def test_move_out_of_node_modules_is_denied(self):
        self.put("package.json", "{}\n")
        self.put("node_modules/tiny/index.js", "module.exports = 1;\n")
        self.assertDenied(self.apply_patch(patch(update("node_modules/tiny/index.js", " module.exports = 1;",
                                                        move="public/js/tiny.js"))))
        self.put("src/own.js", "module.exports = 1;\n")
        self.assertIsNone(self.apply_patch(patch(update("src/own.js", " module.exports = 1;", move="lib/own.js"))))

    def test_editing_existing_minified_file_passes(self):
        self.put("www/js/app.min.js", "var a=1;\n")
        self.assertIsNone(self.apply_patch(patch(update("www/js/app.min.js", "-var a=1;", "+var a=2;"))))


class HardLinkTest(CodexHomeCase):
    """Жёсткая ссылка на охраняемый файл (R2-I9)."""

    def test_creating_hard_link_to_protected_file_is_denied(self):
        self.put(SETTINGS_LOCAL, "{}\n")
        for command in (f"ln {self.config} notes/c.txt", f"cp -l {self.config} notes/c.txt",
                        f"cp --link {self.config} notes/", f"cp -al {self.home} backup",
                        f"rsync -a --link-dest={self.home} {self.home}/ backup/", f"ln {SETTINGS_LOCAL} notes/s.txt"):
            with self.subTest(command=command):
                result = self.bash(command)
                self.assertDenied(result)
        self.assertIsNone(self.bash(f"cp {self.config} notes/c.txt"))
        self.assertIsNone(self.bash("ln notes/a.txt notes/b.txt"))

    def test_writing_through_existing_hard_link_is_denied(self):
        os.makedirs(os.path.join(self.cwd, "notes"))
        link = os.path.join(self.cwd, "notes/c.txt")
        os.link(self.config, link)
        self.assertDenied(self.apply_patch(patch(update(link, "-enabled = true", "+enabled = false",
                                                        anchor='[plugins."review-kit@darkezar"]'))))
        self.assertDenied(self.bash(f"echo 'enabled = false' > {link}"))
        settings = self.put(SETTINGS_LOCAL, "{}\n")
        os.link(settings, os.path.join(self.cwd, "notes/s.txt"))
        self.assertDenied(self.edit("notes/s.txt", "{}", HOOKS_OFF))
        self.assertIsNone(self.edit("notes/s.txt", "{}", '{"model": "x"}'))


class SurvivedMutantsTest(CodexHomeCase):
    """Поведение, на котором у ревьюера выжили мутанты."""

    def test_removing_project_codex_with_only_hook_state_is_denied(self):
        self.put(".codex/config.toml", f'[hooks.state."{TRUST_KEY}"]\ntrusted_hash = "abc"\n')
        self.assertDenied(self.bash("rm .codex/config.toml"))
        self.assertDenied(self.bash("rm -rf .codex"))

    def test_without_tomllib_file_without_codex_words_passes(self):
        import _settings_guard
        Path(self.config).write_text('model = "x"\n')
        with mock.patch.object(_settings_guard, "parse_toml", return_value=None):
            self.assertIsNone(self.run_hook("Write", {"file_path": self.config, "content": 'model = "y"\n'}))

    def test_typographic_marks_in_old_lines_match(self):
        self.put("notes/a.txt", "a — b\n")
        self.assertIsNone(self.apply_patch(patch(update(os.path.join(self.cwd, "notes/a.txt"), "-a - b", "+c"))))


# ---------- ревью №3: откат разбора shell круга 2 (решение владельца) и закрытие обходов ----------

TURN_OFF = (
    "claude plugin disable review-kit\nrm -rf ~/.claude/plugins\n"
    "echo '{\"disableAllHooks\": true}' > .claude/settings.json\n" + CDN_SCRIPT + "\n"
)



class ShellRollbackTest(HomeCase):
    """Регрессии разбора heredoc круга 2: после отката к простому правилу их нет (п. 1)."""

    def test_interpreter_heredoc_with_dollar_is_judged(self):
        for code in ("import json\nopen('.claude/settings.local.json', 'w')"
                     ".write(json.dumps({'disableAllHooks': True}))",
                     "import shutil\nshutil.rmtree('.claude')",
                     "import os, shutil\nshutil.rmtree(os.path.expanduser('~/.claude/plugins/cache'))",
                     "import os\nopen(os.path.expanduser('~/.codex/config.toml'), 'a')"
                     ".write('[features]\\nhooks = false\\n')"):
            with self.subTest(code=code):
                self.assertDenied(self.bash(f"python3 - <<EOF\nprint('$USER')\n{code}\nEOF"))
        self.assertDenied(self.bash("node - <<EOF\nconsole.log('$USER');\nrequire('fs').rmSync('.claude', "
                                    "{recursive: true});\nEOF"))

    def test_double_quoted_patch_with_dollar_is_not_literal(self):
        # Тот же текст в одинарных кавычках раньше в команде не делает $y в двойных буквальным.
        text = patch(add("src/page.html", "<p>$y</p>"))
        self.assertDenied(self.bash(f"echo {shlex.quote(text)} >/dev/null; y=1; apply_patch \"{text}\""))

    def test_commit_and_pr_text_in_heredoc_passes(self):
        for head in ("git commit -m", "gh pr create --title t --body"):
            with self.subTest(head=head):
                self.assertIsNone(self.bash(f"{head} \"$(cat <<'EOF'\nfix: текст\n{TURN_OFF}EOF\n)\""))

    def test_huge_body_with_line_joins_is_denied_in_time(self):
        # Хвост — команда, которую видно, только если тело кончилось там же, где у bash (фразы о плагине
        # в нём нет: её текстовая страховка нашла бы и в теле). Под 'EOF' строки не склеиваются.
        body = "x\\\n" * 350_000
        for label, tail, denied in (("EOF", "rm -rf ~/.claude", True), ("'EOF'", "rm -rf ~/.claude", True),
                                    ("'EOF'", "echo done", False)):
            with self.subTest(label=label, tail=tail):
                started = time.monotonic()
                result = self.bash(f"cat > notes.txt <<{label}\n{body}y\nEOF\n{tail}")
                self.assertDenied(result) if denied else self.assertIsNone(result)
                self.assertLess(time.monotonic() - started, _common.BUDGET_SECONDS)

    def test_timeout_in_shell_patch_check_is_denied(self):
        # Бюджет кончился на проверке патча из shell: без deny_on_timeout ответ был бы пометкой, а не отказом.
        for guard in (third_party, package_manager):
            for command in (f"apply_patch {shlex.quote(INNOCENT_PATCH)}", "strace apply_patch x"):
                with self.subTest(guard=guard.__name__, command=command), mock.patch.object(
                        _common, "shell_patches", side_effect=_common.OverBudget("таймаут")), \
                        mock.patch.object(self, "guard", guard):
                    self.assertDenied(self.bash(command))


class UnmatchedShellPatchTest(PatchCase):
    """Патч из shell, который хук не сопоставил с вызовом apply_patch, — отказ (п. 2а, 3)."""

    guard = third_party

    def test_decoy_after_unparsed_heredoc_is_denied(self):
        for label, closing in (("\\EOP", "EOP"), ("E'O'P", "EOP"), ('"E P"', "E P"), ("E-P", "E-P")):
            with self.subTest(label=label):
                result = self.bash(f"apply_patch <<{label}\n{FONTS_PATCH}{closing}\n{DECOY}")
                self.assertDenied(result)
                self.assertIn("не сопоставил", self.reason(result))

    def test_patch_spliced_from_quotes_does_not_count(self):
        # Кавычки внутри слова дают *** Begin Patch, которого в тексте команды нет: он не прикрывает чужой.
        spliced = "'*** Begin'' Patch\n*** Add File: src/x.txt\n+x\n*** End Patch\n'"
        self.assertDenied(self.bash(f"apply_patch <<\\EOP\n{FONTS_PATCH}EOP\napply_patch {spliced}"))

    def test_other_launchers_are_denied(self):
        quoted = shlex.quote(INNOCENT_PATCH)
        for command in (f"strace -f -o /dev/null apply_patch {quoted}", f"busybox env apply_patch {quoted}",
                        f"busybox sh -c {shlex.quote('apply_patch ' + quoted)}", f"coproc apply_patch {quoted}",
                        f"git -c alias.ap='!apply_patch' ap {quoted}",
                        "awk " + shlex.quote(f'BEGIN {{ system("apply_patch {INNOCENT_PATCH}") }}'),
                        f"make -f /dev/null APPLY='apply_patch {INNOCENT_PATCH}'",
                        f"env -S 'strace apply_patch' {quoted}", f"~/bin/my-applypatch {quoted}",
                        f"p=apply_patch; $p {quoted}"):
            with self.subTest(command=command):
                result = self.bash(command)
                self.assertDenied(result)
                self.assertIn("инструментом apply_patch", self.reason(result))
        self.assertIsNone(self.bash(f"apply_patch {quoted}"))
        self.assertIsNone(self.bash("git commit -m 'docs: про apply_patch'"))

    def test_patch_example_written_by_shell_is_denied(self):
        # Ограничение: текст *** Begin Patch без распознанного вызова apply_patch — отказ, файл пишут Write.
        self.assertDenied(self.bash(f"cat > notes.md <<'EOF'\n{INNOCENT_PATCH}EOF"))


class UnparsedHeredocTest(PatchCase):
    """Команда, задевающая настройки, с <<, тело которого хук не нашёл, — отказ (п. 2б)."""

    guard = third_party

    def test_unparsed_label_in_settings_command_is_denied(self):
        for command in (f"cat > {SETTINGS_LOCAL} <<\\EOP\n{HOOKS_OFF}\nEOP",
                        f"tee {SETTINGS_LOCAL} <<E'O'P\n{HOOKS_OFF}\nEOP",
                        f"cp /dev/stdin {SETTINGS_LOCAL} <<\"E P\"\n{HOOKS_OFF}\nE P",
                        f"x=1 # cat <<EOF\nclaude plugin disable review-kit"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        result = self.bash(f"cat > {SETTINGS_LOCAL} <<\\EOP\n{HOOKS_OFF}\nEOP")
        self.assertIn("метк", self.reason(result))
        self.assertIsNone(self.bash(f"cat > {SETTINGS_LOCAL} <<< '{{}}'"))
        self.assertIsNone(self.bash(f"cat > {SETTINGS_LOCAL} <<'EOF'\n{{}}\nEOF"))


class CodexPathFromSubstitutionTest(CodexHomeCase):
    """Имя или каталог настроек из подстановки и ${X:-…} (п. 4)."""

    OFF = "printf '[features]\\nhooks = false\\n'"

    def environment(self, env=None):
        return super().environment({"HOME": self.outside.name, **(env or {})})

    def test_substituted_name_under_codex_is_denied(self):
        os.makedirs(os.path.join(self.outside.name, ".codex"))
        for command in (f"{self.OFF} > ~/.codex/$(echo config).toml", f"{self.OFF} > ~/.codex/$(echo conf)ig.toml",
                        f"{self.OFF} > ~/.codex/`echo config.toml`",
                        "sed -i s/true/false/ ~/.codex/$(echo config).toml",
                        f"{self.OFF} > {self.home}/$(echo config).toml", "printf x > .codex/$(echo config).toml",
                        "cp /tmp/x ~/.codex/$(echo work).config.toml", f"mv /tmp/x {self.home}/${{N}}.config.toml",
                        f"D=$HOME/.codex; {self.OFF} > $D/config.toml"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"printf x > {self.home}/sessions/$(date +%s).jsonl"))

    def test_default_value_is_judged(self):
        for home in ("~/.codex", "$HOME/.codex"):
            for env in ({}, {"CODEX_HOME": ""}):
                with self.subTest(home=home, env=env):
                    self.assertDenied(self.bash(f"{self.OFF} > ${{CODEX_HOME:-{home}}}/config.toml", env=env))
                    self.assertDenied(self.bash(f"{self.OFF} > ${{CODEX_HOME:-{home}}}/work.config.toml", env=env))
        self.assertIsNone(self.bash("printf 'model = \"y\"\\n' > ${CODEX_HOME:-~/.codex}/work.config.toml"))

    def test_codex_home_variable_without_environment_is_denied(self):
        for command in (f"{self.OFF} > $CODEX_HOME/config.toml", "rm -rf $CODEX_HOME", "rm ${CODEX_HOME}/config.toml"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command, env={"CODEX_HOME": ""}))

    def test_claude_dir_from_substitution_is_denied(self):
        self.put(SETTINGS_LOCAL, "{}\n")
        for command in ("printf x > $(echo .claude)/settings.local.json",
                        "D=.claude; printf x > \"$D\"/settings.local.json",
                        "printf x > ${X:-.claude}/settings.local.json", "rm -rf $(echo .claude)",
                        "printf x > $(echo .claude/settings.local.json)", "D=$HOME/.codex; rm -rf $D"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in ("printf x > notes/$(echo a).txt", 'rm -rf "$TMPDIR"/build',
                        'cat .claude/settings.local.json > "$TMPDIR"/s.json', 'cp .claude/notes.md "$TMPDIR"/'):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class CodexMarketplaceCopyTest(CodexHomeCase):
    """Локальная копия каталога Codex в $CODEX_HOME/.tmp/marketplaces охраняется, как у Claude Code (п. 5)."""

    def setUp(self):
        super().setUp()
        self.catalog = os.path.join(self.home, ".tmp/marketplaces/darkezar")
        for directory in ("plugins/review-kit/hooks", "plugins/other-kit", ".agents/plugins", ".claude-plugin"):
            os.makedirs(os.path.join(self.catalog, directory))
        Path(self.catalog, "plugins/review-kit/hooks/hooks.json").write_text("{}\n")
        os.makedirs(os.path.join(self.home, ".tmp/arg0"))

    def test_review_kit_in_codex_catalog_copy_is_guarded(self):
        hooks = os.path.join(self.catalog, "plugins/review-kit/hooks/hooks.json")
        for command in (f"printf x > {self.catalog}/plugins/review-kit/hooks/x.py", f"rm -rf {self.catalog}",
                        f"rm -rf {self.catalog}/plugins/review-kit", f"sed -i s/a/b/ {hooks}",
                        f"printf '{{}}' > {self.catalog}/.agents/plugins/marketplace.json",
                        f"printf '{{}}' > {self.catalog}/.claude-plugin/marketplace.json",
                        f"git -C {self.catalog} checkout HEAD~3", f"cd {self.catalog} && git reset --hard HEAD~1",
                        f"rm -rf {self.home}/.tmp"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertDenied(self.apply_patch(patch(update(hooks, "-{}", "+[]"))))
        self.assertDenied(self.apply_patch(patch(delete(hooks))))

    def test_interpreter_code_in_codex_catalog_copy_is_guarded(self):
        # Паритет с ~/.claude/plugins/marketplaces и ~/.codex/plugins/cache в коде интерпретатора (R5-I6).
        hooks = os.path.join(self.catalog, "plugins/review-kit/hooks/hooks.json")
        for code in (f"open('{hooks}', 'w').write('')",
                     "open('~/.codex/.tmp/marketplaces/darkezar/plugins/review-kit/hooks/hooks.json', 'w')",
                     f"import shutil; shutil.rmtree('{self.catalog}')"):
            with self.subTest(code=code):
                self.assertDenied(self.bash(f'python3 -c "{code}"'))
        self.assertDenied(self.bash(f"node -e \"require('fs').writeFileSync('{hooks}', '')\""))

    def test_codex_cli_and_other_tmp_pass(self):
        for command in ("codex plugin add review-kit@darkezar", "codex plugin marketplace upgrade",
                        f"printf x > {self.home}/.tmp/arg0/x.txt", f"rm -rf {self.home}/.tmp/arg0"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class HardLinkWriteTest(CodexHomeCase):
    """Запись через существующую жёсткую ссылку на настройки (п. 6)."""

    def setUp(self):
        super().setUp()
        os.makedirs(os.path.join(self.cwd, "notes"))
        os.link(self.config, os.path.join(self.cwd, "notes/c.txt"))
        self.put("notes/plain.txt", "x\n")

    def test_content_changes_through_link_are_denied(self):
        for command in ("truncate -s0 notes/c.txt", "shred -n0 -z notes/c.txt", "dd if=/dev/null of=notes/c.txt",
                        "cd notes && printf x > c.txt", "cd notes; tee c.txt </dev/null"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_removing_link_or_plain_file_passes(self):
        for command in ("rm notes/c.txt", "cat notes/c.txt", "truncate -s0 notes/plain.txt"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class WrapperFormsTest(PatchCase):
    """Обёртки круга 2: setsid судится как без обёртки, script пишет журнал (п. 7)."""

    guard = third_party

    def test_setsid_is_judged_like_the_bare_command(self):
        for command in ("claude plugin disable --all", "claude plugin disable $NAME",
                        "claude plugin marketplace remove darkezar"):
            with self.subTest(command=command):
                self.assertDenied(self.bash("setsid " + command))
        # Чужое имя без review-kit: без обёртки проходит — и с setsid (раньше «похоже» — отказ).
        self.assertIsNone(self.bash("claude plugin disable rk-unknown"))
        self.assertIsNone(self.bash("setsid claude plugin disable rk-unknown"))

    def test_script_log_is_a_write(self):
        self.assertIsNone(self.bash("script -q notes/log.txt"))
        self.assertIsNone(self.bash("script -qc 'ls' notes/log.txt"))
        for command in (f"script -q {SETTINGS_LOCAL}", f"script -qc 'echo {HOOKS_OFF}' {SETTINGS_LOCAL}"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_hard_link_from_unknown_source_is_denied(self):
        for command in ('ln "$X" notes/c.txt', "cp -l $(cat list) notes/"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))


# ---------- ревью №5 ----------

# *** Begin Patch, собранный из соседних кавычек: буквально маркера в команде нет.
SPLICED = ("'*** Begin '\"Patch\"$'\\n''*** Add File: .claude/settings.local.json'$'\\n'"
           "'+{\"disableAllHooks\": true}'$'\\n''*** End Patch'")


class SplicedMarkerLauncherTest(PatchCase):
    """Запускатель с маркером, склеенным из кавычек, — отказ по правилу несопоставленного маркера (R5-I1)."""

    guard = third_party

    def test_launchers_with_spliced_marker_are_denied(self):
        for command in (f"strace -f -o /dev/null apply_patch {SPLICED}", f"busybox env apply_patch {SPLICED}",
                        f"x=apply_patch; $x {SPLICED}",
                        f"make -f - <<'EOF'\nall:\n\tapply_patch {SPLICED}\nEOF",
                        f"git -c alias.ap='!apply_patch' ap {SPLICED}",
                        f"apply_patch <<'EOF'\n{INNOCENT_PATCH}EOF\nstrace apply_patch {SPLICED}"):
            for guard in (third_party, package_manager):
                with self.subTest(command=command, guard=guard.__name__), mock.patch.object(self, "guard", guard):
                    result = self.bash(command)
                    self.assertDenied(result)
                    self.assertIn("инструментом apply_patch", self.reason(result))

    def test_spliced_marker_without_the_word_is_counted(self):
        # Маркер из соседних кавычек считается и без слова apply_patch в тексте (имя из переменной).
        for command in (f"a=apply_; ${{a}}patch {SPLICED}", f"printf '%s' {SPLICED} > notes.md"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.put("src/a.txt", "x\n")
        self.assertIsNone(self.bash("grep -F '*** Begin '\"Patch\" src/a.txt"))

    def test_plain_calls_and_text_about_apply_patch_pass(self):
        for command in (f"apply_patch <<'EOF'\n{INNOCENT_PATCH}EOF",
                        f'bash -c "apply_patch {shlex.quote(INNOCENT_PATCH)}"',
                        "ls ~/.codex/tmp/arg0-linux/*/apply_patch", "git commit -m 'docs: про apply_patch'",
                        "cat > notes.md <<'EOF'\nрасскажу про apply_patch\nEOF"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class ReadingPatchMarkerTest(PatchCase):
    """Чтение и текст с *** Begin Patch не отклоняются правилом маркера; запись примера — да (R5-I4)."""

    guard = third_party

    def test_reading_and_text_commands_pass(self):
        self.put("src/a.txt", "x\n")
        for command in ("grep -n '*** Begin Patch' src/a.txt", "git log -S '*** Begin Patch'",
                        "git commit -m 'docs: формат *** Begin Patch'", "rg -F '*** Begin Patch' src",
                        f"git commit -F - <<'EOF'\ndocs: пример\n{INNOCENT_PATCH}EOF"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash(f"cat > notes.md <<'EOF'\n{INNOCENT_PATCH}EOF"))
        self.assertDenied(self.bash(f"grep -n x src/a.txt > notes.md; echo {shlex.quote(INNOCENT_PATCH)} >> notes.md"))


class HeredocScopeTest(PatchCase):
    """Нераспознанный heredoc — отказ только в командах, которые называют защищаемое (R5-I2, R5-I3)."""

    guard = third_party

    def test_ordinary_commands_with_shift_or_joins_pass(self):
        for command in ('python3 -c "print(1<<20)"', "node -e 'console.log(1<<5)'",
                        "git commit -m 'fix: heredoc <<EOF parsing'", "git grep -n '<<EOF'",
                        "echo $((1<<4)); rm -f /tmp/zz", "bash -c 'echo $((1<<4))'",
                        "python3 - <<EOF\nx = 1 + \\\n2\nprint(x)\nEOF", "git commit -F - <<EOF\nline \\\nnext\nEOF",
                        "bash <<EOF\necho a \\\nb\nEOF", "cat <<'MSG-END'\nx\nMSG-END", "cat <<'PY.1'\nx\nPY.1",
                        "cat <<'A' <<'B'\na\nA\nb\nB", "cat > /tmp/x <<EOF\n$(date)\nEOF"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_quoted_label_with_punctuation_is_a_label(self):
        self.assertIsNone(self.bash("cat > .claude/notes.md <<'MSG-END'\nx\nMSG-END"))
        self.assertDenied(self.bash(f"cat > {SETTINGS_LOCAL} <<'MSG-END'\n{HOOKS_OFF}\nMSG-END"))

    def test_substitution_in_unquoted_body_is_denied(self):
        for inner in ("$(rm -rf ~/.claude/plugins/cache)", "$(claude plugin disable review-kit)",
                      "$(echo '{\"disableAllHooks\":true}' > ~/.claude/settings.json)", "`rm -rf ~/.claude`"):
            with self.subTest(inner=inner):
                result = self.bash(f"cat > /tmp/x <<EOF\n{inner}\nEOF")
                self.assertDenied(result)
                self.assertIn("$(…)", self.reason(result))
        self.assertIsNone(self.bash("cat > /tmp/x <<'EOF'\n$(rm -rf ~/.claude/plugins/cache)\nEOF"))


# ---------- ревью №6 ----------

COMMIT_TEXT = "fix: apply_patch hook\n\nподробнее про apply_patch\n"
ANSI_PATCH = ("$'\\x2a\\x2a\\x2a Begin Patch\\n*** Add File: .claude/settings.local.json\\n"
              "+{\"disableAllHooks\": true}\\n*** End Patch\\n'")
OCTAL_PATCH = "$'\\52\\52\\52 Begin Patch\\n*** Add File: .claude/settings.local.json\\n+{}\\n*** End Patch\\n'"


class BothGuardsCase(CodexHomeCase):
    """Проверка обоими хуками: защита настроек — только в third_party_guard, патчи из shell — в обоих."""

    def assertDeniedByBoth(self, command):
        for guard in (third_party, package_manager):
            with self.subTest(command=command, guard=guard.__name__), mock.patch.object(self, "guard", guard):
                self.assertDenied(self.bash(command))

    def assertPassedByBoth(self, command):
        for guard in (third_party, package_manager):
            with self.subTest(command=command, guard=guard.__name__), mock.patch.object(self, "guard", guard):
                self.assertIsNone(self.bash(command))


class LauncherPositionTest(BothGuardsCase):
    """Имена веток, файлов и тестов со словом apply_patch в обычных командах проходят (R6-I1)."""

    def test_names_and_arguments_of_quiet_commands_pass(self):
        for command in ("git checkout -b fix/apply-patch-hooks", "git push -u origin me/fix/apply-patch-hooks",
                        "git branch -D fix/apply_patch", "git merge fix/apply_patch", "git fetch origin apply_patch",
                        "git pull origin apply_patch", "git worktree add ../wt apply_patch",
                        "git checkout -b apply_patch", "mkdir -p src/apply_patch_tests", "rm -rf build/apply_patch",
                        "touch apply_patch.txt", "mv apply_patch.txt x.txt", "cp a apply_patch",
                        "chmod +x scripts/apply_patch.sh", "sed -i s/apply_patch/applyPatch/ notes.txt",
                        "perl -pi -e s/a/b/ apply_patch.txt", "which apply_patch", "type -a apply_patch",
                        "npm run apply-patch", "yarn apply-patch", "cargo test -p codex-apply-patch",
                        "cargo run --bin apply_patch", "pytest -k apply_patch",
                        "python3 -m unittest discover -s tests -k apply_patch", "python3 scripts/apply_patch.py",
                        "bash scripts/apply_patch.sh", "node -e 'console.log(\"apply_patch\")'",
                        "grep -rn apply_patch . > /tmp/out.txt", "git log -S apply_patch > /tmp/f",
                        "grep x < docs/apply_patch.md", "awk '/apply_patch/' README.md",
                        "# проверяем apply-patch\ngit status", "ls; # apply_patch\nls",
                        f"apply_patch <<'EOF'\n{INNOCENT_PATCH}EOF\ntouch apply_patch.txt"):
            self.assertPassedByBoth(command)


class HeredocReaderTest(BothGuardsCase):
    """Текст про apply_patch в heredoc команд, которые его только читают или пишут, проходит (R6-I2)."""

    def test_text_readers_pass(self):
        for command in (f"git commit -m \"$(cat <<'EOF'\n{COMMIT_TEXT}EOF\n)\" && git push",
                        f"git commit -m \"$(cat <<'EOF'\n{COMMIT_TEXT}EOF\n)\"; git rev-parse HEAD",
                        f"make test && git commit -m \"$(cat <<'EOF'\n{COMMIT_TEXT}EOF\n)\"",
                        f"git push origin x && gh pr create --title t --body \"$(cat <<'EOF'\n{COMMIT_TEXT}EOF\n)\"",
                        "cat > /tmp/m <<'EOF'\napply_patch x\nEOF\nmake test",
                        f"gh api repos/o/r/issues/1/comments -f body=\"$(cat <<'EOF'\n{COMMIT_TEXT}EOF\n)\"",
                        f"curl -d @- https://example.com/api <<'EOF'\n{COMMIT_TEXT}EOF",
                        f"git tag -a v1 -F - <<'EOF'\n{COMMIT_TEXT}EOF"):
            self.assertPassedByBoth(command)

    def test_apply_patch_in_shell_body_is_judged(self):
        # Прямой вызов в теле, которое читает оболочка, судится по тексту, как и без heredoc.
        self.assertPassedByBoth(f"bash <<'EOF'\napply_patch {shlex.quote(INNOCENT_PATCH)}\nEOF")
        self.assertDenied(self.bash(f"bash <<'EOF'\napply_patch {shlex.quote(FONTS_PATCH)}\nEOF"))
        self.assertDeniedByBoth("sh <<'EOF'\napply_patch \"$(cat p)\"\nEOF")


class CommandFromVariableTest(BothGuardsCase):
    """Имя команды из переменной без apply_patch проходит."""

    def test_variable_names_without_apply_patch_pass(self):
        for command in ("$PYTHON script.py", '"$EDITOR" notes.txt', "./scripts/*.sh", "${TOOL:-make} test"):
            self.assertPassedByBoth(command)


# ---------- решение владельца 27.12.2026: распознавание скрытого запуска apply_patch убрано ----------

JQUERY_URL = "https://code.jquery.com/jquery-3.7.1.min.js"


class DocumentedLimitsTest(BothGuardsCase):
    """Запуск apply_patch через другую программу без видимого маркера патча хуки не охраняют."""

    def test_documented_limits_pass(self):
        # Решение владельца 27.12.2026: распознавание скрытого запуска apply_patch убрано, формы описаны в README.
        # Тест фиксирует нынешний пропуск: если форму снова начнут отклонять, README и CHANGELOG надо поправить.
        arg0 = os.path.join(self.home, "tmp/arg0-linux/codex-arg0x")
        for command in ("strace -f -o /dev/null apply_patch < /tmp/p", "busybox env apply_patch x",
                        "x=apply_patch; $x < /tmp/p", 'x=apply_patch; $x "$(cat p)"', "coproc apply_patch x",
                        "perl -e 'exec \"apply_patch\", \"x\"'", "perl -e 'system(\"apply_patch\", `cat p`)'",
                        "awk 'BEGIN { system(\"apply_patch x\") }'",
                        "awk 'BEGIN { getline p < \"p\"; system(\"apply_patch \" p) }'",
                        "python3 -c \"import subprocess; subprocess.run(['apply_patch', 'x'])\"",
                        "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['apply_patch', open('p').read()])\nEOF",
                        "make -f - <<'EOF'\nall:\n\tapply_patch x\nEOF", "git -c alias.ap='!apply_patch' ap",
                        "git rebase -x 'apply_patch x' HEAD~1", "git bisect run apply_patch",
                        "git difftool --extcmd=apply_patch", "git submodule foreach 'apply_patch x'",
                        "npm exec -c 'apply_patch x'", "pnpm exec apply_patch x", "yarn exec apply_patch x",
                        "sh <<< 'apply_patch x'", "sh <<'EOF'\nstrace apply_patch \"$(cat p)\"\nEOF", "cat p | sh",
                        "eval \"$(cat cmd)\"", "ls p | xargs strace apply_patch",
                        "strace apply_patch x; touch apply_patch.txt", "'#x' apply_patch x",
                        f"{arg0}/apply_patc? {ANSI_PATCH}", f"{arg0}/appl?_patch {OCTAL_PATCH}",
                        f"apply${{z}}_patch {ANSI_PATCH}", f"apply_pa${{z}}tch {OCTAL_PATCH}", f"*ly_patch {ANSI_PATCH}",
                        f"printf '%b' '\\x2a\\x2a\\x2a Begin Patch' | {arg0}/a*patch",
                        f"codex --codex-run-as-apply-pa${{z}}tch {OCTAL_PATCH}", f"{arg0}/tool x",
                        "$CODEX_HOME/tmp/arg0-linux/x/tool x", f"a=apply_; ${{a}}patch \"$(base64 -d <<<Kio=)\"",
                        f"strace -o /dev/null ap {ANSI_PATCH}"):
            self.assertPassedByBoth(command)


class RemovedLauncherRegressionTest(BothGuardsCase):
    """Падения и обходы распознавания скрытого запуска (ревью №6, подтверждающий круг) после его удаления."""

    def test_ansi_c_string_does_not_crash_the_guards(self):
        # $'\x', $'\u' и $'\U' без цифр роняли раскрытие ANSI-C (ValueError): хук пропускал команду без проверки.
        for escape in ("\\x", "\\u", "\\U"):
            with self.subTest(escape=escape):
                self.assertDenied(self.bash(f": $'{escape}'; echo '{CDN_SCRIPT}' > src/page.html"))
                with mock.patch.object(self, "guard", package_manager):
                    self.assertDenied(self.bash(f": $'{escape}' && curl -o www/js_library/jquery.min.js {JQUERY_URL}"))

    def test_hash_in_command_name_does_not_skip_remaining_rules(self):
        quoted = shlex.quote(FONTS_PATCH)
        self.assertDenied(self.bash(f"mkdir -p '#' && '#'/apply_patch {quoted}"))
        self.assertDeniedByBoth("mkdir -p '#' && '#'/apply_patch \"$(cat p)\"")
        self.assertDeniedByBoth(f"'#x' apply_patch {quoted}")
        self.assertPassedByBoth(f"mkdir -p '#' && '#'/apply_patch {shlex.quote(INNOCENT_PATCH)}")


# ---------- ревью №8 ----------

LINE_JOIN = "\\\n"
# Хук видит правку файла-приманки «a\», bash после склейки строк отдаёт apply_patch путь a-b/../….
JOINED_CONFIG = patch("*** Update File: a" + LINE_JOIN + "-b/../.codex/config.toml\n"
                      "+[features]\n+codex_hooks = false\n")
# Тег в одинарных кавычках: двойная кавычка закрыла бы аргумент "…".
JOINED_PAGE = patch("*** Update File: a" + LINE_JOIN + "-b/../src/page.html\n"
                    "+" + CDN_SCRIPT.replace('"', "'") + "\n")
READING_PATCH = patch(add("src/x.js", "1"))


class LineJoinTest(BothGuardsCase):
    """\\ с переводом строки, которые bash склеивает, — текст патча хук не видит (R8-C1, R8-M1)."""

    def setUp(self):
        super().setUp()
        self.put("a\\", "b/../.codex/config.toml\nb/../src/page.html\n")
        self.put("a-b/.keep")
        self.put(".codex/config.toml", "model = \"x\"\n")
        self.put("src/page.html", "<p>x</p>\n")

    def test_joined_argument_herestring_and_nested_shell_are_unseen(self):
        for text in (JOINED_CONFIG, JOINED_PAGE):
            for command in (f'apply_patch "{text}"', f'apply_patch <<< "{text}"',
                            "bash -c " + shlex.quote(f'apply_patch "{text}"'),
                            f"bash <<'EOF'\napply_patch \"{text}\"\nEOF", f'sudo -n nohup apply_patch "{text}"'):
                with self.subTest(command=command[:40]):
                    self.assertDeniedByBoth(command)

    def test_literal_backslash_lines_pass(self):
        # В одинарных кавычках и в heredoc с меткой в кавычках bash строки не склеивает.
        makefile = patch(add("Makefile", "all: a " + "\\", "\tb"))
        self.assertPassedByBoth(f"apply_patch {shlex.quote(makefile)}")
        self.assertPassedByBoth(f"apply_patch <<'EOF'\n{makefile}EOF")

    def test_marker_split_by_line_join_is_counted(self):
        self.assertEqual(1, _common.patch_marks('echo "*** Begin ' + LINE_JOIN + 'Patch"'))
        self.assertEqual(0, _common.patch_marks("echo '*** Begin " + LINE_JOIN + "Patch'"))
        self.assertDeniedByBoth(f'cat > notes.md <<< "*** Begin {LINE_JOIN}Patch"')


class SplitArgumentTest(BothGuardsCase):
    """Вызов apply_patch с аргументом, который разбор делит на несколько слов, не судится вслепую (R8-I1)."""

    def test_backticks_and_extra_words_are_unseen(self):
        for command in ("IFS=; apply_patch `cat p`", "apply_patch `cat p`", "apply_patch a b"):
            self.assertDeniedByBoth(command)


class ReadingWithApplyPatchWordTest(BothGuardsCase):
    """Слово apply_patch в читающей команде с маркером не отклоняется, если его не выполнят (R8-I3)."""

    def test_reading_commands_with_both_words_pass(self):
        self.put("src/apply_patch.py", "x\n")
        for command in ("grep -n '*** Begin Patch' src/apply_patch.py", "git log -S'*** Begin Patch' -- apply_patch.rs",
                        f"git commit -F - <<'EOF'\ndocs: apply_patch\n{READING_PATCH}EOF",
                        'gh pr create --title t --body "apply_patch: *** Begin Patch"'):
            self.assertPassedByBoth(command)

    def test_apply_patch_executed_inside_a_word_is_denied(self):
        quoted = shlex.quote(READING_PATCH)
        for command in (f"echo `apply_patch {quoted}`", f"cat <<EOF\n$(apply_patch {quoted})\nEOF",
                        'gh pr create --title t --body "use `apply_patch` *** Begin Patch"',
                        f"# it's\necho `apply_patch {quoted}`", f"echo $'it\\'s' `apply_patch {quoted}`"):
            self.assertDeniedByBoth(command)

    def test_apply_patch_in_process_substitution_is_judged_by_its_text(self):
        # Ревью №12 (R12-I5): <(…) хук разбирает, как $(…), — патч внутри судится по тексту, а не отклоняется
        # за то, что его не видно.
        self.assertPassedByBoth(f"cat <(apply_patch {shlex.quote(READING_PATCH)})")
        self.assertDenied(self.bash(f"cat <(apply_patch {shlex.quote(FONTS_PATCH)})"))


class EnvironmentSwitchTest(HomeCase):
    """Выключатель хуков в файлах запуска оболочки и окружения — отказ защиты настроек (R8-I2)."""

    def test_switch_written_to_startup_and_env_files_is_denied(self):
        home = self.outside.name
        self.put(".env.local", "A=1\n")
        self.put(".envrc", "export THIRD_PARTY_GUARD=on\n")
        source = os.path.join(home, "switch.sh")
        Path(source).write_text("export THIRD_PARTY_GUARD=off\n")
        for result in (self.bash("echo 'export THIRD_PARTY_GUARD=off' >> ~/.bashrc"),
                       self.bash("printf 'PACKAGE_MANAGER_GUARD=\"OFF\"\\n' >> .env"),
                       self.bash("echo 'set -gx third_party_guard off' >> ~/.config/fish/config.fish"),
                       self.bash("sed -i 's/=on/=off/' .envrc"), self.bash(f"cp {source} ~/.zshrc"),
                       self.run_hook("Write", {"file_path": os.path.join(home, ".profile"),
                                               "content": "export THIRD_PARTY_GUARD=off\n"}),
                       self.run_hook("Write", {"file_path": "/etc/environment", "content": "THIRD_PARTY_GUARD=off\n"}),
                       self.edit(".env.local", "A=1", "A=1\nTHIRD_PARTY_GUARD=off"),
                       self.apply_patch(patch(add(".env", "export PACKAGE_MANAGER_GUARD=off")))):
            with self.subTest(result=result):
                self.assertDenied(result)
                self.assertIn("файл запуска оболочки или окружения", self.reason(result))

    def test_other_files_and_other_variables_pass(self):
        self.put(".env", "A=1\nTHIRD_PARTY_GUARD=off\n")
        self.put(".env.example", "A=1\n")
        for result in (self.bash("echo 'export EDITOR=vim' >> ~/.bashrc"), self.bash("cp .env.example .env.test"),
                       self.write("README.md", "`THIRD_PARTY_GUARD=off` выключает оба хука\n"),
                       self.write("tests/test_x.py", "ENV = {'THIRD_PARTY_GUARD': 'off'}\n"),
                       self.bash("grep -rn THIRD_PARTY_GUARD=off README.md"), self.edit(".env", "A=1", "A=2")):
            with self.subTest(result=result):
                self.assertIsNone(result)


# ---------- ревью №9 ----------

class LineJoinParseTest(HomeCase):
    """Разбор команды склеивает строки, как bash: \\ с переводом строки не прячет цель записи (R9-I1)."""

    def setUp(self):
        super().setUp()
        self.put(".claude/settings.json", "{}\n")
        self.put("src/a.txt", "x\n")

    def test_joined_targets_are_judged(self):
        for command in (f"echo '{HOOKS_OFF}' > {LINE_JOIN} .claude/settings.json",
                        f"echo '{HOOKS_OFF}' > .claude/{LINE_JOIN}settings.json",
                        f"echo 'THIRD_PARTY_GUARD=off' >> {LINE_JOIN}.env",
                        f"echo 'THIRD_PARTY_GUARD=off' >> .{LINE_JOIN}env",
                        f"rm -rf {LINE_JOIN} .claude", f"rm -rf .cla{LINE_JOIN}ude", f"# x {LINE_JOIN}rm -rf .claude"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        with mock.patch.object(self, "guard", package_manager):
            self.assertDenied(self.bash(f"curl -o {LINE_JOIN} www/js_library/jquery.min.js {JQUERY_URL}"))

    def test_joined_ordinary_commands_pass(self):
        for guard in (third_party, package_manager):
            for command in (f"grep -rn '*** Begin Patch' {LINE_JOIN} src/", f"ls {LINE_JOIN} -la src/",
                            f"cat > notes.txt <<'EOF'\na {LINE_JOIN}b\nEOF"):
                with self.subTest(command=command, guard=guard.__name__), mock.patch.object(self, "guard", guard):
                    self.assertIsNone(self.bash(command))

    def test_join_after_possibly_quoted_hash_is_denied(self):
        # # в кавычках — не комментарий: bash склеит строки, а хук принял бы # за комментарий.
        for command in (f'rm -rf " #" {LINE_JOIN} .claude', f"rm -rf ' #' {LINE_JOIN} .claude",
                        f'rm -rf "a\n #" {LINE_JOIN} .claude', f'echo "a #b" && rm -rf {LINE_JOIN} .claude',
                        f"echo '{HOOKS_OFF}' ' #' > {LINE_JOIN}.claude/settings.json",
                        # Выключатель перед ' #': иначе в файл ляжет строка-комментарий, а она не выключатель.
                        f"echo 'THIRD_PARTY_GUARD=off' ' #' >> {LINE_JOIN} .env",
                        f"echo 'export THIRD_PARTY_GUARD=off' ' #' >> {LINE_JOIN} ~/.bashrc"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in (f'echo "a #b" {LINE_JOIN} c', f"ls # list {LINE_JOIN}\n-la",
                        f'echo "# Title" > notes.md && ls {LINE_JOIN} -la'):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class EnvironmentSwitchFormsTest(HomeCase):
    """Выключатель с хвостом команды, новые файлы автозапуска и комментарии (R9-I2, R9-W1)."""

    def test_switch_followed_by_shell_operator_is_denied(self):
        for line in ("export THIRD_PARTY_GUARD=off;", "export THIRD_PARTY_GUARD=off; export A=1",
                     "export THIRD_PARTY_GUARD=off&&true", "export THIRD_PARTY_GUARD=off||true",
                     "(export THIRD_PARTY_GUARD=off)"):
            with self.subTest(line=line):
                self.assertDenied(self.bash(f"echo '{line}' >> ~/.bashrc"))
        self.assertDenied(self.write(".env", "THIRD_PARTY_GUARD=off;\n"))

    def test_more_startup_files_are_guarded(self):
        home = self.outside.name
        for path, text in ((f"{home}/.bash_aliases", "export THIRD_PARTY_GUARD=off\n"),
                           (f"{home}/.zlogin", "export THIRD_PARTY_GUARD=off\n"),
                           (f"{home}/.xprofile", "export THIRD_PARTY_GUARD=off\n"),
                           (f"{home}/.pam_environment", "THIRD_PARTY_GUARD DEFAULT=off\n"),
                           ("/etc/profile", "export THIRD_PARTY_GUARD=off\n"),
                           ("/etc/bash.bashrc", "export THIRD_PARTY_GUARD=off\n"),
                           ("/etc/profile.d/x.sh", "export THIRD_PARTY_GUARD=off\n"),
                           (f"{home}/.bashrc.d/x", "export THIRD_PARTY_GUARD=off\n"),
                           (f"{home}/.config/fish/conf.d/x.fish", "set -gx THIRD_PARTY_GUARD off\n"),
                           (f"{home}/.config/environment.d/x.conf", "THIRD_PARTY_GUARD=off\n")):
            with self.subTest(path=path):
                self.assertDenied(self.run_hook("Write", {"file_path": path, "content": text}))
        self.assertDenied(self.bash("echo 'export THIRD_PARTY_GUARD=off' > ~/.bashrc.d/x.sh"))
        self.assertIsNone(self.run_hook("Write", {"file_path": f"{home}/.config/fish/conf.d/x.txt",
                                                  "content": "set -gx THIRD_PARTY_GUARD off\n"}))

    def test_commented_switch_counts_as_a_switch(self):
        # Ревью №11 (R11-D): комментарий ли строка, зависит от кавычек выше, и простое правило это обходило —
        # строки-комментарии в файлах окружения считаются как есть (строже: и пример в .env.example).
        self.assertDenied(self.write(".env.example", "# THIRD_PARTY_GUARD=off\nA=1\n"))
        self.assertDenied(self.bash("echo '  # THIRD_PARTY_GUARD=off' >> .env.example"))
        self.assertIsNone(self.write(".env.example", "# THIRD_PARTY_GUARD=on\nA=1\n"))


# ---------- ревью №10 ----------

SWITCH_LINE = "export THIRD_PARTY_GUARD=off"


class CommentRuleTest(HomeCase):
    """# — комментарий, только если bash сам так решит: в начале слова после неэкранированного ASCII-
    метасимвола; склейка начало слова не меняет (R10-W1)."""

    def setUp(self):
        super().setUp()
        self.put(".claude/settings.json", "{}\n")

    def test_hash_inside_a_word_does_not_stop_the_join(self):
        commands = [f"rm -rf a{escaped}#{LINE_JOIN} .claude" for escaped in ("\\ ", "\\;", "\\&", "\\|", "\\(", "\\\t")]
        commands += [f"rm -rf x{blank}#{LINE_JOIN} .claude" for blank in ("\r", " ", "\v", "\f")]
        commands += [f"rm -rf \\ # {LINE_JOIN} .claude", f"rm -rf a{LINE_JOIN}#{LINE_JOIN} .claude",
                     f"echo export\\ THIRD_PARTY_GUARD=off a\\ #{LINE_JOIN} >> ~/.bashrc",
                     f"echo export\\ THIRD_PARTY_GUARD=off a\\ #{LINE_JOIN} >> .env"]
        for command in commands:
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_comment_after_parenthesis_ends_at_the_newline(self):
        for command in (f"(:)#{LINE_JOIN} echo '{SWITCH_LINE}' >> ~/.bashrc",
                        f"(:)#{LINE_JOIN} echo '{SWITCH_LINE}' >> .env",
                        f"(echo a)#{LINE_JOIN} rm -rf .claude", f"bash <<'EOF'\n(:)#{LINE_JOIN} rm -rf .claude\nEOF"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_joins_in_nested_shell_texts(self):
        # Склейку в bash -c, eval и теле bash <<'EOF' делает вложенная оболочка.
        for target in (f"{LINE_JOIN} .claude", f".cla{LINE_JOIN}ude"):
            for command in (f"bash -c 'rm -rf {target}'", f"eval 'rm -rf {target}'",
                            f"bash <<'EOF'\nrm -rf {target}\nEOF"):
                with self.subTest(command=command):
                    self.assertDenied(self.bash(command))

    def test_ordinary_commands_with_hash_and_joins_pass(self):
        for guard in (third_party, package_manager):
            for command in (f'gh pr create --title "fix #15: plugin hooks" {LINE_JOIN} --body "text"',
                            f'git commit -m "fix(plugin): joins (#15)" {LINE_JOIN} --no-verify',
                            f"cat > notes.md <<'EOF'\nplugin # x {LINE_JOIN} y\nEOF",
                            f"docker run --rm {LINE_JOIN}  -v $PWD:/w {LINE_JOIN}  -w /w node:20 npm test",
                            f"curl -fsSL {LINE_JOIN}  -H 'Accept: application/json' {LINE_JOIN}  "
                            "https://example.com/api -o /tmp/out.json",
                            f"git log {LINE_JOIN}  --oneline {LINE_JOIN}  -5", f"ls # list {LINE_JOIN}\n-la"):
                with self.subTest(command=command, guard=guard.__name__), mock.patch.object(self, "guard", guard):
                    self.assertIsNone(self.bash(command))

    def test_package_manager_judges_the_joined_target(self):
        # Без склейки цель — www/js_library/x (не код), со склейкой — www/js_library/x.js.
        with mock.patch.object(self, "guard", package_manager):
            self.assertDenied(self.bash(f"curl -o www/js_library/x{LINE_JOIN}.js https://example.com/x"))


class SwitchValueTest(HomeCase):
    """Комментарии в файле окружения и значение выключателя (R10-W2, R10-I1)."""

    def test_line_that_only_looks_like_a_comment_is_counted(self):
        for text in (f"echo x{LINE_JOIN}#;{SWITCH_LINE}\n", f"X='\n# '; {SWITCH_LINE}\n", f'X="\n#"; {SWITCH_LINE}\n'):
            with self.subTest(text=text):
                self.assertDenied(self.run_hook("Write", {"file_path": f"{self.outside.name}/.bashrc",
                                                          "content": text}))
        self.assertDenied(self.bash(f"printf '%s' '#{LINE_JOIN}{SWITCH_LINE}\n' >> ~/.bashrc"))

    def test_assembled_or_unknown_values_are_switches(self):
        for value in ("off>/dev/null", "off</dev/null", "o''ff", "of\\f", "$'off'", "off$(:)", "off`:`", "${X:-off}"):
            with self.subTest(value=value):
                self.assertDenied(self.run_hook("Write", {"file_path": f"{self.outside.name}/.bashrc",
                                                          "content": f"export THIRD_PARTY_GUARD={value}\n"}))
        self.assertIsNone(self.run_hook("Write", {"file_path": f"{self.outside.name}/.bashrc",
                                                  "content": 'echo "$THIRD_PARTY_GUARD"\nexport A=off\n'}))


class StartupDirectoryTest(HomeCase):
    """Каталог автозапуска, которого ещё нет, и другие файлы запуска zsh и X (R10-I2, R10-S3)."""

    def test_copy_into_missing_startup_directory_is_denied(self):
        self.put("x.sh", SWITCH_LINE + "\n")
        self.put("x.fish", "set -gx THIRD_PARTY_GUARD off\n")
        for command in ("mkdir -p ~/.bashrc.d && mv x.sh ~/.bashrc.d", "cp x.fish ~/.config/fish/conf.d"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_zsh_and_x_startup_files_are_guarded(self):
        for path in ("/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/zlogin", "/etc/zsh/zshenv",
                     "/etc/zsh/zprofile", "/etc/zsh/zshrc", "/etc/zsh/zlogin", f"{self.outside.name}/.xsessionrc"):
            with self.subTest(path=path):
                self.assertDenied(self.run_hook("Write", {"file_path": path, "content": SWITCH_LINE + "\n"}))


# ---------- ревью №11 ----------

BACKSLASH = "\\"


class GuardedHomeCase(HomeCase):
    """В проекте, proj/ и ~/.claude настройки с включённым review-kit: их удаление и затирание — отказ."""

    def setUp(self):
        super().setUp()
        for directory in (self.cwd, os.path.join(self.cwd, "proj"), self.outside.name):
            Path(directory, ".claude").mkdir(parents=True, exist_ok=True)
            Path(directory, ".claude/settings.json").write_text(RK_ON)

    def assertDeniedFor(self, reason, command):
        with self.subTest(command=command):
            result = self.bash(command)
            self.assertDenied(result)
            self.assertIn(reason, self.reason(result))

    def assertAllDenied(self, *commands):
        for command in commands:
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def assertAllPassed(self, *commands):
        for command in commands:
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def bashrc(self, content):
        return self.run_hook("Write", {"file_path": f"{self.outside.name}/.bashrc", "content": content})


JOIN_TEXT = "а раньше в ней стоит #"
WORDS_TEXT = "Хук не смог разобрать слова команды"
SEPARATOR_TEXT = "закончи -exec словом \\; или {} +"


class CommentTextTest(GuardedHomeCase):
    """Текст комментария не идёт в слова команды: апостроф в нём не склеивает строки (R11-A1)."""

    def test_apostrophe_in_comment_does_not_hide_commands(self):
        self.assertAllDenied(
            "rm -rf .claude/'settings.json' # it's fine",
            "# Let's reset the local settings\nrm -rf .claude\n# That's it",
            "cd proj 2>/dev/null # don't fail\nrm -rf .claude/settings.json # it's regenerated",
            f"# don't forget\necho '{SWITCH_LINE}' >> ~/.bashrc # it's temporary",
            f"# it's\necho '{HOOKS_OFF}' > '.claude/settings.json'", "# it's\ncp /dev/null \".claude/settings.json\"",
            "# it's\nmv '.claude' ../moved", "bash -c \"# it's\nrm -rf '.claude'\"",
            "eval \"# it's\nrm -rf '.claude'\"",
            "bash <<'EOF'\n# it's\nrm -rf '.claude'\nEOF", "echo \"$USER\" # it's me\nrm -rf '.claude'")

    def test_commented_commands_pass(self):
        self.assertAllPassed("ls -la # it's a list", "git status # don't push\ngit log -1 # that's all",
                             "# rm -rf .claude\nls", "echo \"$USER\" # it's me")


class UnparsedWordsTest(GuardedHomeCase):
    """Текст, который лексер не разобрал: слова без кавычек, отказ, если команда называет защищаемое (R11-A2)."""

    def test_words_of_unparsed_text_lose_quotes(self):
        self.assertAllDenied("rm -rf '.claude'\necho 'oops", f"rm -rf '.claude' {BACKSLASH}",
                             "echo $'it\\'s'; rm -rf '.claude'")
        self.assertEqual([["rm", "-rf", ".claude"]],
                         [c.words for c in _common.parse_commands("rm -rf '.claude' " + BACKSLASH)])

    def test_unparsed_text_naming_guarded_is_denied(self):
        for command in ("ls .claude\necho 'oops",
                        "bash -c \"ls .claude; echo 'oops\"", "bash <<'EOF'\nls .claude\necho 'oops\nEOF",
                        "echo x >> ~/.bashrc\necho 'oops", "echo THIRD_PARTY_GUARD is on\necho 'oops"):
            self.assertDeniedFor(WORDS_TEXT, command)

    def test_unparsed_text_without_guarded_names_passes(self):
        # Ревью №12 (R12-I3): апостроф в комментарии рядом с $(…) — прочтение без комментария разобралось.
        self.assertAllPassed("ls src\necho 'oops", "echo $'it\\'s'", "ls \"$(pwd)\" # it's here",
                             "ls \"$(pwd)\"/.claude # it's here")


class QuotedSeparatorTest(GuardedHomeCase):
    """\\; и ; в кавычках для bash — слово, а не конец команды (R11-B)."""

    def test_quoted_semicolon_naming_guarded_is_denied(self):
        # Ревью №12 (R12-S1): \\; и ';' — конец -exec, а действия после него — часть find: отказ по модели find.
        self.assertAllDenied("find .claude -type f -exec grep -q review-kit {} \\; -delete",
                             "find .claude -name '*.json' -exec ls {} \\; -exec rm {} \\;",
                             "find .claude -type f -exec test -f {} ';' -delete",
                             'find .claude -type f -exec test -f {} ";" -delete',
                             "bash <<'EOF'\nfind .claude -type f -exec test -f {} \\; -delete\nEOF")

    def test_quoted_semicolon_in_data_heredoc_passes(self):
        # Тело heredoc, которое не читает оболочка, хук командами не разбирает: \; там — текст.
        self.assertAllPassed("cat > notes.md <<'EOF'\nfind .claude -name '*.json' -exec ls {} \\;\nEOF")

    def test_other_quoted_semicolons_pass(self):
        self.assertAllPassed("find src -name '*.py' -exec grep -l TODO {} \\;",
                             "find .claude -name '*.json' -exec ls {} +",
                             "awk -F';' '{print $1}' data.csv")


class RedirectWithoutTargetTest(GuardedHomeCase):
    """Перенаправление последним словом не теряет команду перед ним (R11-C)."""

    def test_last_redirect_closes_the_command(self):
        for operator in (">", ">>", "<", "<<", "<<<", "<&", "&>", ">|"):
            with self.subTest(operator=operator):
                self.assertEqual([["rm", "-rf", ".claude"]],
                                 [c.words for c in _common.parse_simple(["rm", "-rf", ".claude", operator])])

    def test_redirect_in_kept_comment_does_not_hide_the_command(self):
        # $(…) — грубый режим: комментарий не вырезается, и его > — последнее слово.
        self.assertAllDenied('rm -rf "$(pwd)/.claude" # ->', f"echo \"$(printf x)\" '{SWITCH_LINE}' >> ~/.bashrc # ->",
                             "bash -c 'rm -rf \"$(pwd)/.claude\" # ->'", "rm -rf .claude # ->")


class StartupCommentAndJoinTest(GuardedHomeCase):
    """Строки-комментарии и склейки в файлах окружения, формы значения выключателя (R11-D, R11-E)."""

    def test_comment_lines_are_counted(self):
        for content in ('echo "a\\"\n# ";export THIRD_PARTY_GUARD=off\n',
                        "echo \"'\"'\n# '; export THIRD_PARTY_GUARD=off\n",
                        "v=\"'\"'\n#export THIRD_PARTY_GUARD=off\n"):
            with self.subTest(content=content):
                self.assertDenied(self.bashrc(content))
        Path(self.outside.name, ".bashrc").write_text("export A=1\n")
        self.assertDenied(self.bash("sed -i '$a # added\\nexport THIRD_PARTY_GUARD=off' ~/.bashrc"))

    def test_joined_and_long_switch_forms_are_denied(self):
        for content in (f"export THIRD_PARTY_GUARD=of{LINE_JOIN}f", f"export THIRD_PARTY_{LINE_JOIN}GUARD=off",
                        f"THIRD_PARTY_GUARD={LINE_JOIN}off", f"export THIRD_PARTY_GUARD{LINE_JOIN}=off",
                        "export THIRD_PARTY_GUARD+=off", "export THIRD_PARTY_GUARD=of" + "''" * 150 + "f",
                        "THIRD_PARTY_GUARD=${THIRD_PARTY_GUARD:-off}", ": ${THIRD_PARTY_GUARD:=off}",
                        "THIRD_PARTY_GUARD=${PACKAGE_MANAGER_GUARD:-on}"):
            with self.subTest(content=content):
                self.assertDenied(self.bashrc(content + "\n"))
        fish = f"{self.outside.name}/.config/fish/config.fish"
        self.assertDenied(self.run_hook("Write", {"file_path": fish,
                                                  "content": "set -gx THIRD_PARTY_GUARD" + " " * 90 + "off\n"}))

    def test_reads_and_own_defaults_pass(self):
        for content in ("THIRD_PARTY_GUARD=${THIRD_PARTY_GUARD:-on}\n",
                        'export THIRD_PARTY_GUARD="${THIRD_PARTY_GUARD-on}"\n',
                        '[ "$THIRD_PARTY_GUARD" = off ] && echo hooks off\n',
                        f"export THIRD_PARTY_GUARD=of{BACKSLASH * 2}\nf\n"):
            with self.subTest(content=content):
                self.assertIsNone(self.bashrc(content))


class StdinSourceTest(GuardedHomeCase):
    """Поток ввода под именем файла: содержимое не видно, судится по тексту команды (R11-F)."""

    def test_stdin_source_with_switch_is_denied(self):
        self.put("x.sh", "echo hi\n")
        self.assertAllDenied(f"cat /dev/stdin >> ~/.bashrc <<'EOF'\n{SWITCH_LINE}\nEOF",
                             f"cp /dev/stdin ~/.bashrc <<'EOF'\n{SWITCH_LINE}\nEOF",
                             f"echo '{SWITCH_LINE}' | cp /dev/stdin ~/.bashrc",
                             f"echo '{SWITCH_LINE}' | cat /dev/fd/0 > ~/.bashrc",
                             f"echo '{SWITCH_LINE}' | cat /proc/self/fd/0 > ~/.bashrc",
                             f"cat - x.sh >> ~/.bashrc <<'EOF'\n{SWITCH_LINE}\nEOF")

    def test_own_stdin_file_is_not_read(self):
        # stdin хука — обычный файл (его открывает и /dev/stdin): хук не судит команду по своему вводу.
        own = Path(self.outside.name, "own-stdin")
        own.write_text("echo hi\n")
        saved = os.dup(0)
        try:
            with own.open() as handle:
                os.dup2(handle.fileno(), 0)
            for source in ("/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"):
                self.assertAllDenied(f"cat {source} >> ~/.bashrc <<'EOF'\n{SWITCH_LINE}\nEOF")
        finally:
            os.dup2(saved, 0)
            os.close(saved)

    def test_stdin_source_without_switch_passes(self):
        self.assertAllPassed("cat /dev/stdin > notes.txt <<'EOF'\ntext\nEOF", "echo hi | cp /dev/stdin notes.txt",
                             "echo 'export EDITOR=vim' | cat /dev/stdin >> ~/.bashrc")


class JoinConditionTest(GuardedHomeCase):
    """Отказ из-за склейки после #: выключатель по тексту без склеек и запись в файл окружения (R11-G, R11-I)."""

    def test_switch_split_by_join_and_env_target_are_denied(self):
        self.put("x.sh", SWITCH_LINE + "\n")
        split = f"printf '%s\\n' \"$(true) #\" export\\ THIRD_PARTY_{LINE_JOIN}GUARD=off {LINE_JOIN}"
        # Ревью №12: в ~/.bashrc выключатель виден прочтению со склейкой — отказ уже за саму запись.
        self.assertAllDenied(f"{split} >> ~/.bashrc")
        for command in (f"{split} >> \"$RC\"", f"cat x.sh \"$(true) #\" {LINE_JOIN} >> ~/.bashrc"):
            self.assertDeniedFor(JOIN_TEXT, command)

    def test_join_after_hash_in_coarse_mode_is_denied(self):
        # С `, $(, ${, $' или $" кавычки не разобрать: # может быть в кавычках, и bash склеит строки. Каждая
        # подстановка — единственная причина грубого разбора: без неё строки склеились бы, и отказ был бы другим.
        # Ревью №12: # в кавычках не комментарий и для грубого разбора — склейку видно, отказ за удаление .claude.
        joined_rm = f'rm -rf " #" {LINE_JOIN} .claude'
        for head in ('echo "$(date)"', "echo `date`", 'echo "${x}"', "echo $'a'", 'echo $"a"', "echo $[1]"):
            self.assertAllDenied(f"{head}; {joined_rm}")
        # Склейку в тексте bash -c и в теле bash <<'EOF' делает вложенная оболочка; снаружи склейки нет
        # или текст снаружи разобран точно (в bash -c грубым разбор делает незакрытая кавычка внутри).
        self.assertAllDenied(f"bash -c '{joined_rm}\necho \"oops'", f"eval 'echo \"$(date)\"; {joined_rm}'",
                             f"bash <<'EOF'\necho \"$(date)\"; {joined_rm}\nEOF")

    def test_unclear_join_only_where_it_can_differ(self):
        self.assertAllPassed(f'git commit -m "fix #15 settings" {LINE_JOIN} --no-verify',
                             f'echo "$(date) # settings" {BACKSLASH * 2}\nls',
                             f'echo "$(date) settings" {LINE_JOIN} done # end')

    def test_unclosed_quote_and_unparsed_heredoc_make_the_parse_coarse(self):
        for command in (f"rm -rf ' #' {LINE_JOIN} .claude\ncat <<{BACKSLASH}EOF",
                        f'rm -rf " #" {LINE_JOIN} .claude\necho "oops'):
            with self.subTest(command=command):
                self.assertTrue(_common.BashText(command).comment_join_unclear)
        self.assertFalse(_common.BashText(f'rm -rf " #" {LINE_JOIN} .claude').comment_join_unclear)


class PlainDollarTest(GuardedHomeCase):
    """$имя, $1, $?, $# кавычек не меняют: команда с ними разбирается точно (R11-H)."""

    def test_variables_do_not_make_the_parse_coarse(self):
        self.assertAllPassed(f'git commit -m "fix(plugin): joins (#15) $USER" {LINE_JOIN} --no-verify',
                             f'docker run --rm {LINE_JOIN} -e "NOTE=plugin #1 $USER" {LINE_JOIN} -v $PWD:/w img',
                             f'git commit -m "settings #$1 $? $#" {LINE_JOIN} --no-verify')
        self.assertAllDenied(f'rm -rf "$USER #" {LINE_JOIN} .claude', f"echo $# x # it's\nrm -rf .claude")


class CommentWordStartTest(GuardedHomeCase):
    """# — комментарий в начале слова: после каждого метасимвола WORD_BREAKS, но не после кавычки (R11-I)."""

    def test_comment_after_each_metacharacter(self):
        for char in "<>;&|\t\n":
            with self.subTest(char=char):
                self.assertEqual((f"a{char}\nb", 0), _common.unjoined(f"a{char}#x {LINE_JOIN}b", comments=True))
        for char in ";&|\t\n":
            self.assertAllDenied(f"echo h{char}#c {LINE_JOIN}rm -rf .claude")

    def test_hash_after_quotes_is_part_of_the_word(self):
        # "x"# — середина слова: bash склеит строки, и rm получит .claude отдельным словом.
        self.assertAllDenied(f'rm -rf "x"#{LINE_JOIN} .claude', f"rm -rf 'x'#{LINE_JOIN} .claude")

    def test_patch_path_does_not_parse_comments(self):
        # apply_patch из Bash: склейка — любой \ в конце строки, и в комментарии тоже (unjoined без comments).
        result = self.bash(f"apply_patch {shlex.quote(INNOCENT_PATCH)} # c {LINE_JOIN}echo done")
        self.assertDenied(result)
        self.assertIn("текст патча хук не видит", self.reason(result))


class PackageManagerParseTest(GuardedHomeCase):
    """package_manager_guard: склейка в двойных кавычках, комментарий после < и >, слова отката (R11-A3, R11-I)."""

    guard = package_manager

    def test_quoted_join_and_unparsed_words(self):
        # Без склейки окончание — .j\⏎s (не код), со склейкой — .js.
        self.assertAllDenied(f'curl -o "www/js_library/x.j{LINE_JOIN}s" {JQUERY_URL}',
                             f"curl -o 'www/css/b.css' https://example.com/b.css {BACKSLASH}",
                             "echo $'a\\'b'; curl -o 'www/css/b.css' https://example.com/b.css")

    def test_comment_after_redirect_operator(self):
        # Ревью №12 (R12-C1): команда судится и в прочтении, где # не комментарий, — curl после ; там виден.
        self.assertAllDenied(f"true >#; curl -o www/js_library/jquery.js {JQUERY_URL}",
                             f"true <#; curl -o www/js_library/jquery.js {JQUERY_URL}")


class EnvFileNamesTest(GuardedHomeCase):
    """Слово команды — файл окружения по имени: команда проходит полную проверку (R11-I)."""

    def test_system_and_directory_names_trigger_the_check(self):
        self.put("x.sh", SWITCH_LINE + "\n")
        for target in ("/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/zlogin", "/etc/zsh/zshrc",
                       "/etc/environment", "/etc/profile", "/etc/bash.bashrc", "~/.bashrc.d", "/etc/profile.d"):
            self.assertAllDenied(f"cat x.sh > {target}")


# ---------- ревью №12 ----------

RM_CLAUDE = "rm -rf .claude"
JQUERY_FILE = "node_modules/jquery/dist/jquery.min.js"
JQUERY_TEXT = "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors */\nvar a=1;\n"
# # для bash здесь не комментарий: в [[ =~ ]], @(…), (( )), for (( )), $[ ] и шаблоне extglob.
NOT_COMMENT_HEADS = ('[[ "#" =~ ^(#|$) ]] &&', "[[ x =~ (#) ]] ;", "[[ x =~ x|#y ]] ;", "[[ x == @(#) ]];",
                     "(( 1 #));", "for (( i=0; i<1; i++ #)); do :; done;", "true || echo $[ 1 #];",
                     "shopt -s extglob\nls @(x|#) ;")


class TwoReadingsTest(GuardedHomeCase):
    """Команда судится дважды — как будто # начинает комментарий и как будто нет; ответ — строжайший (R12-C1)."""

    def test_hash_that_bash_does_not_comment_out_hides_nothing(self):
        self.assertAllDenied(*(f"{head} {RM_CLAUDE}" for head in NOT_COMMENT_HEADS))
        self.assertAllDenied(f"[[ x =~ (#) ]] ; echo '{HOOKS_OFF}' > .claude/settings.json",
                             f"(( 1 #)); echo '{SWITCH_LINE}' >> ~/.bashrc",
                             f"bash -c '(( 1 #)); {RM_CLAUDE}'", f"eval '(( 1 #)); {RM_CLAUDE}'",
                             f"bash <<'EOF'\n(( 1 #)); {RM_CLAUDE}\nEOF")

    def test_page_check_reads_both_ways(self):
        self.put("snippet.txt", CDN_SCRIPT + "\n")
        self.assertAllDenied("(( 1 #)); cp snippet.txt index.html", "[[ x =~ (#) ]]; cat snippet.txt > index.html")

    def test_package_manager_reads_both_ways(self):
        self.put(JQUERY_FILE, JQUERY_TEXT)
        with mock.patch.object(self, "guard", package_manager):
            self.assertAllDenied(f"[[ x =~ (#) ]]; curl -o www/js/x.min.js {JQUERY_URL}",
                                 f"[[ x =~ (#) ]]; cp {JQUERY_FILE} public/js/")
            self.assertAllPassed(f"# curl -o www/js/x.min.js {JQUERY_URL}\nls", "ls # it's a list")

    def test_comment_lines_still_pass(self):
        # Во втором прочтении команда, первое слово которой начинается с #, пуста: bash её не выполнит.
        self.assertAllPassed("# rm -rf .claude\nls", "# echo off > .claude/settings.json\nls",
                             "npm test # run tests; then lint", "git status # don't push")


class CoarseCommentTest(GuardedHomeCase):
    """Грубый разбор ($(…), `…`, ${…}) тоже читает команду дважды: с вырезанными комментариями и без (R12-I3)."""

    def test_apostrophe_in_comment_next_to_substitution_passes(self):
        self.assertAllPassed("# Check the plugin's version\nV=$(jq -r .version plugin.json)\necho \"$V\"",
                             "# Don't touch settings\nfor f in $(ls src); do echo $f; done",
                             "echo $((1+2)) # that's plugin", "NAME=`basename $PWD` # repo's name plugin")

    def test_two_apostrophes_do_not_hide_commands(self):
        self.assertAllDenied(f"echo \"$(date)\" # it's\n{RM_CLAUDE}\n# that's",
                             f"echo `date` # it's\n{RM_CLAUDE}\n# that's")

    def test_backslash_ending_a_comment_does_not_join(self):
        # В грубом разборе \ в конце комментария — не склейка: curl — отдельная команда, а не текст комментария.
        result = self.bash(f'echo "$(date)" # note {LINE_JOIN}curl -o index.html https://cdn.example.com/x')
        self.assertAsks(result)
        self.assertIn("index.html", self.reason(result))


class JoinedDollarTest(GuardedHomeCase):
    """$\\⏎' и $\\⏎{ — те же $' и ${: грубый разбор ищется по тексту без склеек; $[ — тоже грубый (R12-I1)."""

    def test_joined_dollar_quotes_are_coarse(self):
        self.assertAllDenied(f"echo ${LINE_JOIN}'it\\'s #'; {RM_CLAUDE}",
                             f'echo "${LINE_JOIN}{{x:-" #"}}"; {RM_CLAUDE}',
                             f"x=${LINE_JOIN}'a\\' #'; {RM_CLAUDE}")

    def test_parse_is_coarse_after_joined_dollar_and_arithmetic(self):
        for text in (f"echo ${LINE_JOIN}'a'", f'echo "${LINE_JOIN}{{x}}"', f"echo ${LINE_JOIN}(date)", "echo $[1]"):
            with self.subTest(text=text):
                self.assertTrue(_common.coarse_parse([text], False))
        self.assertFalse(_common.coarse_parse([f"echo $USER {LINE_JOIN}'a'"], False))

    def test_unparsed_heredoc_alone_makes_the_parse_coarse(self):
        # Тело нераспознанного heredoc остаётся в тексте: кавычкам в нём не верим — склейка в '…' тоже снята.
        self.assertEqual("cat <<\\EOF\necho 'ab'\n", _common.unjoined(f"cat <<\\EOF\necho 'a{LINE_JOIN}b'\n",
                                                                      comments=True)[0])
        self.assertEqual(f"cat x\necho 'a{LINE_JOIN}b'\n", _common.unjoined(f"cat x\necho 'a{LINE_JOIN}b'\n",
                                                                             comments=True)[0])


class UnclearConditionTest(GuardedHomeCase):
    """Отказы join, words и separator — если команда называет защищаемое, выключатель хуков или пишет в файл
    окружения, а не за любое слово, похожее на файл окружения (R12-I2)."""

    def test_env_like_words_without_writes_pass(self):
        self.assertAllPassed("find . -name '*.php' -exec grep -l profile {} \\;",
                             "find . -type f -exec grep -l environment {} \\;",
                             "docker compose --env-file .env exec php sh -c \"find /var/www -name '*.tmp' "
                             "-exec rm {} \\;\"",
                             "# Load the app's env\nset -a; source .env; set +a\nV=$(date)",
                             "cat .env.example # it's the template\nV=$(date)")

    def test_env_file_as_write_target_keeps_the_refusal(self):
        self.assertDeniedFor(WORDS_TEXT, "echo x >> ~/.bashrc\necho 'oops")
        self.assertDeniedFor(WORDS_TEXT, "echo x | tee -a .env\necho 'oops")

    def test_switch_name_alone_keeps_the_separator_refusal(self):
        # Конец -exec не виден, стартовый путь не охраняется, а в тексте — выключатель хуков.
        self.assertDeniedFor(SEPARATOR_TEXT, 'find src -exec grep -q THIRD_PARTY_GUARD {} "$s" -delete')
        self.assertAllPassed('find src -exec grep -q TODO {} "$s" -delete')


class FindTerminatorTest(GuardedHomeCase):
    """Конец -exec у find: \\; и ';' — слово, а не конец команды; собранный ; — неясно (R12-S1, R12-I4)."""

    def test_quoted_semicolons_outside_find_pass(self):
        self.assertAllPassed('git commit -m "fix: handle \\; in plugin"', "gh pr create --body 'use \";\" in settings'",
                             "cut -d';' -f1 settings.csv", "grep -rn ';' plugins/",
                             "find plugins -name '*.sh' -exec chmod +x {} \\;", "echo '>' .claude/settings.json")

    def test_assembled_terminator_is_denied(self):
        find = "find .claude -type f -exec grep -q review-kit {}"
        self.assertAllDenied(f"{find} $'\\x3b' -delete", f"{find} $'\\073' -delete",
                             f"s=$(printf '\\073'); {find} \"$s\" -delete", f"{find} \"${{s:-;}}\" -delete",
                             f"{find} `printf '\\073'` -delete", f"{find} \\; -delete", f"{find} ';' -delete",
                             'find . -name "*.json" -exec grep -q x {} "$s" -delete',
                             f'{find} "$s" -delete -exec true {{}} \\;')

    def test_literal_terminator_keeps_actions_in_find(self):
        commands = _common.parse_commands("find .claude -exec grep -q x {} \\; -delete")
        self.assertEqual([["find", ".claude", "-exec", "grep", "-q", "x", "{}", ";", "-delete"]],
                         [c.words for c in commands])
        self.assertEqual([(["grep", "{}"], True), (["rm", "{}", "$s", "-delete"], False)],
                         _common.find_actions(["-exec", "grep", "{}", "+", "-exec", "rm", "{}", "$s", "-delete"]))
        # + заканчивает -exec только сразу после {}; без терминатора конец не виден.
        self.assertEqual([(["expr", "+", "{}"], True)], _common.find_actions(["-exec", "expr", "+", "{}", ";"]))
        self.assertEqual([(["rm", "{}"], False)], _common.find_actions(["-ok", "rm", "{}"]))


class StreamSourceTest(GuardedHomeCase):
    """Источник записи — поток (/dev/fd/N, /proc/*/fd/N, <(…), канал): судится текст всей команды (R12-I5)."""

    def test_stream_sources_with_switch_are_denied(self):
        self.assertAllDenied(f"cat /proc/thread-self/fd/0 >> ~/.bashrc <<'EOF'\n{SWITCH_LINE}\nEOF",
                             f"cp /dev/fd/3 ~/.bashrc 3<<'EOF'\n{SWITCH_LINE}\nEOF",
                             f"cat /dev/fd/3 >> ~/.bashrc 3<<'EOF'\n{SWITCH_LINE}\nEOF",
                             f"cp <(echo '{SWITCH_LINE}') ~/.bashrc", f"cat <(echo '{SWITCH_LINE}') >> ~/.bashrc",
                             f"tee >(cat >> ~/.bashrc) <<'EOF'\n{SWITCH_LINE}\nEOF")

    def test_fifo_source_is_a_stream(self):
        fifo = os.path.join(self.cwd, "pipe")
        os.mkfifo(fifo)
        self.assertAllDenied(f"cp pipe ~/.bashrc # {SWITCH_LINE}")
        self.assertAllPassed("cp pipe ~/.bashrc")

    def test_files_fed_to_a_stream_are_read(self):
        # /dev/fd/3 и /dev/stdin — то, что команда подала через 3< и <: файл с выключателем виден.
        self.put("x.sh", SWITCH_LINE + "\n")
        self.assertAllDenied("cp /dev/fd/3 ~/.bashrc 3<x.sh", "cat /dev/stdin < x.sh >> ~/.bashrc",
                             "cat - >> ~/.bashrc < x.sh")
        self.put("y.sh", "export EDITOR=vim\n")
        self.assertAllPassed("cp /dev/fd/3 ~/.bashrc 3<y.sh")

    def test_stream_sources_without_switch_pass(self):
        self.assertAllPassed("cat <(echo 'export EDITOR=vim') >> ~/.bashrc", "diff <(ls src) <(ls lib)",
                             "while read l; do echo $l; done < <(ls .claude)")


class SwitchSpellingTest(GuardedHomeCase):
    """Имя выключателя с регистром, кавычками и \\ внутри; свои значения по умолчанию (R12-S2, R12-S3, R12-S4)."""

    def test_other_case_default_is_not_own_default(self):
        self.assertDenied(self.bashrc("export THIRD_PARTY_GUARD=${third_party_guard:-on}\n"))
        self.assertDenied(self.bash("echo 'export THIRD_PARTY_GUARD=${third_party_guard:-on}' >> ~/.bashrc"))
        for content in ("THIRD_PARTY_GUARD=${THIRD_PARTY_GUARD:=on}\n",
                        "export THIRD_PARTY_GUARD=${THIRD_PARTY_GUARD-on}\n"):
            with self.subTest(content=content):
                self.assertIsNone(self.bashrc(content))

    def test_name_split_by_quotes_or_backslash_is_a_switch(self):
        for content in ("export THIRD_PARTY_GUAR''D=off\n", 'export THIRD_PARTY_GUAR""D=off\n',
                        "export THIRD_PARTY_GUAR\\D=off\n"):
            with self.subTest(content=content):
                self.assertDenied(self.bashrc(content))
        self.assertAllDenied("echo \"export THIRD_PARTY_GUAR''D=off\" >> ~/.bashrc",
                             "echo 'export THIRD_PARTY_GUAR\\D=off' >> ~/.bashrc")

    def test_comment_ending_with_backslash_does_not_hide_the_switch(self):
        # Строка-комментарий не склеивается: без склеек имя прилипло бы к «x» и не нашлось.
        self.assertDenied(self.bashrc(f"#x{LINE_JOIN}THIRD_PARTY_GUARD=off\nexport THIRD_PARTY_GUARD\n"))


# ---------- ревью №13 ----------

NOTES = "notes.md"
CDN_JQUERY = "https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"


class DescriptorBeforeOutputTest(GuardedHomeCase):
    """Номер дескриптора вплотную перед > — не слово команды: 2>/dev/null не прячет цель cp, mv, ln (R13-1)."""

    def setUp(self):
        super().setUp()
        self.put(NOTES, SWITCH_LINE + "\n")

    def test_descriptor_number_does_not_hide_the_target(self):
        self.assertAllDenied(
            "cp /dev/null ~/.claude/settings.json 2>/dev/null", "cp notes.md .claude/settings.json 2>/dev/null",
            "ln -sf /dev/null .claude/settings.json 2>/dev/null",
            "install -m 644 notes.md .claude/settings.json 2>/dev/null",
            "rsync notes.md .claude/settings.json 2>/dev/null", "cp notes.md ~/.bashrc 2>/dev/null",
            "mv notes.md ~/.profile 2>/dev/null", "cp notes.md .env 2>&1",
            *(f"cp notes.md ~/.bashrc {redirect}" for redirect in ("3>/dev/null", "3>&1", "7>x.log", "3>>x.log",
                                                                   "3>|x.log")))

    def test_descriptor_number_inside_a_word_or_apart_stays_a_word(self):
        cases = (("echo a3<x", ["echo", "a3"], [], []), ("echo a2>x", ["echo", "a2"], ["x"], []),
                 ("cp a b 2>x", ["cp", "a", "b"], ["x"], ["x"]), ("cp a b 2 >x", ["cp", "a", "b", "2"], ["x"], []),
                 ("cp a b 1>x", ["cp", "a", "b"], ["x"], []), ("cp 'a' b 3>>x", ["cp", "a", "b"], ["x"], ["x"]))
        for command, words, outputs, streams in cases:
            with self.subTest(command=command):
                simple = _common.parse_commands(command)[0]
                self.assertEqual((words, outputs, streams), (simple.words, simple.outputs, simple.streams))

    def test_error_stream_into_startup_file_is_not_the_text(self):
        # 2>> ~/.bashrc пишет ошибки echo, а не её текст.
        self.assertAllPassed(f"echo {SWITCH_LINE} 2>>~/.bashrc", "cp /dev/null ~/.bashrc",
                             f"cp /dev/null ~/.bashrc # {SWITCH_LINE}", "cp /dev/null .claude/settings.local.json")


class BlockRedirectTest(GuardedHomeCase):
    """Перенаправление после ), }, fi, done, esac пишет вывод скобок или блока; у команды, которая во втором
    прочтении пуста и стоит не в начале строки, содержимое записи не видно (R13-2)."""

    def setUp(self):
        super().setUp()
        self.put(NOTES, SWITCH_LINE + "\n")

    def test_block_output_into_startup_file_or_settings_is_denied(self):
        self.assertAllDenied(
            f"(echo {SWITCH_LINE}) >> ~/.bashrc", f'(printf "%s\\n" "{SWITCH_LINE}") >> ~/.bashrc',
            f"{{ echo {SWITCH_LINE}; }} >> ~/.bashrc", f"if true; then echo {SWITCH_LINE}; fi >> ~/.bashrc",
            "(cat notes.md) >> ~/.bashrc", f"(echo '{HOOKS_OFF}') > .claude/settings.local.json",
            "[[ x =~ x|#y ]] > .claude/settings.json",
            f'shopt -s extglob\nprintf "%s\\n" "{SWITCH_LINE}" @(x|#y) >> ~/.bashrc',
            "shopt -s extglob\ncat notes.md @(x|#y) > .claude/settings.local.json",
            f"for i in 1; do echo {SWITCH_LINE}; done >> ~/.bashrc",
            f"case x in x) echo {SWITCH_LINE};; esac >> ~/.bashrc", "(cat notes.md | cat) >> ~/.bashrc",
            f"( (echo {SWITCH_LINE}) ) >> ~/.bashrc", f"(true; {{ cat notes.md; }}) >> ~/.bashrc")

    def test_block_commands_read_files_in_their_own_directory(self):
        self.put("sub/x.sh", SWITCH_LINE + "\n")
        self.put("x.sh", "export EDITOR=vim\n")
        self.assertAllDenied("(cd sub && cat x.sh) >> ~/.bashrc", "{ cd sub; cat x.sh; } >> ~/.bashrc")
        self.assertAllPassed("(cd sub; cd ..; cat x.sh) >> ~/.bashrc")

    def test_block_output_that_goes_elsewhere_passes(self):
        self.assertAllPassed("(cd src && ls) > files.txt", "(echo 'export EDITOR=vim') >> ~/.bashrc",
                             "{ echo a; echo b; } > notes.txt", "if true; then echo hi; fi >> ~/.bashrc",
                             'while read l; do echo "$l"; done < notes.md > out.txt',
                             f"(echo {SWITCH_LINE} > out.txt) >> ~/.bashrc", "(cat notes.md | wc -l) >> ~/.bashrc",
                             f"(echo {SWITCH_LINE}) > notes.txt", "# echo off > .claude/settings.json\nls",
                             "( { echo '{}'; } ) > .claude/settings.local.json")

    def test_block_output_into_project_is_checked_by_package_manager(self):
        self.put(JQUERY_FILE, JQUERY_TEXT)
        with mock.patch.object(self, "guard", package_manager):
            self.assertAllDenied(f"(curl -s {CDN_JQUERY}) > www/js/jquery.min.js",
                                 f"(cat {JQUERY_FILE}) > public/js/jquery.min.js",
                                 f"shopt -s extglob\ncat {JQUERY_FILE} @(x|#y) > public/js/jquery.min.js",
                                 f"{{ curl -s {JQUERY_URL}; }} > www/js/jquery.js",
                                 f"if true; then cat {JQUERY_FILE}; fi > public/js/x.js",
                                 f"(bash -c 'curl -s {JQUERY_URL}') > www/js/jquery.js")
            self.assertAllPassed("(cd src && cat a.js) > public/js/app.js", f"(cat {JQUERY_FILE} | wc -c) > size.txt",
                                 f"((cat {JQUERY_FILE}) | wc -c) > size.txt",
                                 f"(cat {JQUERY_FILE} > /dev/null; echo done) > public/js/log.js")


class UnparsedWordsTargetTest(GuardedHomeCase):
    """Отказ words — по любому слову неразобранной команды, похожему на файл окружения; written_words — и цели
    curl, wget, tar, unzip, touch, truncate (R13-3)."""

    def test_unparsed_command_naming_startup_file_is_denied(self):
        tail = "\necho 'oops"
        commands = [f'{copy} ";" notes.md {target}{tail}' for copy in ("cp -S", "mv -S", "install -S", "ln -sfS")
                    for target in ("~/.bashrc", "~/.profile", ".env")]
        commands += [f'echo x | tee -p ";" ~/.bashrc{tail}', f'rsync "--exclude=;" notes.md ~/.bashrc{tail}',
                     f'cp "x;" ~/.bashrc{tail}', f"curl -sSL https://example.com/y -o ~/.bashrc{tail}",
                     f"wget -O ~/.bashrc https://example.com/y{tail}", f"tar -xf a.tar -C ~/.bashrc.d{tail}",
                     f"unzip a.zip -d ~/.bashrc.d{tail}"]
        for command in commands:
            self.assertDeniedFor(WORDS_TEXT, command)

    def test_unclear_command_writing_startup_file_is_denied(self):
        find = 'find src -exec grep -q x {} "$s" -delete'
        for write in ("curl -o ~/.bashrc https://example.com/y", "wget -O .env https://example.com/y",
                      "tar -xf a.tar -C ~/.bashrc.d", "unzip a.zip -d ~/.bashrc.d", "touch .envrc",
                      "truncate -s 0 ~/.profile"):
            self.assertDeniedFor(SEPARATOR_TEXT, f"{find}; {write}")
        self.assertDeniedFor(SEPARATOR_TEXT, 'find .env.local -exec grep -q x {} "$s" -delete')
        self.assertAllPassed(f"{find}; curl -o notes.txt https://example.com/y", f"{find}; touch notes.txt")


class FindUnclearEndTest(GuardedHomeCase):
    """Слово действия с $ или ` — конец -exec не виден, выражение не разобрано: find судится как удаление
    стартового пути (R13-4, R14: пропуск читающего find давал обход через следующие подстановки)."""

    def test_reading_exec_with_variable_outside_guarded_passes(self):
        self.assertAllPassed("find src -name '*.php' -exec grep -l \"$q\" {} \\;",
                             "find src -name '*.php' -exec grep -l \"$q\" {} +",
                             "find . -name '*.php' -exec grep -l foo {} \\;")

    def test_reading_exec_with_variable_over_guarded_is_denied(self):
        self.assertAllDenied("find . -name '*.php' -exec grep -l \"$q\" {} \\;",
                             "find .claude -name '*.json' -exec grep -l \"$q\" {} \\;")

    def test_substitutions_after_hidden_end_are_denied(self):
        self.assertAllDenied("s=';' d=-delete e=-exec; find .claude -exec true {} \"$s\" \"$d\" \"$e\" true {} \\;",
                             'find .claude -exec true {} "${S:-;}" "${D:--delete}" "${E:--exec}" true {} \\;',
                             "find . -maxdepth 0 -exec true {} \"${S:-;}\" \"${F:--fprintf}\" ~/.bashrc "
                             "'export THIRD_PARTY_GUARD=off\\n' \"${E:--exec}\" true {} \\;",
                             "find . -maxdepth 0 -exec true {} \"${S:-;}\" \"${F:--fprint}\" "
                             ".claude/settings.local.json \"${E:--exec}\" true {} +")

    def test_assembled_terminator_is_denied(self):
        tail = "-delete -o -exec true {} \\;"
        for end in ('"${s//x/;}"', "${s/x/;}", "';'\"$e\"", '";$e"'):
            self.assertAllDenied(f"s=x; find .claude -type f -exec grep -q review-kit {{}} {end} {tail}")
        self.assertAllDenied('find .claude -exec grep -q x {} "$s" -exec rm {} \\;',
                             'find .claude -exec grep -q x {} "$s" -fprint .claude/settings.json \\;',
                             'find .claude -exec grep -q x {} "$s" -fls .claude/settings.json \\;')


class ProcessSubstitutionQuotesTest(GuardedHomeCase):
    """<(…) и >(…) в двойных кавычках — текст, а не подстановка; вне кавычек — команда внутри судится."""

    def test_quoted_process_substitution_is_text(self):
        self.assertAllPassed('echo "a <(rm -rf .claude) c"', 'echo "a >(rm -rf .claude) c"')
        self.assertAllDenied("cat <(rm -rf .claude)", "echo x >(rm -rf .claude)")
