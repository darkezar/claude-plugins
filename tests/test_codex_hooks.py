"""Хуки review-kit в Codex: apply_patch, тексты для агента Codex и файл хуков пакета Codex."""

import json
import os
import shlex
import subprocess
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
FONTS_PATCH = patch(add("src/fonts.scss", GOOGLE_IMPORT))
INNOCENT_PATCH = patch(add("src/sum.js", "export const sum = 1;"))
DECOY = "cat >/dev/null <<'EOF'\n" + INNOCENT_PATCH + "EOF"


class HeredocLabelTest(PatchCase):
    """Метка heredoc разбирается по правилам bash, тело связано со своей командой (R2-C1, R2-I3)."""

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

    def test_each_command_gets_its_own_body(self):
        # Тело второго heredoc принадлежит второй команде: в каталоге /a его не судят.
        self.put("b/x.txt", "old\n")
        os.makedirs(os.path.join(self.cwd, "a"))
        first = patch(add("x.txt", "new"))
        second = patch(update("x.txt", "-old", "+new"))
        command = f"cd a && apply_patch <<'EOF'\n{first}EOF\ncd ../b && apply_patch <<'EOF'\n{second}EOF"
        self.assertIsNone(self.bash(command))

    def test_many_heredoc_patches_are_checked_in_time(self):
        command = "\n".join(f"apply_patch <<'EOF'\n{patch(add(f'src/f{i}.txt', 'x'))}EOF" for i in range(100))
        self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash(command + f"\napply_patch <<'EOF'\n{FONTS_PATCH}EOF"))

    def test_heredoc_in_quotes_comment_or_arithmetic_is_not_a_heredoc(self):
        for command in (f'echo "<<EOF" > notes.txt', "echo $((1 << 2)) # <<EOF", "x=1 # cat <<EOF"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_scan_matches_bash_rules(self):
        stripped, _, docs = _common.scan_heredocs("cat <<'A' <<\\B\na\nA\nb\nB\necho done")
        self.assertEqual([("A", True, "a\n", True), ("B", True, "b\n", True)], [tuple(d) for d in docs])
        self.assertEqual("cat <<'A' <<\\B\necho done", stripped)
        _, _, docs = _common.scan_heredocs("cat <<EOF\nx\\\nEOF\ny\nEOF\n")
        self.assertEqual("xEOF\ny\n", docs[0].body)  # без кавычек строки склеиваются по \ в конце


class ShellPatchLiteralTest(PatchCase):
    """$ и ` в одинарных кавычках и в heredoc с меткой в кавычках — текст патча, а не подстановка (R2-I2)."""

    guard = third_party
    PHP = patch(add("src/a.php", "<?php $x = `ls`; echo \"$x\";"))

    def test_literal_dollar_and_backtick_are_visible(self):
        for command in (f"apply_patch {shlex.quote(self.PHP)}", f"apply_patch <<'EOF'\n{self.PHP}EOF",
                        f"apply_patch <<\\EOF\n{self.PHP}EOF", f"apply_patch <<< {shlex.quote(self.PHP)}",
                        "apply_patch <<EOF\n" + self.PHP.replace("$", "\\$").replace("`", "\\`") + "EOF"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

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
