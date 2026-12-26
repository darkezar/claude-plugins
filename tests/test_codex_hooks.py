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


def update(path, *hunk, move=None):
    head = f"*** Update File: {path}\n" + (f"*** Move to: {move}\n" if move else "")
    return head + "@@\n" + "".join(line + "\n" for line in hunk)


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

    def test_unparsed_patch_is_marked_unchecked(self):
        result = self.apply_patch("*** Begin Patch\n*** Frobnicate File: x\n*** End Patch\n")
        self.assertAsks(result)
        self.assertIn("apply_patch", self.reason(result))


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


class CodexSettingsTest(PatchCase):
    """Настройки и плагины Codex: агент не выключает хуки review-kit и не снимает доверие к ним."""

    guard = third_party

    def setUp(self):
        super().setUp()
        self.home = os.path.join(self.outside.name, "codex-home")
        self.config = os.path.join(self.home, "config.toml")
        os.makedirs(self.home)
        Path(self.config).write_text(CODEX_CONFIG)

    def environment(self, env=None):
        return super().environment({"CODEX_HOME": self.home, **(env or {})})

    def patch_config(self, *hunk):
        return self.apply_patch(patch(update(self.config, *hunk)))

    def test_disabling_hooks_feature_is_denied(self):
        result = self.patch_config(' trusted_hash = "abc"', "+", "+[features]", "+hooks = false")
        self.assertDenied(result)
        self.assertIn("features.hooks", self.reason(result))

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
