"""Хук review-kit, который не даёт подключить к страницам ресурсы со сторонних серверов."""

import json
import os
import unittest
from pathlib import Path
from unittest import mock

from hook_testcase import HookTestCase, hook_commands, load_hook

guard = load_hook("third_party_guard")

GOOGLE_IMPORT = '@import url("https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap");'
CONFIG = ".claude/third-party-guard.json"


class ThirdPartyGuardTest(HookTestCase):
    guard = guard

    # Что блокируется

    def test_new_google_fonts_import_in_scss_is_denied(self):
        # Тот случай, с которого всё началось: 15 экранов CRM тянули Inter с Google Fonts.
        decision = self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "views/screen/index.scss"),
            "content": '@use "tokens";\n' + GOOGLE_IMPORT + "\n.root { font-family: Inter; }\n",
        })
        self.assertDenied(decision)
        self.assertIn("fonts.googleapis.com", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_cdn_script_stylesheet_and_preconnect_are_denied(self):
        cases = {
            "page.html": '<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0"></script>',
            "layout.php": '<link rel="stylesheet" href="https://unpkg.com/x@1/dist/x.css">',
            "head.tsx": '<link rel="preconnect" href={"https://fonts.gstatic.com"} crossOrigin="" />',
            "app.js": "script.src = 'https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.mini.min.js';",
            "Asset.php": "$view->registerJsFile('https://code.jquery.com/jquery-3.6.0.min.js');",
            "theme.css": "td.dt-control { background: url(https://www.datatables.net/details_open.png); }",
            "card.vue": '<img src="https://images.example.com/avatar.png" alt="">',
        }
        for name, line in cases.items():
            with self.subTest(file=name):
                self.assertDenied(self.run_hook("Write", {
                    "file_path": os.path.join(self.cwd, name), "content": line + "\n",
                }))

    def test_attribute_on_its_own_line_of_multiline_tag_is_denied(self):
        self.assertDenied(self.run_hook("Edit", {
            "file_path": os.path.join(self.cwd, "layouts/main.php"),
            "old_string": "<?php $this->head() ?>",
            "new_string": '<?php $this->head() ?>\n<script\n    src="https://code.jquery.com/jquery-3.6.0.min.js"\n></script>',
        }))

    def test_heredoc_into_stylesheet_is_denied(self):
        decision = self.run_hook("Bash", {
            "command": f"cat > www/css/site.css <<'EOF'\n{GOOGLE_IMPORT}\nEOF",
        })
        self.assertDenied(decision)
        self.assertIn("через Edit", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_sed_in_place_adding_cdn_is_denied(self):
        self.assertDenied(self.run_hook("Bash", {
            "command": "sed -i 's#/js/app.js#https://cdn.example.com/app.js#' public/index.html "
                       "&& sed -i '1i <script src=\"https://cdn.example.com/app.js\"></script>' public/index.html",
        }))

    def test_static_es_import_and_reexport_from_foreign_url_are_denied(self):
        # Так в CRM мимо хука прошёл Firebase SDK с gstatic.
        cases = {
            "firebase.js": "import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.13.0/firebase-app.js';",
            "multiline.ts": "import {\n  getMessaging,\n  getToken,\n} from \"https://www.gstatic.com/firebasejs/10.13.0/firebase-messaging.js\";",
            "side-effect.mjs": "import 'https://cdn.example.com/polyfill.js';",
            "reexport.js": "export { getAuth } from 'https://www.gstatic.com/firebasejs/10.13.0/firebase-auth.js';",
            "reexport-all.js": "export * from '//cdn.example.com/lib.mjs';",
            "page.html": '<script type="module">\nimport { h } from "https://esm.sh/preact@10";\n</script>',
        }
        for name, content in cases.items():
            with self.subTest(file=name):
                decision = self.run_hook("Write", {
                    "file_path": os.path.join(self.cwd, name), "content": content + "\n",
                })
                self.assertDenied(decision)
                self.assertIn("ES-импорт", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_import_scripts_in_service_worker_is_denied(self):
        for line in (
            "importScripts('https://www.gstatic.com/firebasejs/10.13.0/firebase-app-compat.js');",
            "importScripts('/sw/local.js', \"https://www.gstatic.com/firebasejs/10.13.0/firebase-messaging-compat.js\");",
        ):
            with self.subTest(line=line):
                decision = self.run_hook("Write", {
                    "file_path": os.path.join(self.cwd, "public/firebase-messaging-sw.js"), "content": line + "\n",
                })
                self.assertDenied(decision)
                self.assertIn("importScripts", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_denial_points_to_package_manager_not_manual_copy(self):
        text = self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "index.scss"), "content": GOOGLE_IMPORT,
        })["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("@fontsource", text)
        self.assertIn("npm i", text)
        self.assertNotIn("в статику", text)

    # Что пропускается

    def test_edit_that_removes_google_import_passes(self):
        self.assertIsNone(self.run_hook("Edit", {
            "file_path": os.path.join(self.cwd, "views/screen/index.scss"),
            "old_string": '@use "tokens";\n' + GOOGLE_IMPORT + "\n",
            "new_string": '@use "tokens";\n',
        }))

    def test_edit_around_existing_line_does_not_count_it_as_new(self):
        self.assertIsNone(self.run_hook("Edit", {
            "file_path": os.path.join(self.cwd, "views/screen/index.scss"),
            "old_string": GOOGLE_IMPORT + "\n.root { color: red; }",
            "new_string": GOOGLE_IMPORT + "\n.root { color: var(--text); }",
        }))

    def test_rewriting_file_keeps_old_lines_but_catches_new_ones(self):
        path = self.put("www/css/site.css", GOOGLE_IMPORT + "\nbody { margin: 0; }\n")
        self.assertIsNone(self.run_hook("Write", {
            "file_path": path, "content": GOOGLE_IMPORT + "\nbody { margin: 4px; }\n",
        }))
        self.assertDenied(self.run_hook("Write", {
            "file_path": path,
            "content": GOOGLE_IMPORT + '\n@import url("https://cdn.example.com/reset.css");\n',
        }))

    def test_local_resources_and_navigation_links_pass(self):
        content = "\n".join([
            '@import url("fonts/inter.css");',
            '<link rel="stylesheet" href="/css/site.css">',
            '<link rel="canonical" href="https://crm.example.com/page">',
            '<a href="https://docs.example.com">Документация</a>',
            '<script src="/js_library/jquery/jquery-3.6.0.min.js"></script>',
            '<img src="/img/logo.svg">',
            "const api = new URL('https://api.example.com/v1');",
            "src: url(\"../../fonts/inter/inter-latin-wght-normal.woff2\") format(\"woff2\");",
        ])
        self.assertIsNone(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "page.php"), "content": content,
        }))

    def test_local_and_package_imports_pass(self):
        content = "\n".join([
            "import { initializeApp } from 'firebase/app';",
            "import Chart from \"chart.js/auto\";",
            "export { getAuth } from './auth.js';",
            "import * as XLSX from 'xlsx';",
            "importScripts('/sw/firebase-app-compat.js');",
            "const docs = 'see https://firebase.google.com/docs for import from details';",
            "// import from https://example.com is described in README",
        ])
        self.assertIsNone(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "src/push.js"), "content": content,
        }))

    def test_files_browser_never_gets_are_not_checked(self):
        for name in ("README.md", "notes.txt", "backend/tests/LayoutTest.php", "src/guard.test.ts",
                     "node_modules/pkg/index.js", "vendor/lib/view.php"):
            with self.subTest(file=name):
                self.assertIsNone(self.run_hook("Write", {
                    "file_path": os.path.join(self.cwd, name), "content": GOOGLE_IMPORT,
                }))

    def test_bash_that_only_reads_passes(self):
        for command in (
            'grep -rn "fonts.googleapis.com" src | head',
            "git grep -nE 'fonts\\.(googleapis|gstatic)\\.com' -- '*.scss' > /tmp/found.txt",
            "git commit -F - <<'MSG'\nfix: убран импорт fonts.googleapis.com из site.css\nMSG",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.run_hook("Bash", {"command": command}))

    def test_project_allowlist_and_ignored_paths(self):
        self.put(".claude/third-party-guard.json", json.dumps({
            "allow_hosts": ["pay.example.com"], "ignore_paths": ["legacy/selenium/**"],
        }))
        self.assertIsNone(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "checkout.html"),
            "content": '<script src="https://pay.example.com/widget.js"></script>',
        }))
        self.assertIsNone(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "legacy/selenium/site.php"),
            "content": '<script src="https://cdn.example.com/x.js"></script>',
        }))
        self.assertDenied(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "checkout.html"),
            "content": '<script src="https://cdn.example.com/x.js"></script>',
        }))

    def test_switched_off_by_environment(self):
        self.assertIsNone(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "index.scss"), "content": GOOGLE_IMPORT,
        }, env={"THIRD_PARTY_GUARD": "off"}))

    # Регрессии полного ревью PR #8

    def test_import_map_setattribute_and_annotated_dynamic_import_are_denied(self):
        cases = {
            "page.html": '<script type="importmap">\n{"imports": {\n  "vue": "https://unpkg.com/vue@3/dist/vue.esm-browser.js"\n}}\n</script>',
            "loader.js": "el.setAttribute('src', 'https://cdn.example.com/widget.js');",
            "styles.ts": 'link.setAttribute("href", "//cdn.example.com/theme.css");',
            "lazy.js": "const m = await import(/* webpackIgnore: true */ 'https://esm.sh/lodash-es');",
        }
        for name, content in cases.items():
            with self.subTest(file=name):
                self.assertDenied(self.run_hook("Write", {
                    "file_path": os.path.join(self.cwd, name), "content": content + "\n",
                }))

    def test_url_in_comment_after_export_is_not_es_import(self):
        content = "\n".join([
            'export { widget } // re-exported from "https://cdn.example.com/widget.js" before',
            "import x from './x.js' /* was from 'https://cdn.example.com/x.js' */",
        ])
        self.assertIsNone(self.run_hook("Write", {
            "file_path": os.path.join(self.cwd, "src/widget.js"), "content": content,
        }))

    def test_agent_editing_exceptions_file_is_denied(self):
        path = os.path.join(self.cwd, CONFIG)
        for tool_name, tool_input in (
            ("Write", {"file_path": path, "content": '{"allow_hosts": ["cdn.example.com"]}'}),
            ("Edit", {"file_path": path, "old_string": "[]", "new_string": '["cdn.example.com"]'}),
            ("MultiEdit", {"file_path": path, "edits": [{"old_string": "[]", "new_string": '["x"]'}]}),
            ("Bash", {"command": f"echo '{{\"allow_hosts\": [\"cdn.example.com\"]}}' > {CONFIG}"}),
            ("Bash", {"command": f"echo '{{}}' >> ./{CONFIG}"}),
            ("Bash", {"command": f"jq '.allow_hosts += [\"x\"]' {CONFIG} | tee {CONFIG}.new && mv {CONFIG}.new {CONFIG}"}),
            ("Bash", {"command": f"sed -i 's/\\[\\]/[\"x\"]/' {CONFIG}"}),
            ("Bash", {"command": f"cp /tmp/third-party-guard.json {CONFIG}"}),
            ("Bash", {"command": "cp /tmp/third-party-guard.json .claude/"}),
        ):
            with self.subTest(tool=tool_name, data=tool_input):
                decision = self.run_hook(tool_name, tool_input)
                self.assertDenied(decision)
                self.assertIn("исключения вносит человек", self.reason(decision))
        for command in (f"cat {CONFIG}", f"jq . {CONFIG} > /tmp/config.json", f"cp {CONFIG} /tmp/"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_config_is_looked_up_from_edited_file(self):
        repo = Path(self.cwd, "crm")
        (repo / ".git").mkdir(parents=True)
        self.put("crm/" + CONFIG, json.dumps({"allow_hosts": ["pay.example.com"], "ignore_paths": ["legacy/**"]}))
        self.assertIsNone(self.write("crm/checkout.html", '<script src="https://pay.example.com/widget.js"></script>'))
        self.assertIsNone(self.write("crm/legacy/old.html", '<script src="https://cdn.example.com/x.js"></script>'))
        self.assertDenied(self.write("crm/checkout.html", '<script src="https://cdn.example.com/x.js"></script>'))

    def test_broken_config_values_do_not_open_or_crash_the_hook(self):
        line = '<script src="https://cdn.example.com/x.js"></script>'
        for config in ({"allow_hosts": None, "ignore_paths": None}, {"allow_hosts": "cdn.example.com"},
                       {"ignore_paths": "**"}, {"allow_hosts": [None, 5]}, ["cdn.example.com"]):
            with self.subTest(config=config):
                self.put(CONFIG, json.dumps(config))
                self.assertDenied(self.write("page.html", line))
        for raw in ("{not json", "", "null"):
            with self.subTest(raw=raw):
                self.put(CONFIG, raw)
                self.assertDenied(self.write("page.html", line))

    def test_hook_error_asks_human_instead_of_passing(self):
        with mock.patch.object(guard, "findings", side_effect=RuntimeError("boom")):
            decision = self.write("page.html", "<p>x</p>")
        self.assertAsks(decision)
        self.assertIn("third_party_guard", self.reason(decision))
        self.assertIn("RuntimeError", self.reason(decision))

    def test_registered_command_runs(self):
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        payload = {"tool_name": "Write", "cwd": self.cwd,
                   "tool_input": {"file_path": os.path.join(self.cwd, "index.scss"), "content": GOOGLE_IMPORT}}
        self.assertDenied(self.run_command(command, payload))

    def test_special_file_at_edited_path_is_not_read(self):
        page = Path(self.cwd, "public/app.js")
        page.parent.mkdir(parents=True)
        page.symlink_to("/dev/zero")
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        payload = {"tool_name": "Write", "cwd": self.cwd,
                   "tool_input": {"file_path": str(page), "content": "export {};\n"}}
        self.assertIsNone(self.run_command(command, payload, timeout=10))

    def test_hook_is_registered_for_writing_tools(self):
        self.assertIn('python3 "${CLAUDE_PLUGIN_ROOT}/hooks/third_party_guard.py"', hook_commands())


if __name__ == "__main__":
    unittest.main()
