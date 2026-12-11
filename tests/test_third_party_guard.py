"""Хук review-kit, который не даёт подключить к страницам ресурсы со сторонних серверов."""

import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "plugins/review-kit/hooks/third_party_guard.py"
HOOKS_JSON = ROOT / "plugins/review-kit/hooks/hooks.json"

spec = importlib.util.spec_from_file_location("third_party_guard", HOOK)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

GOOGLE_IMPORT = '@import url("https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap");'


class ThirdPartyGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def run_hook(self, tool_name, tool_input, env=None):
        payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input, "cwd": self.cwd})
        out = io.StringIO()
        with mock.patch.dict(os.environ, env or {}, clear=False), \
                mock.patch("sys.stdin", io.StringIO(payload)), redirect_stdout(out):
            guard.main()
        return json.loads(out.getvalue()) if out.getvalue().strip() else None

    def assertDenied(self, decision):
        self.assertIsNotNone(decision, "хук пропустил подключение со стороннего сервера")
        self.assertEqual("deny", decision["hookSpecificOutput"]["permissionDecision"])

    def write_file(self, relative, content):
        path = Path(self.cwd, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return str(path)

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
        path = self.write_file("www/css/site.css", GOOGLE_IMPORT + "\nbody { margin: 0; }\n")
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
        self.write_file(".claude/third-party-guard.json", json.dumps({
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

    def test_hook_is_registered_for_writing_tools(self):
        hooks = json.loads(HOOKS_JSON.read_text())["hooks"]["PreToolUse"]
        matchers = {m for entry in hooks for m in entry["matcher"].split("|")}
        self.assertTrue({"Write", "Edit", "MultiEdit", "Bash"} <= matchers)
        command = hooks[0]["hooks"][0]["command"]
        self.assertIn("${CLAUDE_PLUGIN_ROOT}/hooks/third_party_guard.py", command)


if __name__ == "__main__":
    unittest.main()
