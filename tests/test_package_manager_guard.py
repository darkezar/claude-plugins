"""Хук review-kit: сторонний код попадает в репозиторий только через пакетный менеджер."""

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
HOOKS_DIR = ROOT / "plugins/review-kit/hooks"
HOOK = HOOKS_DIR / "package_manager_guard.py"
HOOKS_JSON = HOOKS_DIR / "hooks.json"

sys.path.insert(0, str(HOOKS_DIR))
spec = importlib.util.spec_from_file_location("package_manager_guard", HOOK)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

JQUERY = "https://code.jquery.com/jquery-3.7.1.min.js"
MINIFIED_JS = ";".join(
    f"function f{i}(a,b){{if(a)return this.x{i}=new Map;for(var c=0;c<b;c++)a+=c;return a}}" for i in range(40)
)
MINIFIED_CSS = "".join(f".c{i}{{margin:{i}px;padding:0;color:#{i:03x}}}" for i in range(60))


class PackageManagerGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = os.path.realpath(self.tmp.name)
        self.outside = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()
        self.outside.cleanup()

    def run_hook(self, tool_name, tool_input, env=None):
        payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input, "cwd": self.cwd})
        out = io.StringIO()
        environment = {"CLAUDE_PROJECT_DIR": self.cwd, "THIRD_PARTY_GUARD": "", "PACKAGE_MANAGER_GUARD": ""}
        environment.update(env or {})
        with mock.patch.dict(os.environ, environment, clear=False), \
                mock.patch("sys.stdin", io.StringIO(payload)), redirect_stdout(out):
            guard.main()
        return json.loads(out.getvalue()) if out.getvalue().strip() else None

    def bash(self, command):
        return self.run_hook("Bash", {"command": command})

    def write(self, relative, content):
        return self.run_hook("Write", {"file_path": os.path.join(self.cwd, relative), "content": content})

    def assertDenied(self, decision):
        self.assertIsNotNone(decision, "хук пропустил сторонний код в обход пакетного менеджера")
        self.assertEqual("deny", decision["hookSpecificOutput"]["permissionDecision"])

    def put(self, relative, content=""):
        path = Path(self.cwd, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return str(path)

    # Bash: скачивание

    def test_curl_and_wget_into_project_are_denied(self):
        for command in (
            f"curl -o public/js/jquery.min.js {JQUERY}",
            f"curl -sSLo public/js/jquery.js {JQUERY}",
            f"curl --output=www/css/bootstrap.css https://cdn.example.com/bootstrap.css",
            f"cd public/js && curl -LO {JQUERY}",
            f"curl -L --output-dir public/js -O {JQUERY}",
            f"curl -fsSL {JQUERY} > public/js/jquery.js",
            f"curl -s {JQUERY} | tee public/js/jquery.js >/dev/null",
            f"wget {JQUERY} -O public/js/jquery.js",
            f"wget -qO public/js/jquery.js {JQUERY}",
            f"wget -P public/fonts https://cdn.example.com/inter/Inter.woff2",
            f"mkdir -p public/js && \\\n  curl -L {JQUERY} \\\n  -o public/js/jquery.js",
            "curl -o public/js/xlsx.full.min.js.map https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js.map",
        ):
            with self.subTest(command=command):
                decision = self.bash(command)
                self.assertDenied(decision)
                self.assertIn("в проект", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_library_archive_unpacked_into_project_is_denied(self):
        tmp = self.outside.name
        for command in (
            "curl -L https://github.com/x/lib/releases/download/v1.2.0/lib.tgz | tar -xz -C public/vendor/lib",
            f"curl -Lo {tmp}/lib.zip https://example.com/lib-1.2.0.zip && unzip {tmp}/lib.zip -d public/lib",
            f"wget -q https://example.com/lib.tar.gz -O {tmp}/lib.tgz && tar xzf {tmp}/lib.tgz -C www/js_library",
            "npm pack jquery && tar -xzf jquery-3.7.1.tgz -C public/js",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    # Bash: ручные копии из node_modules и vendor

    def test_copy_from_node_modules_or_vendor_into_repo_is_denied(self):
        self.put("composer.json", "{}")
        for command in (
            "cp node_modules/jquery/dist/jquery.min.js public/js/",
            "cp -r node_modules/@fontsource/inter/files public/fonts/inter",
            "rsync -a node_modules/chart.js/dist/ public/vendor/chart/",
            "cp node_modules/xlsx/dist/* www/js_library/xlsx/",
            "mv node_modules/flatpickr/dist/flatpickr.css web/css/",
            "cp vendor/npm-asset/jquery/dist/jquery.js web/js/jquery.js",
            "cp -R vendor/bower-asset/select2/dist web/select2",
            "cat node_modules/jquery/dist/jquery.min.js > public/js/jquery.js",
            "cp node_modules/jquery/dist/jquery.min.js public/js/ 2>&1",
        ):
            with self.subTest(command=command):
                decision = self.bash(command)
                self.assertDenied(decision)
                self.assertIn("node_modules/vendor", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_heredoc_writing_minified_file_is_denied(self):
        self.assertDenied(self.bash("cat > public/js/lib.min.js <<'EOF'\n!function(){}();\nEOF"))

    # Write / Edit

    def test_minified_file_or_bundle_written_outside_node_modules_is_denied(self):
        cases = {
            "public/js/jquery.min.js": "/* any */\nvar a=1;\n",
            "web/css/select2.min.css": ".a{b:c}",
            "public/js/lib.js": MINIFIED_JS,
            "public/css/lib.css": MINIFIED_CSS,
        }
        for path, content in cases.items():
            with self.subTest(file=path):
                self.assertDenied(self.write(path, content))

    def test_foreign_license_banner_is_denied(self):
        for path, content in {
            "www/js_library/jquery.js": "/*! jQuery v3.7.1 | (c) OpenJS Foundation and other contributors | jquery.org/license */\n(function(){})();\n",
            "public/js/xlsx.js": "/*! xlsx.js (C) 2013-present SheetJS -- http://sheetjs.com */\nvar XLSX = {};\n",
            "src/vendor-lib/chart.js": "/**\n * Chart.js v4.4.0\n * @license\n * (c) 2023 Chart.js Contributors\n * Released under the MIT License\n */\nexport default {};\n",
        }.items():
            with self.subTest(file=path):
                decision = self.write(path, content)
                self.assertDenied(decision)
                self.assertIn("лицензионная шапка", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_edit_pasting_minified_bundle_is_denied(self):
        self.assertDenied(self.run_hook("Edit", {
            "file_path": os.path.join(self.cwd, "public/js/app.js"),
            "old_string": "// libs", "new_string": "// libs\n" + MINIFIED_JS,
        }))

    def test_denial_explains_why_and_what_to_do(self):
        text = self.bash(f"curl -o public/js/jquery.js {JQUERY}")["hookSpecificOutput"]["permissionDecisionReason"]
        for expected in ("lock-файл", "аудит уязвимостей", "лицензия", "npm i", "composer require",
                         "адресу архива", "другим инструментом", "allow_vendored_paths"):
            self.assertIn(expected, text)

    # Что пропускается

    def test_package_managers_and_builds_pass(self):
        for command in (
            "npm i jquery",
            "npm install --save-dev @fontsource/inter",
            "npm ci",
            "npm i https://cdn.sheetjs.com/xlsx-0.20.3/xlsx-0.20.3.tgz",
            "yarn add chart.js",
            "pnpm add firebase",
            "composer require npm-asset/jquery:^3.7",
            "composer install --no-dev && composer update npm-asset/fontsource--inter",
            "npm run build",
            "npx vite build",
            "php artisan vendor:publish --tag=laravel-assets",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_downloads_outside_project_and_non_code_pass(self):
        tmp = self.outside.name
        for command in (
            f"curl -o /tmp/jquery.js {JQUERY}",
            f"curl -sSLo {tmp}/jquery.js {JQUERY}",
            f"cd {tmp} && curl -LO {JQUERY}",
            f"curl -s {JQUERY} | head -c 200",
            f"curl -s {JQUERY} | sha256sum",
            "curl -s https://registry.npmjs.org/jquery | jq -r '.\"dist-tags\".latest'",
            "curl -I https://cdn.example.com/x.js",
            "curl -o docs/report.pdf https://example.com/report.pdf",
            "curl -o public/js/app.js http://localhost:5173/src/app.js",
            f"curl -Lo {tmp}/lib.tgz https://example.com/lib.tgz && tar xzf {tmp}/lib.tgz -C {tmp}",
            "tar -czf backup.tgz public/js",
            "tar xzf fixtures/sample.tgz -C build/",
            "curl -fsSL https://get.example.sh | bash",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_reading_node_modules_passes(self):
        for command in (
            "grep -rn 'initializeApp' node_modules/firebase/app/dist | head",
            "ls node_modules/@fontsource/inter/files",
            "cat node_modules/jquery/package.json",
            "cat node_modules/jquery/dist/jquery.js | wc -l",
            "head -n 5 node_modules/xlsx/dist/xlsx.full.min.js",
            "cp vendor/laravel/framework/src/Illuminate/Foundation/Console/stubs/model.stub stubs/",
            "cp -r node_modules/jquery /tmp/jquery-copy",
            "cp src/app.js src/app.backup.js",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_ordinary_code_with_long_data_line_passes(self):
        base64 = "A" * 5000
        records = ", ".join(f'{{"id": {i}, "name": "item {i}"}}' for i in range(200))
        for path, content in {
            "src/logo.js": f"export const LOGO = 'data:image/png;base64,{base64}';\n",
            "src/data.js": f"export const ITEMS = [{records}];\n",
            "src/icons.css": f'.logo {{ background: url("data:image/svg+xml;base64,{base64}"); }}\n',
            "src/app.js": "import $ from 'jquery';\n\nexport function init() {\n  return $('#app');\n}\n",
            "src/styles.scss": "/*! Keep this comment in the build output */\n.a { color: red; }\n",
        }.items():
            with self.subTest(file=path):
                self.assertIsNone(self.write(path, content))

    def test_own_license_header_passes(self):
        self.put("package.json", json.dumps({"name": "@acme/portal", "author": "Acme Team"}))
        self.assertIsNone(self.write("src/widget.js",
                                     "/**\n * @license MIT\n * Copyright (c) 2026 Acme Team\n */\nexport const x = 1;\n"))

    def test_package_directories_are_not_checked(self):
        self.put("composer.json", "{}")
        for path in ("node_modules/jquery/dist/jquery.min.js", "vendor/npm-asset/jquery/dist/jquery.min.js",
                     "frontend/node_modules/x/x.js"):
            with self.subTest(file=path):
                self.assertIsNone(self.write(path, MINIFIED_JS))

    def test_public_vendor_without_composer_is_a_manual_copy(self):
        self.assertDenied(self.write("public/vendor/jquery/jquery.min.js", "var a;"))

    def test_existing_banner_in_rewritten_file_is_not_new(self):
        banner = "/*! jQuery v3.6.0 | (c) OpenJS Foundation */\n"
        path = self.put("www/js_library/jquery-patch.js", banner + "var a = 1;\n")
        self.assertIsNone(self.run_hook("Write", {"file_path": path, "content": banner + "var a = 2;\n"}))

    def test_project_allowlist_for_vendored_paths(self):
        self.put(".claude/third-party-guard.json", json.dumps({"allow_vendored_paths": ["www/js_library/**"]}))
        self.assertIsNone(self.write("www/js_library/jquery/jquery.min.js", MINIFIED_JS))
        self.assertIsNone(self.bash(f"curl -o www/js_library/jquery/jquery.js {JQUERY}"))
        self.assertDenied(self.bash(f"curl -o public/js/jquery.js {JQUERY}"))

    def test_switched_off_by_environment(self):
        for env in ({"PACKAGE_MANAGER_GUARD": "off"}, {"THIRD_PARTY_GUARD": "off"}):
            with self.subTest(env=env):
                self.assertIsNone(self.run_hook("Bash", {"command": f"curl -o public/js/jq.js {JQUERY}"}, env=env))

    def test_hook_is_registered_next_to_third_party_guard(self):
        entries = json.loads(HOOKS_JSON.read_text())["hooks"]["PreToolUse"]
        commands = [h["command"] for entry in entries for h in entry["hooks"]
                    if {"Write", "Edit", "MultiEdit", "Bash"} <= set(entry["matcher"].split("|"))]
        self.assertIn('python3 "${CLAUDE_PLUGIN_ROOT}/hooks/package_manager_guard.py"', commands)


if __name__ == "__main__":
    unittest.main()
