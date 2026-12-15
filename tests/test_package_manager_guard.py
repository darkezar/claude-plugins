"""Хук review-kit: сторонний код попадает в репозиторий только через пакетный менеджер."""

import json
import os
import shutil
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from hook_testcase import HOOKS_DIR, HookTestCase, hook_commands, load_hook

guard = load_hook("package_manager_guard")

JQUERY = "https://code.jquery.com/jquery-3.7.1.min.js"
MINIFIED_JS = ";".join(
    f"function f{i}(a,b){{if(a)return this.x{i}=new Map;for(var c=0;c<b;c++)a+=c;return a}}" for i in range(40)
)
MINIFIED_CSS = "".join(f".c{i}{{margin:{i}px;padding:0;color:#{i:03x}}}" for i in range(60))


class GuardCase(HookTestCase):
    guard = guard

    def no_temp(self):
        """Временные каталоги — не /tmp: в тестах и проект, и «соседи» лежат в /tmp."""
        return mock.patch.object(guard, "temp_roots", return_value={"/nonexistent-temp"})


class DownloadsTest(GuardCase):
    """curl, wget и распаковка архивов: скачанное в проект — отказ, остальное проходит."""

    def test_curl_and_wget_into_project_are_denied(self):
        for command in (
            f"curl -o public/js/jquery.min.js {JQUERY}",
            f"curl -sSLo public/js/jquery.js {JQUERY}",
            "curl --output=www/css/bootstrap.css https://cdn.example.com/bootstrap.css",
            f"cd public/js && curl -LO {JQUERY}",
            f"curl -L --output-dir public/js -O {JQUERY}",
            f"curl -fsSL {JQUERY} > public/js/jquery.js",
            f"curl -s {JQUERY} | tee public/js/jquery.js >/dev/null",
            f"wget {JQUERY} -O public/js/jquery.js",
            f"wget -qO public/js/jquery.js {JQUERY}",
            "wget -P public/fonts https://cdn.example.com/inter/Inter.woff2",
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

    def test_denial_explains_why_and_what_to_do(self):
        text = self.bash(f"curl -o public/js/jquery.js {JQUERY}")["hookSpecificOutput"]["permissionDecisionReason"]
        for expected in ("lock-файл", "аудит уязвимостей", "лицензия", "npm i", "composer require",
                         "адресу архива", "другим инструментом", "allow_vendored_paths"):
            self.assertIn(expected, text)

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

    def test_local_address_with_userinfo_is_not_local(self):
        # Хост тут evil.example.net: всё до «@» — имя и пароль, а не адрес своей машины.
        for command in (
            "curl -o public/js/app.js http://localhost:5173@cdn.example.com/app.js",
            "curl -o public/js/app.js http://localhost:x@evil.example.net/app.js",
            "wget -O public/js/app.js http://127.0.0.1:80@evil.example.net/app.js",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash("curl -o public/js/app.js http://[::1]:5173/app.js"))

    def test_wget_to_stdout_is_not_a_file_in_project(self):
        for command in (
            f"wget -qO- {JQUERY} | sha256sum",
            f"wget -O- {JQUERY} | head -c 200",
            f"wget -O - {JQUERY} | wc -c",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash(f"wget -qO- {JQUERY} > public/js/jquery.js"))

    def test_extraction_counts_only_archive_downloaded_in_same_command(self):
        tmp = self.outside.name
        for command in (
            f"curl -fsS https://api.github.com/repos/x/y -o {tmp}/info.json && tar xzf fixtures/sample.tgz -C build/",
            "npm pack && tar -xzf my-app-1.0.0.tgz -C build/",
            "npm pack --dry-run jquery && tar -xzf jquery-3.7.1.tgz -C public/js",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        for command in (
            "curl -Lo lib.tgz https://example.com/lib.tgz && tar xzf lib.tgz -C public/lib",
            "npm pack jquery --pack-destination build && tar -xzf build/jquery-3.7.1.tgz -C public/js",
            "wget -qO- https://example.com/lib.tgz | tar -xz -C public/lib",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_download_pipeline_written_by_any_command_is_denied(self):
        for command in (
            f"curl -s {JQUERY} | cat > public/js/jquery.js",
            f"curl -s {JQUERY} | gunzip | tee public/js/jquery.js",
            f"wget -qO- {JQUERY} | sed 's/a/b/' > public/js/jquery.js",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash("curl -s https://registry.npmjs.org/jquery | jq . > docs/jquery.json"))

    def test_url_without_scheme_is_an_address(self):
        for command in (
            "curl -o public/js/jquery.js code.jquery.com/jquery-3.7.1.min.js",
            "wget -P public/js cdn.example.com/lib/x.js",
            "curl -LO cdn.example.com/lib/x.css --output-dir public/css",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash("curl -H 'Host: cdn.example.com/x.js' -o public/js/app.js localhost:5173/app.js"))


class CopiesTest(GuardCase):
    """Ручные копии из node_modules, vendor, временных каталогов и скачанного в этой же команде."""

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

    def test_renaming_node_modules_itself_passes(self):
        for command in ("mv node_modules node_modules.bak", "mv node_modules.bak node_modules"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.put("node_modules/flatpickr/dist/flatpickr.js")
        self.assertDenied(self.bash("mv node_modules/flatpickr/dist public/flatpickr"))

    def test_copy_to_remote_host_passes(self):
        for command in (
            "rsync -a node_modules/chart.js/dist/ deploy@web1:/var/www/chart/",
            "rsync -avz -e 'ssh -p 2222' node_modules/chart.js/dist/ web1:/srv/static/",
            "rsync -a node_modules/chart.js/dist/ rsync://mirror.example.com/static/",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_copy_from_temp_or_downloads_into_project_is_denied(self):
        tmp = self.outside.name
        for command in (
            f"curl -o {tmp}/jquery.js {JQUERY} && cp {tmp}/jquery.js public/js/",
            f"mv {tmp}/jquery.js public/js/jquery.js",
            f"cp -r {tmp}/lib public/lib",
            f"cp {tmp}/lib/* public/lib/",
            f"tar xzf {tmp}/lib.tgz -C public/lib",
            f"unzip {tmp}/fonts.zip -d public/fonts",
            "cp ~/Downloads/chart.min.js public/js/",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"cp {tmp}/notes.txt docs/"))

    def test_copy_from_sibling_repository_passes(self):
        # Соседний репозиторий — не временный каталог; в тестах оба лежат в /tmp, поэтому /tmp не считаем временным.
        sibling = self.outside.name
        with mock.patch.object(guard, "temp_roots", return_value={"/nonexistent-temp"}):
            for command in (
                f"cp {sibling}/src/util.js src/util.js",
                f"cd {sibling} && cp -r src/components {self.cwd}/src/",
            ):
                with self.subTest(command=command):
                    self.assertIsNone(self.bash(command))

    def test_recursive_or_glob_copy_from_vendor_is_denied(self):
        self.put("composer.json", "{}")
        for command in (
            "cp -r vendor/acme/widget/dist public/widget",
            "rsync -a vendor/acme/widget/dist/ public/widget/",
            "cp vendor/acme/widget/dist/* public/widget/",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in (
            "cp vendor/acme/widget/config/*.php config/",
            "cp -r vendor/laravel/framework/stubs/model.stub stubs/",
            "cp vendor/acme/widget/phpstan.neon phpstan.neon",
            "cp -r vendor/acme/widget/dist vendor/acme/widget-copy",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_copy_force_flag_does_not_hide_source(self):
        for command in ("cp -f node_modules/jquery/dist/jquery.js public/js/",
                        "cp -t public/js -f node_modules/jquery/dist/jquery.js",
                        "rsync -t node_modules/jquery/dist/jquery.js public/js/"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_file_downloaded_in_same_command_cannot_be_copied_into_project(self):
        home = self.outside.name
        with self.no_temp():
            for command in (
                f"curl -o ~/jq.js {JQUERY} && cp ~/jq.js public/js/",
                f"curl -o public/js/jq.part {JQUERY} && mv public/js/jq.part public/js/jq.js",
                f"curl -o .cache/jq {JQUERY} && cp .cache/jq public/js/jq.js",
                f"wget -O ~/jq.js {JQUERY}; cat ~/jq.js > public/js/jquery.js",
                f"curl -o ~/a.js {JQUERY} && cp ~/a.js ~/b.js && install -m 644 ~/b.js public/js/b.js",
                "curl -Lo ~/lib.tgz https://example.com/lib.tgz && tar xzf ~/lib.tgz -C ~/lib && mv ~/lib/dist public/lib",
                "curl -Lo ~/lib.zip https://example.com/lib.zip && unzip ~/lib.zip -d ~/lib && cp ~/lib/*.css public/css/",
            ):
                with self.subTest(command=command):
                    decision = self.bash(command, env={"HOME": home})
                    self.assertDenied(decision)
            for command in (
                f"curl -o ~/notes.txt https://example.com/notes.txt && cp ~/notes.txt docs/",
                f"curl -o ~/jq.js {JQUERY} && sha256sum ~/jq.js",
                f"cp ~/jq.js public/js/jq.js",
            ):
                with self.subTest(command=command):
                    self.assertIsNone(self.bash(command, env={"HOME": home}))

    def test_copying_whole_package_directory_is_not_a_vendored_copy(self):
        self.put("composer.json", "{}")
        for command in ("cp -r node_modules dist/", "cp -r vendor build/app/", "cp -a node_modules node_modules.bak",
                        "rsync -a node_modules/ build/node_modules/", "cp -r frontend/node_modules release/"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash("cp -r node_modules/jquery public/jquery"))

    def test_copy_of_wasm_and_component_sources_from_packages_is_denied(self):
        for name in ("pkg/dist/lib.wasm", "pkg/src/index.ts", "pkg/src/Button.tsx", "pkg/src/Card.jsx",
                     "pkg/src/Modal.vue", "pkg/styles/theme.less", "pkg/styles/theme.sass"):
            with self.subTest(file=name):
                self.assertDenied(self.bash(f"cp node_modules/{name} src/vendor/"))

    def test_copying_directory_with_downloaded_asset_is_denied(self):
        with self.no_temp():
            for command in (
                f"wget -P ~/dl {JQUERY} && rsync -a ~/dl/ public/js/",
                f"wget -P ~/dl {JQUERY} && cp -r ~/dl public/",
                f"curl -o ~/dl/a.js {JQUERY} && cp -r ~/dl/ ~/stage && cp ~/stage/a.js public/js/",
            ):
                with self.subTest(command=command):
                    self.assertDenied(self.bash(command, env={"HOME": self.outside.name}))
            for command in ("rsync -a ~/dl/ public/js/",
                            "curl -o ~/dl/notes.txt https://example.com/notes.txt && cp -r ~/dl docs/"):
                with self.subTest(command=command):
                    self.assertIsNone(self.bash(command, env={"HOME": self.outside.name}))

    def test_package_directory_with_trailing_dot_is_the_whole_directory(self):
        self.put("composer.json", "{}")
        for command in ("cp -r vendor/. build/", "cp -a node_modules/. bak/",
                        "rsync -a node_modules/./ build/node_modules/"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        for command in ("cp -r node_modules/./jquery public/", "cp node_modules/@types/x/index.d.ts src/types/"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))


class FileContentTest(GuardCase):
    """Write, Edit и MultiEdit: минифицированный бандл и чужая лицензионная шапка."""

    def test_heredoc_writing_minified_file_is_denied(self):
        self.assertDenied(self.bash("cat > public/js/lib.min.js <<'EOF'\n!function(){}();\nEOF"))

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
        self.assertDenied(self.edit("public/js/app.js", "// libs", "// libs\n" + MINIFIED_JS))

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
        self.assertIsNone(self.write(path, banner + "var a = 2;\n"))

    def test_multiedit_pasting_minified_bundle_is_denied(self):
        self.assertDenied(self.multiedit("public/js/app.js", [{"old_string": "// a", "new_string": "// b"},
                      {"old_string": "// libs", "new_string": "// libs\n" + MINIFIED_JS}]))

    def test_own_minification_through_redirect_passes(self):
        for command in (
            "npx esbuild src/app.js --minify > public/js/app.min.js",
            "npx terser src/app.js -c -m > public/js/app.min.js",
            "npx cleancss src/site.css > public/css/site.min.css",
            "git show HEAD~1:public/js/app.min.js > public/js/app.min.js",
            "cat public/js/a.min.js public/js/b.min.js > public/js/all.min.js",
            "npx terser src/app.js | tee public/js/app.min.js",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        for command in (
            "echo '!function(){}();' > public/js/lib.min.js",
            "printf '%s' '!function(){}();' | tee public/js/lib.min.js",
            "tee public/js/lib.min.js <<'EOF'\n!function(){}();\nEOF",
        ):
            with self.subTest(command=command):
                decision = self.bash(command)
                self.assertDenied(decision)
                self.assertIn("lib.min.js", self.reason(decision))

    def test_own_or_unversioned_headers_are_not_foreign_banners(self):
        for content in (
            "/**\n * @license MIT\n * Copyright (c) 2026 Someone Else\n */\nexport const x = 1;\n",
            "// see @license-check v1.2 rule\nexport const x = 1;\n",
            "// @license MIT 2.0\nexport const x = 1;\n",
            "const pattern = '@license v1.0';\nexport default pattern;\n",
        ):
            with self.subTest(content=content):
                self.assertIsNone(self.write("src/widget.js", content))

    def test_project_name_is_matched_as_whole_long_word(self):
        self.put("package.json", json.dumps({"name": "@acme/form", "author": "app"}))
        for content in (
            "/*! Formidable v2.1.0 | (c) Formidable Labs */\nvar F = {};\n",
            "/*! Mapbox GL JS v3.0.0 | (c) Mapbox | mapped apps */\nvar M = {};\n",
        ):
            with self.subTest(content=content):
                self.assertDenied(self.write("public/js/lib.js", content))
        self.assertIsNone(self.write("src/form.js", "/*! form v1.0.0 (c) 2026 */\nexport const x = 1;\n"))

    def test_banner_message_shows_version_line_and_compares_whole_comment(self):
        old = "/**\n * Chart.js v4.4.0\n * @license\n * (c) 2023 Chart.js Contributors\n */\nexport default {};\n"
        new = old.replace("v4.4.0", "v4.5.0")
        decision = self.write("src/vendor-lib/chart.js", new)
        self.assertDenied(decision)
        self.assertIn("Chart.js v4.5.0", self.reason(decision))
        self.assertNotIn("/**", self.reason(decision))
        path = self.put("src/vendor-lib/chart.js", old)
        self.assertDenied(self.write(path, new))

    def test_data_line_with_nulls_is_not_minified_code(self):
        rows = ", ".join(f"[{i}, null, null, undefined, null]" for i in range(200))
        self.assertIsNone(self.write("src/table.js", f"export const ROWS = [{rows}];\n"))

    def test_new_style_extensions_are_checked(self):
        self.assertDenied(self.bash("curl -o public/css/theme.less https://cdn.example.com/theme.less"))
        self.assertDenied(self.write("src/lib.ts", "/*! Lib v1.2.3 | (c) Lib Authors */\nexport {};\n"))
        self.assertDenied(self.write("src/App.vue", "<script>\n" + MINIFIED_JS + "\n</script>\n"))


class CommandParsingTest(GuardCase):
    """Разбор команды: обёртки, вложенные оболочки, cd/pushd/popd и известные подстановки."""

    def test_multiline_quoted_argument_is_not_split_into_commands(self):
        for command in (
            'git commit -m "fix: guard\n\ncurl -o public/js/a.js https://cdn.example.com/a.js\nwas denied"',
            "gh pr create --draft --title t --body 'Шаги:\ncp node_modules/jquery/dist/jquery.js public/js/\n'",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash(f"echo 'one\ntwo'\ncurl -o public/js/jquery.js {JQUERY}"))

    def test_wrapped_and_nested_commands_are_unpacked(self):
        for command in (
            f"timeout 60 curl -o public/js/jquery.js {JQUERY}",
            f"timeout -s KILL 1m wget -O public/js/jquery.js {JQUERY}",
            f"sudo -u www-data curl -o public/js/jquery.js {JQUERY}",
            f"nice -n 10 curl -o public/js/jquery.js {JQUERY}",
            f"time curl -o public/js/jquery.js {JQUERY}",
            f"for i in 1; do curl -o public/js/jquery.js {JQUERY}; done",
            f"if true; then wget -O public/js/jquery.js {JQUERY}; fi",
            f"{{ curl -o public/js/jquery.js {JQUERY}; }}",
            f"! curl -o public/js/jquery.js {JQUERY}",
            f"bash -c 'curl -o public/js/jquery.js {JQUERY}'",
            f"sh -lc \"cd public/js && curl -LO {JQUERY}\"",
            f"printf '' | xargs -r curl -sSLo public/js/jquery.js {JQUERY}",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        self.assertIsNone(self.bash(f"bash -c 'cd {self.outside.name} && curl -LO {JQUERY}'"))

    def test_pushd_popd_and_subshell_cd_are_tracked(self):
        tmp = self.outside.name
        for command in (
            f"pushd {tmp} && curl -LO {JQUERY} && popd",
            f"(cd {tmp} && curl -LO {JQUERY})",
            f"bash -c 'cd {tmp}' && cd {tmp} && curl -LO {JQUERY}",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        for command in (
            f"pushd {tmp} && popd && curl -LO {JQUERY}",
            f"(cd {tmp}) && curl -LO {JQUERY}",
            f"(cd {tmp}; curl -o x.txt https://example.com/x.txt); curl -LO {JQUERY}",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_unresolvable_cd_makes_relative_targets_unknown(self):
        for command in (
            f'cd "$(mktemp -d)" && curl -LO {JQUERY}',
            f"cd `mktemp -d` && curl -o jq.js {JQUERY}",
            f'cd "$PMG_TEST_UNSET_DIR" && curl -LO {JQUERY}',
            f"cd - && curl -LO {JQUERY}",
            f'pushd "$PMG_TEST_UNSET_DIR" && curl -LO {JQUERY} && popd',
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        for command in (
            f'cd "$(mktemp -d)" && curl -o {self.cwd}/public/js/jq.js {JQUERY}',
            f'cd "$PMG_TEST_UNSET_DIR" && cd {self.cwd} && curl -LO {JQUERY}',
            f"cd {self.outside.name} && cd - && curl -LO {JQUERY}",
            f'pushd "$PMG_TEST_UNSET_DIR" && popd && curl -LO {JQUERY}',
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_known_directory_expansions_keep_directory_known(self):
        Path(self.cwd, ".git").mkdir()
        Path(self.cwd, "src").mkdir()
        # $PWD окружения хука — не каталог команды: раскрываем сами, от отслеживаемого каталога.
        env = {"PWD": self.outside.name}
        for command in (
            f"cd $(git rev-parse --show-toplevel) && curl -o public/js/a.js {JQUERY}",
            f'cd "$(git rev-parse --show-toplevel)" && curl -o public/js/a.js {JQUERY}',
            f"cd `git rev-parse --show-toplevel` && curl -o public/js/a.js {JQUERY}",
            f'cd -- "$(git rev-parse --show-toplevel)/public/js" && curl -LO {JQUERY}',
            f'cd "$(pwd)" && curl -o public/js/a.js {JQUERY}',
            f"cd $PWD && curl -o public/js/a.js {JQUERY}",
            f"cd ${{PWD}}/public/js && curl -LO {JQUERY}",
            f"curl -o $PWD/public/js/a.js {JQUERY}",
            f"cd {self.outside.name} && cd $OLDPWD && curl -o public/js/a.js {JQUERY}",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command, env=env))
        self.assertDenied(self.bash(f'cd "$(git rev-parse --show-toplevel)" && curl -o public/js/a.js {JQUERY}',
                                    cwd=os.path.join(self.cwd, "src"), env=env))
        self.assertIsNone(self.bash(f'cd "$HOME" && curl -o public/js/a.js {JQUERY}', env={"HOME": self.outside.name}))

    def test_unknown_directory_still_tracks_downloads(self):
        Path(self.cwd, "public").mkdir()
        project = self.cwd
        for command in (
            f'cd "$(mktemp -d)" && curl -LO {JQUERY} && cp jquery-3.7.1.min.js {project}/public/js/',
            f'cd "$(mktemp -d)" && curl -LO https://example.com/lib.tgz && tar xzf lib.tgz -C {project}/public/lib',
            f'cd "$(mktemp -d)" && curl -LO https://example.com/lib.zip && unzip lib.zip '
            f'&& cp dist/lib.js {project}/public/js/',
            f'cd "$(mktemp -d)" && npm pack jquery && tar -xzf jquery-3.7.1.tgz -C {project}/public/js',
            f'cd "$D" && curl -o x.tgz https://example.com/x.tgz && cd {project} && tar xzf "$D/x.tgz" -C public/lib',
            # Цель от неизвестного каталога, первый компонент которой есть в каталоге сессии.
            f'cd "$PMG_TEST_DIR" && curl -o public/js/a.js {JQUERY}',
            f"cd - && wget -O public/js/a.js {JQUERY}",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command, env={"PMG_TEST_DIR": self.outside.name}))
        for command in (f'cd "$(mktemp -d)" && curl -o jq.js {JQUERY}',
                        f'cd "$(mktemp -d)" && curl -LO {JQUERY} && cp jquery-3.7.1.min.js ../backup/'):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class ConfigTest(GuardCase):
    """Исключения allow_vendored_paths и корень проекта цели."""

    def test_project_allowlist_for_vendored_paths(self):
        self.put(".claude/third-party-guard.json", json.dumps({"allow_vendored_paths": ["www/js_library/**"]}))
        self.assertIsNone(self.write("www/js_library/jquery/jquery.min.js", MINIFIED_JS))
        self.assertIsNone(self.bash(f"curl -o www/js_library/jquery/jquery.js {JQUERY}"))
        self.assertDenied(self.bash(f"curl -o public/js/jquery.js {JQUERY}"))

    def test_broken_config_values_do_not_open_or_crash_the_hook(self):
        for config in ({"allow_vendored_paths": None}, {"allow_vendored_paths": "**"},
                       {"allow_vendored_paths": [None, 5, {"x": 1}]}, ["www/**"]):
            with self.subTest(config=config):
                self.put(".claude/third-party-guard.json", json.dumps(config))
                self.assertDenied(self.bash(f"curl -o public/js/jquery.js {JQUERY}"))
        for raw in ("{not json", "", "null"):
            with self.subTest(raw=raw):
                self.put(".claude/third-party-guard.json", raw)
                self.assertDenied(self.bash(f"curl -o public/js/jquery.js {JQUERY}"))
        self.put(".claude/third-party-guard.json", "{}")
        for manifest in ({"authors": 5}, {"authors": "x"}, {"name": None, "author": 7}):
            with self.subTest(manifest=manifest):
                self.put("composer.json", json.dumps(manifest))
                self.assertDenied(self.write("public/js/x.js", "/*! Lib v1.0.0 (c) Lib */\nvar a;\n"))

    def test_allowlisted_directory_matches_as_copy_target(self):
        self.put(".claude/third-party-guard.json", json.dumps({"allow_vendored_paths": ["www/js_library/**"]}))
        os.makedirs(os.path.join(self.cwd, "www/js_library"))
        for command in ("cp node_modules/jquery/dist/jquery.js www/js_library",
                        "cp node_modules/jquery/dist/jquery.js www/js_library/"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_config_is_looked_up_from_edited_file_and_shell_cwd(self):
        repo = Path(self.cwd, "crm")
        (repo / ".git").mkdir(parents=True)
        self.put("crm/.claude/third-party-guard.json", json.dumps({"allow_vendored_paths": ["www/js_library/**"]}))
        self.assertIsNone(self.write("crm/www/js_library/jquery.min.js", MINIFIED_JS))
        self.assertIsNone(self.bash(f"curl -o www/js_library/jquery.js {JQUERY}", cwd=str(repo)))
        self.assertDenied(self.write("crm/public/js/jquery.min.js", MINIFIED_JS))

    def test_only_project_part_of_path_decides_vendor_dir(self):
        site = Path(self.cwd, "node_modules", "site")
        (site / ".git").mkdir(parents=True)
        self.assertDenied(self.write(str(site / "public/js/lib.min.js"), "x", env={"CLAUDE_PROJECT_DIR": str(site)}))

    def test_config_file_edit_is_left_to_third_party_guard(self):
        # Отклоняет third_party_guard; второй хук молчит, чтобы не отказывать дважды.
        self.assertIsNone(self.write(".claude/third-party-guard.json", '{"allow_vendored_paths": ["**"]}'))

    def test_config_above_git_root_does_not_apply(self):
        self.put(".claude/third-party-guard.json", json.dumps({"allow_vendored_paths": ["**"]}))
        Path(self.cwd, "crm/.git").mkdir(parents=True)
        self.assertDenied(self.write("crm/public/js/jquery.min.js", MINIFIED_JS))
        self.assertDenied(self.bash(f"curl -o public/js/jquery.js {JQUERY}", cwd=os.path.join(self.cwd, "crm")))

    def test_home_config_does_not_turn_downloads_into_project(self):
        home = self.outside.name
        Path(home, ".claude").mkdir()
        Path(home, ".claude/third-party-guard.json").write_text("{}")
        repo = Path(home, "proj")
        (repo / ".git").mkdir(parents=True)
        with self.no_temp():
            decision = self.bash("cp ~/Downloads/chart.min.js public/js/", cwd=str(repo),
                                 env={"HOME": home, "CLAUDE_PROJECT_DIR": str(repo)})
        self.assertDenied(decision)

    def test_bash_config_and_root_are_looked_up_from_each_target(self):
        crm = Path(self.cwd, "crm")
        (crm / ".git").mkdir(parents=True)
        self.put("crm/.claude/third-party-guard.json", json.dumps({"allow_vendored_paths": ["www/js_library/**"]}))
        for command in (f"curl -o crm/www/js_library/jquery.js {JQUERY}",
                        f"cd crm && curl -o www/js_library/jquery.js {JQUERY}",
                        f"cd crm/www && cp ../node_modules/jquery/dist/jquery.js js_library/"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        self.assertDenied(self.bash(f"curl -o crm/public/js/jquery.js {JQUERY}"))

    def test_target_in_other_repository_is_checked_with_its_root(self):
        other = Path(self.outside.name, "other")
        (other / ".git").mkdir(parents=True)
        Path(self.cwd, ".git").mkdir()
        with self.no_temp():
            for command in (f"curl -o {other}/public/js/jq.js {JQUERY}",
                            f"cd {other} && cp node_modules/jquery/dist/jquery.js public/js/"):
                with self.subTest(command=command):
                    self.assertDenied(self.bash(command))


class RobustnessTest(GuardCase):
    """Сбой, битый вход, таймаут и запуск настоящей командой: действие не проходит молча — агент
    получает причину, пользователь — предупреждение."""

    def test_switched_off_by_environment(self):
        for env in ({"PACKAGE_MANAGER_GUARD": "off"}, {"THIRD_PARTY_GUARD": "off"}):
            with self.subTest(env=env):
                self.assertIsNone(self.bash(f"curl -o public/js/jq.js {JQUERY}", env=env))

    def test_time_budget_asks_when_check_runs_too_long(self):
        with mock.patch.object(sys.modules["_common"], "BUDGET_SECONDS", 0.3), \
                mock.patch.object(guard, "check", side_effect=lambda *args: time.sleep(5)):
            started = time.monotonic()
            decision = self.bash("true")
        self.assertLess(time.monotonic() - started, 2)
        self.assertAsks(decision)
        self.assertIn("не уложился", self.reason(decision))

    def test_hook_error_is_marked_instead_of_passing(self):
        with mock.patch.object(guard, "check", side_effect=RuntimeError("boom")):
            decision = self.bash("true")
        self.assertAsks(decision)
        self.assertIn("RuntimeError", self.reason(decision))
        self.assertTrue(self.reason(decision).startswith("Действие выполнено без проверки хука"))

    def test_unreadable_input_asks_instead_of_passing(self):
        for data in (b"{not json", b"[1, 2]", b"\xff\xfe{}"):
            with self.subTest(data=data):
                decision = self.run_raw(data)
                self.assertAsks(decision)
                self.assertIn("не смог разобрать вход", self.reason(decision))

    def test_registered_command_survives_non_utf8_stdout(self):
        command = next(c for c in hook_commands() if "package_manager_guard" in c)
        payload = {"tool_name": "Bash", "tool_input": {"command": f"curl -o public/js/jquery.js {JQUERY}"},
                   "cwd": self.cwd}
        decision = self.run_command(command, payload, env={"PYTHONIOENCODING": "cp1252"})
        self.assertDenied(decision)
        self.assertIn("node_modules", self.reason(decision))
        self.assertAsks(self.run_command(command, None, raw=b"\xff\xfe not json"))

    def test_crafted_heredocs_and_lines_are_checked_within_hook_timeout(self):
        # Порог 5 с при таймауте хука 10 с: запас на медленный CI. Тот же ввод в 1 МБ — меньше 5 с.
        size = 300_000
        half = size // 2
        for command in ("cat <<A\n" * (size // 8), "cat <<A" * (size // 7),
                        "".join(f"cat <<a{i}\n" for i in range(size // 12)),
                        "cat > x.js <<'EOF'\n" + "x\n" * (size // 2) + "EOF\n", "cp a b;" * (size // 7),
                        "cd a;" * (size // 5), 'cd "$X";' + "cd a;" * (size // 5),
                        "".join(f"curl -o ~/dl/a{i}.js https://x.io/a;" for i in range(half // 40))
                        + "cp ~/dl/*.css x/;" * (half // 18)):
            with self.subTest(command=command[:20]):
                started = time.monotonic()
                self.bash(command)
                self.assertLess(time.monotonic() - started, 5)
        started = time.monotonic()
        self.write("public/css/site.css", "a{b:url(" * (size // 8))
        self.assertLess(time.monotonic() - started, 5)

    def test_hook_is_registered_next_to_third_party_guard(self):
        self.assertIn('python3 -E -s "${CLAUDE_PLUGIN_ROOT}/hooks/package_manager_guard.py"', hook_commands())

    def test_registered_command_runs_and_imports_shared_module(self):
        command = next(c for c in hook_commands() if "package_manager_guard" in c)
        payload = {"tool_name": "Bash", "tool_input": {"command": f"curl -o public/js/jquery.js {JQUERY}"},
                   "cwd": self.cwd}
        self.assertDenied(self.run_command(command, payload))

    def test_missing_shared_module_asks_instead_of_passing(self):
        lonely = Path(self.outside.name, "hooks")
        lonely.mkdir()
        shutil.copy(HOOKS_DIR / "package_manager_guard.py", lonely)
        payload = {"tool_name": "Bash", "tool_input": {"command": "true"}, "cwd": self.cwd}
        decision = self.run_command(f'python3 "{lonely}/package_manager_guard.py"', payload)
        self.assertAsks(decision)
        self.assertIn("ModuleNotFoundError", self.reason(decision))

    def test_special_file_at_edited_path_does_not_hang_hook(self):
        fifo = Path(self.cwd, "public/js/app.js")
        fifo.parent.mkdir(parents=True)
        os.mkfifo(fifo)
        command = next(c for c in hook_commands() if "package_manager_guard" in c)
        payload = {"tool_name": "Write", "tool_input": {"file_path": str(fifo), "content": "export {};\n"},
                   "cwd": self.cwd}
        self.assertIsNone(self.run_command(command, payload, timeout=10))


if __name__ == "__main__":
    unittest.main()
