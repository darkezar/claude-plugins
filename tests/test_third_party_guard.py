"""Хук review-kit, который не даёт подключить к страницам ресурсы со сторонних серверов."""

import io
import json
import os
import shutil
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

from hook_testcase import HOOKS_DIR, HookTestCase, hook_commands, load_hook

guard = load_hook("third_party_guard")

GOOGLE_IMPORT = '@import url("https://fonts.googleapis.com/css2?family=Inter:wght@400;700&display=swap");'
CONFIG = ".claude/third-party-guard.json"


class GuardCase(HookTestCase):
    guard = guard


class ConnectionsTest(GuardCase):
    """Write, Edit и MultiEdit: какие подключения отклоняются, а что проходит."""

    def test_new_google_fonts_import_in_scss_is_denied(self):
        # Тот случай, с которого всё началось: 15 экранов CRM тянули Inter с Google Fonts.
        decision = self.write("views/screen/index.scss",
                              '@use "tokens";\n' + GOOGLE_IMPORT + "\n.root { font-family: Inter; }\n")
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
                self.assertDenied(self.write(name, line + "\n"))

    def test_attribute_on_its_own_line_of_multiline_tag_is_denied(self):
        self.assertDenied(self.edit(
            "layouts/main.php", "<?php $this->head() ?>",
            '<?php $this->head() ?>\n<script\n    src="https://code.jquery.com/jquery-3.6.0.min.js"\n></script>'))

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
                decision = self.write(name, content + "\n")
                self.assertDenied(decision)
                self.assertIn("ES-импорт", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_import_scripts_in_service_worker_is_denied(self):
        for line in (
            "importScripts('https://www.gstatic.com/firebasejs/10.13.0/firebase-app-compat.js');",
            "importScripts('/sw/local.js', \"https://www.gstatic.com/firebasejs/10.13.0/firebase-messaging-compat.js\");",
        ):
            with self.subTest(line=line):
                decision = self.write("public/firebase-messaging-sw.js", line + "\n")
                self.assertDenied(decision)
                self.assertIn("importScripts", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_denial_points_to_package_manager_not_manual_copy(self):
        text = self.write("index.scss", GOOGLE_IMPORT)["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("@fontsource", text)
        self.assertIn("npm i", text)
        self.assertNotIn("в статику", text)

    def test_edit_that_removes_google_import_passes(self):
        self.assertIsNone(self.edit("views/screen/index.scss", '@use "tokens";\n' + GOOGLE_IMPORT + "\n", '@use "tokens";\n'))

    def test_edit_around_existing_line_does_not_count_it_as_new(self):
        self.assertIsNone(self.edit("views/screen/index.scss", GOOGLE_IMPORT + "\n.root { color: red; }",
                                    GOOGLE_IMPORT + "\n.root { color: var(--text); }"))

    def test_rewriting_file_keeps_old_lines_but_catches_new_ones(self):
        path = self.put("www/css/site.css", GOOGLE_IMPORT + "\nbody { margin: 0; }\n")
        self.assertIsNone(self.write(path, GOOGLE_IMPORT + "\nbody { margin: 4px; }\n"))
        self.assertDenied(self.write(path, GOOGLE_IMPORT + '\n@import url("https://cdn.example.com/reset.css");\n'))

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
        self.assertIsNone(self.write("page.php", content))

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
        self.assertIsNone(self.write("src/push.js", content))

    def test_files_browser_never_gets_are_not_checked(self):
        self.put("composer.json", "{}")  # vendor/ — каталог composer, а не опубликованные ассеты
        for name in ("README.md", "notes.txt", "backend/tests/LayoutTest.php", "src/guard.test.ts",
                     "node_modules/pkg/index.js", "vendor/lib/view.php"):
            with self.subTest(file=name):
                self.assertIsNone(self.write(name, GOOGLE_IMPORT))

    def test_import_map_setattribute_and_annotated_dynamic_import_are_denied(self):
        cases = {
            "page.html": '<script type="importmap">\n{"imports": {\n  "vue": "https://unpkg.com/vue@3/dist/vue.esm-browser.js"\n}}\n</script>',
            "loader.js": "el.setAttribute('src', 'https://cdn.example.com/widget.js');",
            "lazy.js": "const m = await import(/* webpackIgnore: true */ 'https://esm.sh/lodash-es');",
        }
        for name, content in cases.items():
            with self.subTest(file=name):
                self.assertDenied(self.write(name, content + "\n"))

    def test_url_in_comment_after_export_is_not_es_import(self):
        content = "\n".join([
            'export { widget } // re-exported from "https://cdn.example.com/widget.js" before',
            "import x from './x.js' /* was from 'https://cdn.example.com/x.js' */",
        ])
        self.assertIsNone(self.write("src/widget.js", content))

    def test_set_attribute_catches_src_but_not_link_href(self):
        self.assertIsNone(self.write("src/nav.ts", "a.setAttribute('href', 'https://docs.example.com/help');\n"))
        self.assertDenied(self.write("src/embed.ts", "obj.setAttribute('data', 'https://cdn.example.com/x.swf');\n"))

    def test_es_import_with_long_name_list_is_denied(self):
        names = [f"componentNumber{i:02d}" for i in range(60)]
        for content in ("import {\n" + ",\n".join(f"  {n}" for n in names) + "\n} from 'https://esm.sh/chart.js@4';\n",
                        "import { " + ", ".join(names) + " } from \"https://esm.sh/chart.js@4\";\n",
                        "export {\n" + ",\n".join(f"  {n}" for n in names) + "\n} from '//cdn.example.com/lib.mjs';\n"):
            with self.subTest(content=content[:30]):
                self.assertGreater(len(content), 1000)
                decision = self.write("src/charts.js", content)
                self.assertDenied(decision)
                self.assertIn("ES-импорт", self.reason(decision))

    def test_edit_is_checked_in_context_of_whole_file(self):
        # Сам new_string — голый адрес без src= и href=: виден он только вместе с файлом.
        page = self.put("public/index.html", '<link rel="stylesheet" href="/s.css">\n<p>x</p>\n')
        self.assertDenied(self.edit("public/index.html", "/s.css", "https://cdn.example.com/s.css"))
        self.assertDenied(self.multiedit(page, [
            {"old_string": "<p>x</p>", "new_string": "<p>y</p>"},
            {"old_string": "/s.css", "new_string": "//cdn.example.com/s.css"},
        ]))
        self.put("public/app.html", '<script src="https://cdn.example.com/a.js"></script>\n<p>x</p>\n')
        self.assertIsNone(self.edit("public/app.html", "<p>x</p>", "<p>y</p>"))
        self.assertDenied(self.edit("public/app.html", "<p>x</p>", '<script src="https://cdn.example.com/a.js"></script>',
                                    replace_all=True))
        # old_string в файле нет — как раньше, сравниваются сами строки.
        self.assertIsNone(self.edit("public/index.html", "/missing.css", "https://cdn.example.com/s.css"))

    def test_existing_connections_are_compared_by_address_and_comment(self):
        line = '<script src="https://cdn.example.net/x.js"></script>'
        page = self.put("page.html", f"<!--\n{line}\n-->\n")
        self.assertDenied(self.write("page.html", line + "\n"))  # раскомментировал
        self.assertDenied(self.edit("page.html", "<!--\n", ""))
        self.put("page.html", line + "\n")
        self.assertDenied(self.write("page.html", line + "\n" + line + "\n"))  # дубль — новый запрос
        self.assertIsNone(self.write("page.html", "<p>x</p>\n" + line + "\n"))
        self.put("page.html", '<script defer\n  async src="https://cdn.example.net/x.js"></script>\n')
        self.assertDenied(self.write("page.html", '<script defer\n  async src="https://cdn.example.net/y.js"></script>\n'))
        self.assertTrue(page)

    def test_more_ways_to_load_a_resource_are_denied(self):
        cases = {
            "srcset.html": '<img src="/a.png" srcset="/a.png 1x, https://cdn.example.com/b.png 2x">',
            "picture.html": '<picture><source srcset="/a.webp 1x, https://cdn.example.com/b.webp 2x"></picture>',
            "preload.html": '<link rel="preload" as="image" imagesrcset="/a.png 1x, https://cdn.example.com/b.png 2x">',
            "upper.css": "a { background: URL(https://cdn.example.com/a.png) }",
            "mixed.scss": "a { background: Url('https://cdn.example.com/a.png') }",
            "set.css": 'a { background-image: image-set("https://cdn.example.com/a.png" 1x) }',
            "spaces.html": '<script src = "https://cdn.example.com/a.js"></script>',
            "img.html": "<img src = 'https://cdn.example.com/a.png'>",
            "link.html": '<link rel="stylesheet" href = "https://cdn.example.com/a.css">',
            "lazy.html": '<img class="lazy" data-src="https://cdn.example.com/a.png">',
            "lazyset.html": '<img data-srcset="https://cdn.example.com/a.png 1x">',
            "bind.vue": "<template><img :src=\"'https://cdn.example.com/a.png'\"></template>",
            "vbind.vue": "<template><img v-bind:src=\"'https://cdn.example.com/a.png'\"></template>",
            "image.html": '<svg><image href="https://cdn.example.com/a.png"/></svg>',
            "xlink.html": '<svg><image xlink:href="https://cdn.example.com/a.png"/></svg>',
            "use.html": '<svg><use href="https://cdn.example.com/sprite.svg#icon"/></svg>',
            "icon.svg": '<svg xmlns="http://www.w3.org/2000/svg"><image href="https://cdn.example.com/a.png"/></svg>',
            "page.phtml": '<script src="https://cdn.example.com/a.js"></script>',
            "page.xhtml": '<script src="https://cdn.example.com/a.js"></script>',
            "page.shtml": '<script src="https://cdn.example.com/a.js"></script>',
            "layout.pug": 'script(src="https://cdn.example.com/a.js")',
            "post.mdx": '<img src="https://cdn.example.com/a.png" />',
            "mod.mts": "import x from 'https://cdn.example.com/x.js';",
            "page.tpl": '<script src="https://cdn.example.com/a.js"></script>',
            "page.tmpl": '<script src="https://cdn.example.com/a.js"></script>',
            "page.cshtml": '<script src="https://cdn.example.com/a.js"></script>',
            "site.webmanifest": '{"icons": [{"src": "https://cdn.example.com/icon.png", "sizes": "192x192"}]}',
        }
        for name, content in cases.items():
            with self.subTest(file=name):
                self.assertDenied(self.write(name, content + "\n"))

    def test_navigation_and_local_references_still_pass(self):
        content = "\n".join([
            '<link rel = "canonical" href = "https://www.example.com/page">',
            '<a href = "https://docs.example.com">Документация</a>',
            '<svg><use href="#icon"/><use xlink:href="/sprite.svg#icon"/></svg>',
            '<img srcset="/a.png 1x, /a@2x.png 2x">',
            "<script>const api = new URL('https://' + host + '/v1');",
            "a.href = 'https://' + host;",
            "location.href = '//' + host + '/login';",
            "window.open('https://' + host);</script>",
        ])
        self.assertIsNone(self.write("page.html", content))

    def test_address_assembled_from_parts_asks(self):
        decision = self.write("src/loader.js", "s.src = 'https://' + 'cdn.example.com/a.js';\n")
        self.assertAsks(decision)
        self.assertIn("из частей", self.reason(decision))

    def test_published_vendor_assets_are_checked(self):
        tag = '<script src="https://cdn.example.com/a.js"></script>'
        self.put("composer.json", "{}")
        self.assertDenied(self.write("public/vendor/telescope/app.html", tag))
        self.assertDenied(self.write("resources/views/vendor/mail/html/layout.blade.php", tag))
        self.assertIsNone(self.write("vendor/laravel/framework/view.blade.php", tag))
        self.assertIsNone(self.write("frontend/node_modules/pkg/index.html", tag))

    def test_google_fonts_outside_loading_context_passes(self):
        self.assertIsNone(self.write("layout.html", "\n".join([
            '<meta http-equiv="Content-Security-Policy" content="font-src \'self\' https://fonts.gstatic.com">',
            "<!-- шрифт раньше шёл с fonts.googleapis.com, теперь из пакета -->",
        ])))
        self.assertIsNone(self.write("site.css", "/* было: fonts.googleapis.com/css2?family=Inter */\n"))
        self.assertDenied(self.write("fonts.js", "const FONT = 'https://fonts.googleapis.com/css2?family=Inter';\n"))
        self.assertDenied(self.write("head.html", '<link rel="preconnect" href="https://fonts.gstatic.com">'))

    def test_es_import_compact_form_and_package_import(self):
        names = [f"Name{i}" for i in range(60)]
        for content in (
            "import { " + ", ".join(names) + " } from 'https://esm.sh/chart.js@4';",
            "import {\n" + ",\n".join(f"  {n}" for n in names) + "\n} from 'https://esm.sh/chart.js@4';",
            "export {\n" + ",\n".join(f"  {n}" for n in names) + "\n} from \"//cdn.example.com/lib.mjs\";",
            ";import{a}from'https://esm.sh/x'",
        ):
            with self.subTest(content=content[:40]):
                decision = self.write("src/chart.js", content + "\n")
                self.assertDenied(decision)
                self.assertIn("ES-импорт", self.reason(decision))
        self.assertIsNone(self.write("src/ok.js", "import { " + ", ".join(names) + " } from 'chart.js';\n"))


class ConfigTest(GuardCase):
    """Исключения проекта: allow_hosts, ignore_paths и где ищется файл исключений."""

    def test_project_allowlist_and_ignored_paths(self):
        self.put(".claude/third-party-guard.json", json.dumps({
            "allow_hosts": ["pay.example.com"], "ignore_paths": ["legacy/selenium/**"],
        }))
        self.assertIsNone(self.write("checkout.html", '<script src="https://pay.example.com/widget.js"></script>'))
        self.assertIsNone(self.write("legacy/selenium/site.php", '<script src="https://cdn.example.com/x.js"></script>'))
        self.assertDenied(self.write("checkout.html", '<script src="https://cdn.example.com/x.js"></script>'))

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

    def test_parent_config_does_not_reach_into_repository(self):
        line = '<script src="https://cdn.example.com/x.js"></script>'
        self.put(CONFIG, json.dumps({"allow_hosts": ["cdn.example.com"]}))
        Path(self.cwd, "crm/.git").mkdir(parents=True)
        self.assertIsNone(self.write("site/page.html", line))
        self.assertDenied(self.write("crm/page.html", line))
        self.assertDenied(self.bash(f"echo '{line}' > crm/page.html"))

    def test_bash_config_is_looked_up_from_each_target(self):
        crm = Path(self.cwd, "crm")
        (crm / ".git").mkdir(parents=True)
        self.put("crm/" + CONFIG, json.dumps({"allow_hosts": ["pay.example.com"]}))
        line = '<script src="https://pay.example.com/widget.js"></script>'
        self.assertIsNone(self.bash(f"echo '{line}' > crm/checkout.html"))
        self.assertIsNone(self.bash(f"echo '{line}' > {crm}/checkout.html", cwd=self.outside.name))
        self.assertDenied(self.bash(f"echo '{line}' > checkout.html"))
        self.assertDenied(self.bash(f"echo '{line}' | tee crm/checkout.html page.html"))

    def test_bash_targets_follow_ignored_paths(self):
        self.put(CONFIG, json.dumps({"ignore_paths": ["legacy/**"]}))
        line = '<script src="https://cdn.example.com/x.js"></script>'
        for target in ("tests/fixture.html", "node_modules/x/a.html", "legacy/old.html", "public/app.min.js"):
            with self.subTest(target=target):
                self.assertIsNone(self.bash(f"echo '{line}' > {target}"))
        self.assertDenied(self.bash(f"echo '{line}' | tee tests/fixture.html page.html"))

    def test_allow_hosts_entries_are_normalized(self):
        self.put(CONFIG, json.dumps({"allow_hosts": [
            "https://Pay.Example.com:8443/path", "//widgets.example.org", "*.cdn.example.net", ".static.example.net",
        ]}))
        for url in ("https://pay.example.com/a.js", "https://PAY.EXAMPLE.COM:443/a.js", "//pay.example.com/a.js",
                    "https://widgets.example.org/w.js", "https://eu.cdn.example.net/a.js",
                    "https://a.b.static.example.net/a.js"):
            with self.subTest(url=url):
                self.assertIsNone(self.write("page.html", f'<script src="{url}"></script>'))
        for url in ("https://cdn.example.net/a.js", "https://evilcdn.example.net/a.js",
                    "https://pay.example.com.evil.example.net/a.js",
                    "https://pay.example.com:x@evil.example.net/a.js",
                    "https://evil.example.net\\@pay.example.com/a.js",
                    "https://user@pay.example.com/a.js"):
            with self.subTest(url=url):
                self.assertDenied(self.write("page.html", f'<script src="{url}"></script>'))

    def test_config_with_bom_is_read(self):
        Path(self.cwd, CONFIG).parent.mkdir(parents=True, exist_ok=True)
        Path(self.cwd, CONFIG).write_text('﻿{"allow_hosts": ["pay.example.com"]}', encoding="utf-8")
        self.assertIsNone(self.write("page.html", '<script src="https://pay.example.com/a.js"></script>'))

    def test_bash_from_subdirectory_uses_project_config(self):
        self.put(CONFIG, json.dumps({"allow_hosts": ["pay.example.com"]}))
        Path(self.cwd, ".git").mkdir()
        sub = Path(self.cwd, "public/js")
        sub.mkdir(parents=True)
        self.assertIsNone(self.bash("echo '<script src=\"https://pay.example.com/a.js\"></script>' > ../page.html",
                                    cwd=str(sub)))
        self.assertDenied(self.bash("echo '<script src=\"https://cdn.example.com/a.js\"></script>' > ../page.html",
                                    cwd=str(sub)))
        self.assertIsNone(self.run_hook("Write", {"file_path": "../page.html",
                                                  "content": '<script src="https://pay.example.com/a.js"></script>'},
                                        cwd=str(sub)))


class BashWritesTest(GuardCase):
    """Bash: перенаправления, tee, интерпретаторы, sed -i, копии, скачивание и патчи."""

    def test_heredoc_into_stylesheet_is_denied(self):
        decision = self.bash(f"cat > www/css/site.css <<'EOF'\n{GOOGLE_IMPORT}\nEOF")
        self.assertDenied(decision)
        self.assertIn("через Edit", decision["hookSpecificOutput"]["permissionDecisionReason"])

    def test_sed_in_place_adding_cdn_is_denied(self):
        self.assertDenied(self.bash("sed -i 's#/js/app.js#https://cdn.example.com/app.js#' public/index.html "
                       "&& sed -i '1i <script src=\"https://cdn.example.com/app.js\"></script>' public/index.html"))

    def test_bash_that_only_reads_passes(self):
        for command in (
            'grep -rn "fonts.googleapis.com" src | head',
            "git grep -nE 'fonts\\.(googleapis|gstatic)\\.com' -- '*.scss' > /tmp/found.txt",
            "git commit -F - <<'MSG'\nfix: убран импорт fonts.googleapis.com из site.css\nMSG",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_every_stdout_redirect_is_a_write(self):
        line = '<script src="https://cdn.example.com/x.js"></script>'
        for redirect in ("&>", "&>>", "1>", "1>>", ">|"):
            with self.subTest(redirect=redirect):
                self.assertDenied(self.bash(f"echo '{line}' {redirect} page.html"))
        for command in (f"echo '{line}' 2> errors.html", f"echo '{line}' >&2"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_more_bash_writes_are_checked(self):
        tag = '<script src="https://cdn.example.com/a.js"></script>'
        for command in (
            f"echo '{tag}' 1> page.html",
            f"echo '{tag}' &> page.html",
            f"echo '{tag}' >& page.html",
            f"echo '{tag}' >> page.html",
            f"python3 -c \"open('page.html', 'w').write('{tag}')\"",
            f"node -e \"require('fs').writeFileSync('page.html', '{tag}')\"",
            f"perl -e \"open(F, '>page.html'); print F '{tag}'\"",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_sed_with_other_delimiters_is_checked_against_file(self):
        self.put("page.html", '<script src="/a.js"></script>\n')
        for command in (
            'sed -i "s|/a.js|https://cdn.example.com/a.js|" page.html',
            'sed -i "s/\\/a.js/https:\\/\\/cdn.example.com\\/a.js/" page.html',
            "sed -i -e 's#/a.js#//cdn.example.com/a.js#g' page.html",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        # Файла нет — подставленный чужой адрес виден, но контекст нет: ask (пропуск с пометкой).
        self.assertAsks(self.bash("sed -i 's|/a.js|https://cdn.example.com/a.js|' missing.html"))
        self.assertIsNone(self.bash("sed -i 's/a.js/b.js/g' page.html"))

    def test_sed_removing_connection_passes_and_bash_respects_ignore_paths(self):
        self.put("site.css", GOOGLE_IMPORT + "\nbody { margin: 0; }\n")
        self.assertIsNone(self.bash("sed -i 's#https://fonts.googleapis.com[^\"]*##' site.css"))
        self.assertIsNone(self.bash("sed -i '/fonts.googleapis.com/d' site.css"))
        self.put(CONFIG, json.dumps({"ignore_paths": ["legacy/**", os.path.join(self.cwd, "old") + "/**"]}))
        tag = '<script src="https://cdn.example.com/a.js"></script>'
        for target in ("legacy/page.html", "old/page.html", "tests/page.html"):
            with self.subTest(target=target):
                self.assertIsNone(self.bash(f"echo '{tag}' > {target}"))
                self.assertIsNone(self.write(target, tag))
        self.assertDenied(self.bash(f"echo '{tag}' > page.html"))

    def test_bash_copy_download_and_patch_into_web_file(self):
        outside = Path(self.outside.name)
        (outside / "cdn.html").write_text('<script src="https://cdn.example.com/a.js"></script>\n')
        (outside / "plain.html").write_text("<p>x</p>\n")
        self.put("src/a.js", "import x from 'https://cdn.example.com/x.js';\n")
        self.assertDenied(self.bash(f"cp {outside}/cdn.html public/index.html"))
        self.assertDenied(self.bash(f"install -m 644 {outside}/cdn.html public/"))
        self.assertIsNone(self.bash(f"cp {outside}/plain.html public/index.html"))
        (outside / "site").mkdir()
        (outside / "site" / "index.html").write_text('<img src="https://cdn.example.com/a.png">\n')
        self.assertDenied(self.bash(f"cp -r {outside}/site public/site"))
        self.assertDenied(self.bash(f"cp {outside}/*.html public/"))
        # Источника нет и команда его не создаёт — копия упадёт; скрипты и стили ведёт package_manager_guard.
        self.assertIsNone(self.bash("cp /tmp/missing-file.html public/index.html"))
        self.assertIsNone(self.bash("curl -o public/js/app.js https://cdn.example.com/app.js"))
        self.assertIsNone(self.bash("mv src/a.js src/b.js"))  # файл проекта уже проверялся
        for command in (
            "curl -so /tmp/page.html https://www.example.com/ && cp /tmp/page.html public/index.html",
            "rsync -a host.example.com:site/index.html public/index.html",
            "dd if=/tmp/x of=public/app.js",
            "curl -o public/index.html https://www.example.com/",
            "wget -O public/index.html https://www.example.com/",
            "git apply /tmp/missing.patch",
        ):
            with self.subTest(command=command):
                self.assertAsks(self.bash(command))
        patch = ("--- a/public/index.html\n+++ b/public/index.html\n@@ -1 +1 @@\n-<p>x</p>\n"
                 '+<script src="https://cdn.example.com/a.js"></script>\n')
        self.assertDenied(self.bash(f"git apply <<'EOF'\n{patch}EOF"))
        (outside / "fix.patch").write_text(patch)
        self.assertDenied(self.bash(f"patch -p1 < {outside}/fix.patch"))
        self.assertIsNone(self.bash(f"git apply --check {outside}/fix.patch"))
        self.assertIsNone(self.bash(f"git apply -R {outside}/fix.patch"))

    def test_bash_write_hook_cannot_model_asks(self):
        self.put("page.html", '<script src="/a.js"></script>\n<p>foo bar</p>\n')
        for command in (
            "sed -i '1,3s/foo/qux/' page.html",
            "sed -i 's/foo/\\U&/' page.html",
            "sed -i 'N;s/\\n//' page.html",
            "sed -i -f /tmp/rules.sed page.html",
            "sed -i 'r /tmp/part.html' page.html",
            "perl -0777 -pi -e 's#/a.js#https://cdn.example.com/a.js#' page.html",  # простые s/// моделируются
            "python3 -c \"open('page.html', 'w').write(open('/tmp/x').read())\"",
            "wget -P /tmp/site https://www.example.com/ && cp -r /tmp/site public/site",
            "rsync -a host.example.com:site/ public/",
            "wget https://www.example.com/page.html",
            "git apply <<'EOF'\nnot a patch\nEOF",
            "cat fix.diff | git apply",
            "sed -i -E 's/(a+)+b/x/' page.html",  # катастрофический перебор не моделируем
        ):
            with self.subTest(command=command):
                self.assertAsks(self.bash(command))
        locked = Path(self.outside.name, "locked.html")
        locked.write_text('<script src="https://cdn.example.com/a.js"></script>\n')
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o600)
        if not os.access(locked, os.R_OK):  # под root права не мешают читать
            self.assertAsks(self.bash(f"cp {locked} public/index.html"))

    def test_sed_regex_substitution_is_modeled(self):
        self.put("page.html", '<script src="/a.js"></script>\n<p>foo bar</p>\n')
        for command in (
            "sed -i 's/\\(src=\"\\)\\/a.js/\\1https:\\/\\/cdn.example.com\\/a.js/' page.html",
            "sed -i -E 's#src=\"([^\"]*)\"#src=\"https://cdn.example.com\\1\"#' page.html",
            "sed -i '/script/s#/a.js#//cdn.example.com/a.js#' page.html",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        for command in (
            "sed -i 's/foo.*bar/baz/' page.html",
            "sed -E -i 's/(foo) (bar)/\\2 \\1/' page.html",
            "sed -i 's/[[:space:]]*$//' page.html",
            "python3 -c \"print(open('page.html').read())\"",
            "cp -r /tmp/site /tmp/site2",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class ExceptionsFileTest(GuardCase):
    """Файл исключений и каталог .claude: их меняет человек, а не агент."""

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
        self.assertIsNone(self.bash(f"cat {CONFIG}"))

    def test_any_bash_write_to_exceptions_file_is_denied(self):
        for command in (
            f"cat > {CONFIG} <<EOF\n{{\"allow_hosts\": [\"cdn.example.com\"]}}\nEOF",
            f"tee {CONFIG} <<'EOF'\n{{}}\nEOF",
            f"echo '{{}}' > {CONFIG} 2>/dev/null",
            f"cp /tmp/x.json {CONFIG} -f",
            "echo '{}' > .claude//third-party-guard.json",
            "echo '{}' > .Claude/Third-Party-Guard.JSON",
            "cd .claude && echo '{}' > third-party-guard.json",
            "cd .claude && cp /tmp/x.json ./t*-guard.json",
            "git checkout HEAD~1 -- .claude/",
            "git restore --source=HEAD~3 .claude",
            "mv .claude .claude.bak && mkdir .claude",
            "cp -r /tmp/fake/.claude .",
            "rsync -a /tmp/fake/ ./.claude/",
            "cp /tmp/x.json .claude/$(printf third)-party-guard.json",
            f"python3 -c \"open('{CONFIG}', 'w').write('{{}}')\"",
            f"node -e \"require('fs').writeFileSync('{CONFIG}', '{{}}')\"",
            f"jq . {CONFIG} > /tmp/config.json",
            f"cp {CONFIG} /tmp/",
            f"cat {CONFIG} && sed -i 's/a/b/' {CONFIG}",
            f"less -o /tmp/log {CONFIG}",
            f"git diff --output={CONFIG} HEAD",
        ):
            with self.subTest(command=command):
                decision = self.bash(command)
                self.assertDenied(decision)
                self.assertIn("исключения вносит человек", self.reason(decision))
        for command in (
            f"cat {CONFIG}",
            f"jq '.allow_hosts' {CONFIG}",
            f"grep -i cdn {CONFIG} 2>/dev/null",
            f"git diff -- {CONFIG} | head -n 40",
            f"git --no-pager log -p -- {CONFIG}",
            f"ls -la .claude && cat {CONFIG} | wc -l",
            "cp .claude/settings.json /tmp/settings.json",
            "cp .claude/agents/*.md /tmp/",
            "cd .claude && ls && cat settings.json",
            "cd ~/.claude/plugins/marketplaces/darkezar && git pull",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_exceptions_file_name_is_case_insensitive(self):
        for name in (".claude/Third-Party-Guard.json", ".Claude/third-party-guard.JSON"):
            with self.subTest(name=name):
                decision = self.write(name, '{"allow_hosts": ["cdn.example.com"]}')
                self.assertDenied(decision)
                self.assertIn("исключения вносит человек", self.reason(decision))

    def test_reading_exceptions_file_passes(self):
        for command in (
            f"cat {CONFIG} || true",
            f"test -f {CONFIG} && cat {CONFIG}",
            f"[ -f {CONFIG} ] && jq . {CONFIG}",
            f"[[ -f {CONFIG} ]] || echo missing",
            f"cat {CONFIG} | jq . | sort",
            f"grep -rn allow {CONFIG} | sort | uniq -c",
            f"cut -c1-80 {CONFIG} | tr a-z A-Z",
            f"git grep -n allow_hosts -- {CONFIG}",
            "git grep -n third-party-guard.json",
            f"git ls-files {CONFIG}",
            f"git check-ignore -v {CONFIG}",
            "find . -name third-party-guard.json",
            f"sed -n '1,5p' {CONFIG}",
            f"sed -n '/allow_hosts/,/]/p' {CONFIG}",
            f"sed 's/a/b/' {CONFIG}",
            f"python3 -m json.tool {CONFIG}",
            f"python3 -m json.tool --indent 2 {CONFIG}",
            f"wc -l {CONFIG} > /dev/null",
            "cd .claude && git status",
            "cd .claude && ls -la && cat settings.json > /tmp/settings.json",
            "cd .claude && cd .. && npm test",
            "pushd .claude && popd && npm run build > build.log",
        ):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))

    def test_commands_that_may_write_exceptions_file_are_denied(self):
        for command in (
            f"sort -o {CONFIG} {CONFIG}",
            f"sort -uo {CONFIG} {CONFIG}",
            f"sed -i 's/a/b/' {CONFIG}",
            f"sed -ni 's/a/b/p' {CONFIG}",
            f"sed -n 'w {CONFIG}' /tmp/x",
            f"sed 's/a/b/w {CONFIG}' /tmp/x",
            f"sed '1e touch {CONFIG}' /tmp/x",
            f"sed -f /tmp/script.sed {CONFIG}",
            f"uniq /tmp/x {CONFIG}",
            f"python3 -m json.tool /tmp/x.json {CONFIG}",
            f"find . -name x -exec cp /tmp/x {CONFIG} \\;",
            f"find .claude -name third-party-guard.json -delete",
            f"git -c core.pager='tee {CONFIG}' log",
            f"git grep -Otee x -- {CONFIG}",
            f"cat {CONFIG} > /tmp/copy.json",
            f"cat /tmp/x.json | tee {CONFIG}",
            "cd .claude && echo '{}' > third-party-*.json",
            "cd .claude && cp /tmp/third-party-guard.json .",
            "cd .claude && tar xf /tmp/x.tar",
            "cd .claude && git checkout -- .",
            "cd .claude/agents && sed -i s/a/b/ ../third*.json",
        ):
            with self.subTest(command=command):
                decision = self.bash(command)
                self.assertDenied(decision)
                self.assertIn("Команда может изменить", self.reason(decision))
                self.assertIn("исключения вносит человек", self.reason(decision))
        decision = self.write(CONFIG, "{}")
        self.assertIn("Действие меняет", self.reason(decision))

    def test_option_values_are_not_operands(self):
        for command in ("rsync -avz --exclude .claude ./ server:/var/www/", "rsync -a --exclude=.claude ./ build/",
                        "rsync -a --filter='- .claude' ./ build/", "cp -S .claude.bak a.txt b.txt",
                        "tar -czf /tmp/claude.tgz -C .claude .", "unzip -l backup.zip -d .claude"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))
        for command in ("git -C sub checkout -- .claude/", "git -c core.x=y restore .claude",
                        "git -C .claude checkout -- .", "cp -t .claude /tmp/third-party-guard.json"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))

    def test_claude_dir_rewritten_without_file_name_is_denied(self):
        for command in (
            "tar xf backup.tar -C .claude",
            "tar -x -f backup.tar --directory=.claude",
            "unzip backup.zip -d .claude",
            "echo '{}' > .claude/third-party-*.json",
            "cat /tmp/x.json | tee .claude/t*.json",
            "cd .claude/. && sed -i s/a/b/ third*.json",
            "sed -i s/a/b/ .claude/third-party-guard.js?n",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))


class SettingsTest(GuardCase):
    """Выключение хуков: настройки Claude Code и плагин review-kit."""

    def test_agent_cannot_switch_guard_off_in_settings(self):
        off = '{"env": {"THIRD_PARTY_GUARD": "off"}}'
        for relative in (".claude/settings.local.json", ".claude/settings.json"):
            with self.subTest(file=relative):
                decision = self.write(relative, off)
                self.assertDenied(decision)
                self.assertIn("THIRD_PARTY_GUARD", self.reason(decision))
        self.assertDenied(self.write(".claude/settings.json", '{"env": {"PACKAGE_MANAGER_GUARD": "off"}}'))
        settings = self.put(".claude/settings.json", '{"env": {"THIRD_PARTY_GUARD": "on"}, "model": "a"}')
        self.assertDenied(self.edit(".claude/settings.json", '"on"', '"off"'))
        self.assertDenied(self.multiedit(settings, [
            {"old_string": '"on"', "new_string": '"off"'}]))
        for command in (
            f"echo '{off}' > .claude/settings.local.json",
            "jq '.env.THIRD_PARTY_GUARD=\"off\"' .claude/settings.json > /tmp/s.json "
            "&& mv /tmp/s.json .claude/settings.json",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        # Копия файла, которого хук не видит, — отказ с причиной «не видит», а не «выключает».
        decision = self.bash("cp /tmp/missing-settings.json .claude/settings.local.json")
        self.assertDenied(decision)
        self.assertIn("не видит", self.reason(decision))
        # Человек уже выключил хук: правка рядом и удаление переключателя проходят, чтение тоже.
        self.put(".claude/settings.json", '{"env": {"THIRD_PARTY_GUARD": "off"}, "model": "a"}')
        self.assertIsNone(self.edit(".claude/settings.json", '"a"', '"b"'))
        self.assertIsNone(self.write(".claude/settings.json", '{"model": "a"}'))
        self.assertIsNone(self.bash("grep THIRD_PARTY_GUARD .claude/settings.json"))
        self.assertIsNone(self.write(".claude/settings.json", '{"permissions": {"allow": ["Bash(ls)"]}}'))

    def test_agent_cannot_disable_hooks_or_review_kit_in_settings(self):
        plugins = '{"enabledPlugins": {"review-kit@darkezar": true, "other@darkezar": true}}'
        for relative in (".claude/settings.json", ".claude/settings.local.json"):
            with self.subTest(file=relative):
                self.assertDenied(self.write(relative, '{"disableAllHooks": true}'))
                self.assertDenied(self.write(relative, '{"enabledPlugins": {"review-kit@darkezar": false}}'))
        settings = self.put(".claude/settings.json", plugins)
        decision = self.edit(".claude/settings.json", '"review-kit@darkezar": true', '"review-kit@darkezar": false')
        self.assertDenied(decision)
        self.assertIn("disableAllHooks", self.reason(decision))
        self.assertDenied(self.multiedit(settings, [
            {"old_string": "true, ", "new_string": "false, "}]))  # true -> false видно только в файле
        # Экранирование в ключе видно в разобранном JSON.
        self.assertDenied(self.write(".claude/settings.json", '{"enabledPlugins": {"review\\u002dkit@darkezar": false}}'))
        for command in (
            "jq '.disableAllHooks=true' .claude/settings.json > /tmp/s && mv /tmp/s .claude/settings.json",
            "jq '.enabledPlugins[\"review-kit@darkezar\"]=false' .claude/settings.local.json "
            "| sponge .claude/settings.local.json",
        ):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command))
        # Запись не в настройки не выключает хуки, о чём бы ни шла речь в тексте команды.
        self.assertIsNone(self.bash("jq '.disableAllHooks=true' .claude/settings.json > /tmp/s && mv /tmp/s x"))
        # Включение, другие плагины и disableAllHooks: false проходят, пока review-kit остаётся true.
        self.assertIsNone(self.edit(".claude/settings.json", '"other@darkezar": true', '"other@darkezar": false'))
        self.assertIsNone(self.write(".claude/settings.json",
                                     '{"disableAllHooks": false, "enabledPlugins": {"review-kit@darkezar": true}}'))
        # Снять true у включённого review-kit — выключить его: удаление ключа или файла не проходит.
        self.assertDenied(self.write(".claude/settings.json", '{"disableAllHooks": false}'))
        self.put(".claude/settings.json", '{"disableAllHooks": true, "enabledPlugins": {"review-kit@darkezar": false}}')
        self.assertIsNone(self.write(".claude/settings.json", '{"enabledPlugins": {"review-kit@darkezar": true}}'))
        self.assertIsNone(self.write(".claude/settings.json", "{}"))
        self.assertIsNone(self.bash("jq 'del(.disableAllHooks)' .claude/settings.json > /tmp/s"))
        self.assertIsNone(self.bash("grep -n disableAllHooks .claude/settings.json"))
        # Значение, которое хук не понял, — тоже отказ: неуверенность защиты настроек.
        self.assertDenied(self.write(".claude/settings.json", '{"disableAllHooks": 1}'))
        self.assertDenied(self.bash("jq '.disableAllHooks |= not' .claude/settings.json | sponge .claude/settings.json"))


    def test_marketplace_removal_is_denied(self):
        # Какие плагины в каталоге, хук не знает: вместе с ним может уйти и review-kit.
        for command in ("claude plugin marketplace remove darkezar", "claude plugins marketplace rm other-catalog",
                        "cd /tmp && claude plugin marketplace remove x"):
            with self.subTest(command=command):
                decision = self.bash(command)
                self.assertDenied(decision)
                self.assertIn("marketplace remove", self.reason(decision))
                self.assertIn("review-kit", self.reason(decision))
        for command in ("claude plugin marketplace list", "claude plugin marketplace add darkezar/claude-plugins",
                        "claude plugin marketplace update darkezar", "git commit -m 'claude plugin marketplace remove'"):
            with self.subTest(command=command):
                self.assertIsNone(self.bash(command))


class RobustnessTest(GuardCase):
    """Сбой, битый вход, таймаут и запуск настоящей командой: действие не проходит молча — агент
    получает причину, пользователь — предупреждение."""

    def test_switched_off_by_environment(self):
        self.assertIsNone(self.write("index.scss", GOOGLE_IMPORT, env={"THIRD_PARTY_GUARD": "off"}))

    def test_unreadable_input_asks_instead_of_passing(self):
        for data in (b"{not json", b"[1, 2]", b'"text"',
                     '{"tool_name": "Bash", "tool_input": {"command": "echo \u00e9"}}'.encode("latin-1")):
            with self.subTest(data=data):
                decision = self.run_raw(data)
                self.assertAsks(decision)
                self.assertIn("не смог разобрать вход", self.reason(decision))

    def test_registered_command_survives_non_utf8_stdout_and_input(self):
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        payload = {"tool_name": "Write", "cwd": self.cwd,
                   "tool_input": {"file_path": os.path.join(self.cwd, "index.scss"), "content": GOOGLE_IMPORT}}
        decision = self.run_command(command, payload, env={"PYTHONIOENCODING": "cp1252"})
        self.assertDenied(decision)
        self.assertIn("fonts.googleapis.com", self.reason(decision))
        self.assertAsks(self.run_command(command, None, raw=b"\xff\xfe not json"))

    def test_failed_output_blocks_with_exit_code_2(self):
        broken = mock.Mock()
        broken.write.side_effect = OSError("stdout closed")
        with mock.patch("sys.stdout", broken), mock.patch("sys.stderr", io.StringIO()), \
                self.assertRaises(SystemExit) as stop:
            sys.modules["_common"].emit("deny", "отказ")
        self.assertEqual(2, stop.exception.code)

    def test_crafted_input_is_checked_within_hook_timeout(self):
        # Порог 5 с при таймауте хука 10 с: запас на медленный CI. Тот же ввод в 1 МБ — меньше 5 с.
        size = 300_000
        for name, content in {
            "imports.js": "import a\n" * (size // 9),
            "links.html": '<link href="x" ' * (size // 15),
            "exports.js": "export const a = 1\n" * (size // 19),
            "tags.html": "<script <img <iframe " * (size // 21),
            "calls.js": "import(/* importScripts( url( " * (size // 30),
            "blank.css": "url(" + " " * size,
            "at-imports.css": "@import url(//cdn.example.com/a.css);\n" * (size // 38),
            "froms.js": "import a\n" + 'from "//x" ' * (size // 11),
        }.items():
            with self.subTest(file=name):
                started = time.monotonic()
                self.write(name, content)
                self.assertLess(time.monotonic() - started, 5)
        for command in ("sed -i " * (size // 7), "> " * (size // 2), "tee " * (size // 4),
                        "python3 <<" + "a " * (size // 2), "echo x > a.html;" * (size // 16),
                        f"cat {CONFIG} | sort;" * (size // 44), "cd .claude;" + "cd a;" * (size // 5)):
            with self.subTest(command=command[:20]):
                started = time.monotonic()
                self.bash(command)
                self.assertLess(time.monotonic() - started, 5)

    def test_hook_error_is_marked_instead_of_passing(self):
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

    def test_missing_shared_modules_ask_instead_of_passing(self):
        # Хук без _common.py рядом упал бы с кодом 1, а такой отказ Claude Code пропускает молча.
        lonely = Path(self.outside.name, "hooks")
        lonely.mkdir()
        shutil.copy(HOOKS_DIR / "third_party_guard.py", lonely)
        payload = {"tool_name": "Bash", "tool_input": {"command": "true"}, "cwd": self.cwd}
        decision = self.run_command(f'python3 "{lonely}/third_party_guard.py"', payload)
        self.assertAsks(decision)
        self.assertIn("ModuleNotFoundError", self.reason(decision))

    def test_hook_is_registered_for_writing_tools(self):
        self.assertIn('python3 -E -s "${CLAUDE_PLUGIN_ROOT}/hooks/third_party_guard.py"', hook_commands())

    def test_pathological_input_from_review_fits_timeout(self):
        self.put("big.html", "<script <img " * 8000)
        for tool_name, tool_input in (
            ("Write", {"file_path": os.path.join(self.cwd, "a.html"), "content": "<script " * 20000}),
            ("Edit", {"file_path": os.path.join(self.cwd, "big.html"), "old_string": "<img",
                      "new_string": "<img ", "replace_all": True}),
            ("Write", {"file_path": os.path.join(self.cwd, "a.css"), "content": "a{b:url(//a.b/c)}\n" * 50000}),
            ("Write", {"file_path": os.path.join(self.cwd, "a.js"), "content": "'//' + " * 40000}),
            ("Bash", {"command": "sed " + "-i " * 8000 + "a.html"}),
            ("Bash", {"command": "sed -i '" + "s/a/b/;" * 30000 + "' a.html"}),
        ):
            with self.subTest(tool=tool_name, start=str(tool_input)[:60]):
                started = time.monotonic()
                self.run_hook(tool_name, tool_input)
                self.assertLess(time.monotonic() - started, 5)

    def test_input_over_scan_limit_asks(self):
        decision = self.write("page.html", "<p>x</p>\n" * (guard.MAX_SCAN // 9 + 1))
        self.assertAsks(decision)
        self.assertIn("слишком большая", self.reason(decision))

    def test_registered_command_asks_through_real_stdin_and_stdout(self):
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        payload = {"tool_name": "Bash", "cwd": self.cwd, "tool_input": {"command": "dd if=/tmp/x of=public/app.js"}}
        self.assertAsks(self.run_command(command, payload))
        payload["tool_input"]["command"] = "ls"
        self.assertIsNone(self.run_command(command, payload))

    def test_es_import_pathologies_fit_timeout(self):
        for content in ("import {" + "a," * 200000, "import {" * 100000,
                        "from 'https://a.example.com/c' " * 30000, "import {a}\n" * 80000):
            with self.subTest(content=content[:20]):
                started = time.monotonic()
                self.write("src/big.js", content)
                self.assertLess(time.monotonic() - started, 5)

    def test_time_budget_asks_when_check_runs_too_long(self):
        # Хук, который не уложился в таймаут hooks.json, Claude Code пропускает молча; бюджет отвечает раньше.
        with mock.patch.object(sys.modules["_common"], "BUDGET_SECONDS", 0.3), \
                mock.patch.object(guard, "check", side_effect=lambda *args: time.sleep(5)):
            started = time.monotonic()
            decision = self.write("page.html", "<p>x</p>")
        self.assertLess(time.monotonic() - started, 2)
        self.assertAsks(decision)
        self.assertIn("не уложился", self.reason(decision))

    def test_catastrophic_sed_and_large_copy_ask_within_hook_timeout(self):
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        self.put("public/long.html", "a" * 20000 + "\n")
        big = Path(self.outside.name, "big")
        big.mkdir()
        for i in range(64):
            (big / f"b{i}.js").write_text("var a = 1;\n" * 85_000)  # 0,9 МБ: каждый меньше MAX_SCAN, вместе — больше бюджета
        for line in ("sed -i 's/.*.*.*.*Z/y/' public/long.html", r"sed -i 's/\(.*\)\(.*\)Z/y/' public/long.html",
                     "sed -i -E 's/(.*)(.*)Z/y/' public/long.html", f"cp {big}/*.js public/js/"):
            with self.subTest(command=line):
                started = time.monotonic()
                decision = self.run_command(command, {"tool_name": "Bash", "cwd": self.cwd,
                                                      "tool_input": {"command": line}})
                self.assertLess(time.monotonic() - started, 10)
                self.assertAsks(decision)


class NoPromptTest(GuardCase):
    """Неуверенность хука не открывает окно подтверждения: человек во время разработки ничего не
    подтверждает, команда идёт обычным порядком разрешений, причина уходит агенту."""

    PR_BODY_EDIT = (
        "F=/tmp/claude-scratch/pr-body.md; python3 - \"$F\" <<'PY'\n"
        "import sys\n"
        "p = sys.argv[1]; s = open(p, encoding='utf-8').read()\n"
        "s = s.replace('fetch к hiveword.com в `backend/views/help-desk/_accounts.php`', 'исправлено')\n"
        "open(p, 'w', encoding='utf-8').write(s)\n"
        "PY"
    )

    def assertNoPrompt(self, result):
        self.assertIsNotNone(result, "хук не оставил агенту причину")
        output = result["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", output, "хук открыл окно подтверждения")
        self.assertTrue(output["additionalContext"])

    def test_pr_body_edited_by_python_heredoc_runs_without_prompt(self):
        # Окно с этой командой владелец получил 15.12.2026 в режиме auto: имя .php в тексте замены
        # хук принимает за файл, в который пишет код, и проверить его не может.
        payload = {"tool_name": "Bash", "tool_input": {"command": self.PR_BODY_EDIT},
                   "cwd": self.cwd, "permission_mode": "auto"}
        command = next(c for c in hook_commands() if "third_party_guard" in c)
        result = self.run_command(command, payload)
        self.assertNoPrompt(result)
        self.assertIn("python3 пишет в файл кодом", self.reason(result))

    def test_unreadable_input_runs_without_prompt_in_both_hooks(self):
        for command in hook_commands():
            with self.subTest(command=command):
                result = self.run_command(command, None, raw=b"\xff\xfe not json")
                self.assertNoPrompt(result)
                self.assertIn("не смог разобрать вход", self.reason(result))


if __name__ == "__main__":
    unittest.main()
