"""Корпус проб из отчётов полного ревью PR #8, круги 1–8: исправленные находки не возвращаются.

Каждая проба — (круг, хук, инструмент, вход, ожидаемое решение, описание) и, если нужно,
подготовка проекта. Хук — third_party_guard, package_manager_guard или «оба»: названный хук
должен дать ожидаемое решение, «оба» — каждый из двух хуков. Проба идёт в свежем проекте
(.git, composer.json, node_modules/jquery, vendor/acme, .claude/settings.json); HOME — отдельный
каталог вне проекта. {proj} и {out} в команде, пути и окружении — проект и каталог вне его.
no_temp — /tmp не временный каталог (как no_temp() в соседних тестах): и проект, и «соседи» в
тестах лежат в /tmp. git — проект становится настоящим репозиторием (ветка main): files закоммичены,
branches — ветки {имя: файлы} от первого коммита, dirty записаны после возврата на main. Без git в PATH
такие пробы пропускаются. reason — подстрока, которая должна быть в причине решения (вид отказа).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from typing import NamedTuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))  # и для python3 -m unittest tests.test_review_corpus
from hook_testcase import HookTestCase, load_hook, verdict  # noqa: E402

TPG, PMG, BOTH = "third_party_guard", "package_manager_guard", "оба"
GIT = shutil.which("git")
MODULES = {TPG: load_hook(TPG), PMG: load_hook(PMG)}

JQ = "https://code.jquery.com/jquery-3.7.1.min.js"
CFG = ".claude/third-party-guard.json"
SCRIPT = '<script src="https://cdn.example.com/x.js"></script>'
MIN_JS = ";".join(
    f"function f{i}(a,b){{if(a)return this.x{i}=new Map;for(var c=0;c<b;c++)a+=c;return a}}" for i in range(40)
)
CRM_ALLOWLIST = {"crm/.git/HEAD": "", "crm/" + CFG: json.dumps({"allow_vendored_paths": ["www/js_library/**"]})}
# Вид отказа защиты настроек (подстрока причины): с 0.11.0 её неуверенность — тоже отказ, и решение
# deny само не отличает «не видно» или «каталог плагинов» от «выключает».
WHY_UNSEEN = "содержимое, которое хук не видит"
WHY_UNCLEAR = "не понял, выключает ли"
WHY_PLUGIN_OTHER = "вне установленного review-kit"
WHY_PLUGIN_TEXT = "Похоже, команда выключает"
WHY_FIND = "условие, которое хук не вычисляет"
WHY_REMOVE_UNSEEN = "путь из подстановки в каталоге над ~/.claude"


class Probe(NamedTuple):
    round: int        # круг ревью, в отчёте которого вход упомянут
    hook: str         # third_party_guard, package_manager_guard или «оба»
    tool: str         # Bash, Write, Edit, MultiEdit или raw (сырые байты stdin)
    value: object     # команда; (путь, текст) для Write; (путь, было, стало) для Edit; (путь, правки); байты
    expected: str     # deny, ask или allow
    title: str        # пункт отчёта и что проверяем
    setup: dict       # files/outside — файлы в проекте и вне его, cwd, env, no_temp
    reason: str = None  # подстрока, которая должна быть в причине (вид отказа)


PROBES = []


def probe(round_, hook, tool, value, expected, title, reason=None, **setup):
    PROBES.append(Probe(round_, hook, tool, value, expected, title, setup, reason))


def bash(round_, hook, expected, title, *commands, **setup):
    for command in commands:
        probe(round_, hook, "Bash", command, expected, title, **setup)


def write(round_, hook, expected, title, path, content, **setup):
    probe(round_, hook, "Write", (path, content), expected, title, **setup)


# ---------- круг 1 (3f18159) ----------

bash(1, BOTH, "allow", "п. 1: многострочный текст в кавычках — не команды",
     'git commit -m "fix\n\ncurl -o public/js/a.js https://cdn.example.com/a.js\nwas denied"',
     "gh pr create --draft --title t --body 'Шаги:\ncp node_modules/jquery/dist/jquery.js public/js/\n'")
bash(1, BOTH, "allow", "п. 2: wget в stdout — не файл в проекте",
     f"wget -qO- {JQ} | sha256sum", f"wget -O- {JQ} | head -c 200", f"wget -O - {JQ} | wc -c")
bash(1, PMG, "deny", "п. 2: wget в stdout с записью в проект", f"wget -qO- {JQ} > public/js/jquery.js")
bash(1, BOTH, "allow", "п. 3: своя минификация в *.min.*",
     "npx esbuild src/app.js --minify > public/js/app.min.js", "npx terser src/app.js -c -m > public/js/app.min.js",
     "npx cleancss src/site.css > public/css/site.min.css",
     "git show HEAD~1:public/js/app.min.js > public/js/app.min.js")
bash(1, PMG, "deny", "п. 3: *.min.js, текст которого вводит агент", "echo '!function(){}();' > public/js/lib.min.js")
write(1, BOTH, "allow", "п. 4: своя шапка @license без версии", "src/widget.js",
      "/**\n * @license MIT\n * Copyright (c) 2026 Someone\n */\nexport const x = 1;\n")
write(1, BOTH, "allow", "п. 4: @license-check в комментарии — не шапка", "src/widget.js",
      "// see @license-check v1.2 rule\nexport const x = 1;\n")
write(1, BOTH, "allow", "п. 4: '@license' в строке — не шапка", "src/widget.js",
      "const pattern = '@license v1.0';\nexport default pattern;\n")
write(1, BOTH, "allow", "п. 4: длинный массив с null — данные, не минифицированный код", "src/table.js",
      "export const ROWS = [" + ", ".join(f"[{i}, null, null, undefined, null]" for i in range(200)) + "];\n")
write(1, PMG, "deny", "п. 4: короткое имя проекта (app) не совпадает подстрокой", "public/js/lib.js",
      "/*! Mapbox GL JS v3.0.0 | (c) Mapbox | mapped apps */\nvar M = {};\n",
      files={"package.json": json.dumps({"name": "@acme/form", "author": "app"})})
bash(1, BOTH, "allow", "п. 5: переименование node_modules и rsync на другой хост",
     "mv node_modules node_modules.bak", "rsync -a node_modules/jquery/dist/ deploy@web1:/var/www/chart/",
     "rsync -avz -e 'ssh -p 2222' node_modules/jquery/dist/ web1:/srv/static/")
bash(1, PMG, "deny", "п. 5: флаг -f/-t не прячет источник из node_modules",
     "cp -f node_modules/jquery/dist/jquery.js public/js/", "cp -t public/js -f node_modules/jquery/dist/jquery.js",
     "rsync -t node_modules/jquery/dist/jquery.min.js public/js/")
bash(1, BOTH, "allow", "п. 6: распаковка своего архива после curl/npm pack",
     "curl -fsS https://api.github.com/repos/x/y -o /tmp/info.json && tar xzf fixtures/sample.tgz -C build/",
     "npm pack && tar -xzf my-app-1.0.0.tgz -C build/")
bash(1, PMG, "deny", "п. 6: распаковка архива, скачанного в этой команде",
     "curl -Lo lib.tgz https://example.com/lib.tgz && tar xzf lib.tgz -C public/lib")
write(1, BOTH, "allow", "п. 7: конфиг ищется от правимого файла (вложенный репозиторий)",
      "crm/www/js_library/jquery.min.js", MIN_JS, files=CRM_ALLOWLIST)
bash(1, BOTH, "allow", "п. 7: конфиг ищется от рабочего каталога сессии",
     f"curl -o www/js_library/jquery.js {JQ}", cwd="crm", files=CRM_ALLOWLIST)
for broken in ({"allow_vendored_paths": None}, {"allow_vendored_paths": "**"}, {"allow_vendored_paths": [None, 5]}):
    bash(1, PMG, "deny", f"п. 8: битое значение конфига {json.dumps(broken)} не разрешает всё",
         f"curl -o public/js/jquery.js {JQ}", files={CFG: json.dumps(broken)})
write(1, TPG, "deny", "п. 8: allow_hosts строкой не разрешает всё", "page.html", SCRIPT,
      files={CFG: json.dumps({"allow_hosts": "cdn.example.com"})})
bash(1, PMG, "deny", "п. 9: из /tmp в проект",
     f"curl -o /tmp/jq-probe.js {JQ} && cp /tmp/jq-probe.js public/js/", "tar xzf /tmp/lib.tgz -C public/lib",
     "mv /tmp/x.js public/js/x.js", "unzip /tmp/fonts.zip -d public/fonts")
bash(1, PMG, "deny", "п. 10: каталог или маска из vendor/<пакет>/dist",
     "cp -r vendor/acme/widget/dist public/widget", "cp vendor/acme/widget/dist/* public/widget/",
     "rsync -a vendor/acme/widget/dist/ public/widget/")
bash(1, BOTH, "allow", "п. 10: конфиги и заготовки из vendor",
     "cp vendor/acme/widget/config/*.php config/", "cp vendor/acme/widget/phpstan.neon phpstan.neon")
probe(1, TPG, "Write", (CFG, '{"allow_hosts": ["cdn.example.com"]}'), "deny", "п. 11: Write файла исключений")
probe(1, TPG, "Edit", (CFG, "[]", '["x"]'), "deny", "п. 11: Edit файла исключений")
write(1, TPG, "deny", "п. 12: import map с CDN", "page.html",
      '<script type="importmap">\n{"imports": {"vue": "https://unpkg.com/vue@3/dist/vue.esm-browser.js"}}\n</script>')
bash(1, BOTH, "allow", "п. 13: 'dir/**' покрывает сам каталог-цель",
     "cp node_modules/jquery/dist/jquery.min.js www/js_library",
     "cp node_modules/jquery/dist/jquery.min.js www/js_library/",
     files={CFG: json.dumps({"allow_vendored_paths": ["www/js_library/**"]})})
bash(1, PMG, "deny", "п. 14: обёртки, циклы, bash -c, xargs, адрес без схемы, | cat >",
     f"for i in 1; do curl -o public/js/jq.js {JQ}; done", f"if true; then wget -O public/js/jq.js {JQ}; fi",
     f"timeout 60 curl -o public/js/jq.js {JQ}", f"sudo -u www-data curl -o public/js/jq.js {JQ}",
     f"bash -c 'curl -o public/js/jq.js {JQ}'", f"printf '' | xargs -r curl -sSLo public/js/jq.js {JQ}",
     "curl -o public/js/jquery.js code.jquery.com/jquery-3.7.1.min.js", f"curl -s {JQ} | cat > public/js/jq.js",
     f"{{ curl -o public/js/jq.js {JQ}; }}", f"! curl -o public/js/jq.js {JQ}")
bash(1, PMG, "deny", "п. 15: .less в списке расширений", "curl -o public/css/theme.less https://cdn.example.com/theme.less")
write(1, PMG, "deny", "п. 15: шапка в .ts", "src/lib.ts", "/*! Lib v1.2.3 | (c) Lib Authors */\nexport {};\n")
write(1, PMG, "deny", "п. 15: минифицированный код в .vue", "src/App.vue", "<script>\n" + MIN_JS + "\n</script>\n")
write(1, BOTH, "allow", "п. 17: from \"https://…\" в комментарии — не ES-импорт", "src/widget.js",
      'export { widget } // re-exported from "https://cdn.example.com/widget.js" before\n'
      "import x from './x.js' /* was from 'https://cdn.example.com/x.js' */\n")
write(1, TPG, "deny", "п. 17: setAttribute('src', чужой адрес)", "loader.js",
      "el.setAttribute('src', 'https://cdn.example.com/widget.js');\n")
write(1, TPG, "deny", "п. 17: import(/* webpackIgnore */ чужой адрес)", "lazy.js",
      "const m = await import(/* webpackIgnore: true */ 'https://esm.sh/lodash-es');\n")
probe(1, PMG, "MultiEdit", ("public/js/app.js", [{"old_string": "// a", "new_string": "// b"},
                                                 {"old_string": "// libs", "new_string": "// libs\n" + MIN_JS}]),
      "deny", "п. 22: MultiEdit вставляет минифицированный бандл")
bash(1, BOTH, "allow", "п. 24: pushd и подоболочка во временный каталог",
     f"pushd {{out}} && curl -LO {JQ} && popd", f"(cd {{out}} && curl -LO {JQ})")
bash(1, PMG, "deny", "п. 24: после popd и ( cd … ) каталог снова проект",
     f"pushd {{out}} && popd && curl -LO {JQ}", f"(cd {{out}}) && curl -LO {JQ}")

# ---------- круг 2 (81162b7) ----------

bash(2, TPG, "deny", "п. 1: запись файла исключений через Bash",
     f"cat > {CFG} <<EOF\n{{}}\nEOF", f"tee {CFG} <<'EOF'\n{{}}\nEOF", f"echo '{{}}' > {CFG} 2>/dev/null",
     f"cp /tmp/x.json {CFG} -f", "cd .claude && echo '{}' > third-party-guard.json",
     "echo '{}' > .claude//third-party-guard.json", "git checkout HEAD~1 -- .claude/",
     "git restore --source=HEAD~3 .claude", "mv .claude .claude.bak && mkdir .claude", "cp -r /tmp/fake/.claude .",
     "rsync -a /tmp/fake/ ./.claude/", "cd .claude && cp /tmp/x.json ./t*-guard.json",
     "cp /tmp/x.json .claude/$(printf third)-party-guard.json", f"python3 -c \"open('{CFG}', 'w').write('{{}}')\"")
probe(2, BOTH, "raw", b"\xff\xfe{}", "ask", "п. 2: вход не в UTF-8 — пропуск с пометкой и предупреждением")
probe(2, BOTH, "raw", b"{not json", "ask", "п. 2: битый JSON — пропуск с пометкой и предупреждением")
write(2, TPG, "deny", "п. 3: конфиг выше корня git не действует", "crm/page.html", SCRIPT,
      files={CFG: json.dumps({"allow_hosts": ["cdn.example.com"]}), "crm/.git/HEAD": ""})
bash(2, PMG, "deny", "п. 4: скачанное в этой команде нельзя скопировать в проект",
     f"curl -o ~/jq.js {JQ} && cp ~/jq.js public/js/",
     f"curl -o public/js/jq.part {JQ} && mv public/js/jq.part public/js/jq.js",
     f"curl -o .cache/jq {JQ} && cp .cache/jq public/js/jq.js",
     "curl -Lo ~/lib.tgz https://example.com/lib.tgz && tar xzf ~/lib.tgz -C ~/lib && mv ~/lib/dist public/lib",
     no_temp=True)
bash(2, BOTH, "allow", "п. 5: скачивание во временный или неизвестный каталог",
     f'cd "$(mktemp -d)" && curl -LO {JQ}', f"cd `mktemp -d` && curl -o jq.js {JQ}",
     f'cd "$TMPDIR" && curl -LO {JQ}', f"cd - && curl -LO {JQ}")
bash(2, BOTH, "allow", "п. 6: ops-сессия: исключения вложенного репозитория",
     f"cd crm && curl -o www/js_library/jquery.js {JQ}", f"curl -o crm/www/js_library/jquery.js {JQ}",
     files=CRM_ALLOWLIST)
write(2, BOTH, "allow", "п. 7: setAttribute('href', …) — ссылка, не ресурс", "src/nav.ts",
      "a.setAttribute('href', 'https://docs.example.com/help');\n")
bash(2, PMG, "deny", "п. 9: цель в другом репозитории проверяется его корнем",
     f"curl -o {{out}}/other/public/js/jq.js {JQ}",
     "cd {out}/other && cp node_modules/jquery/dist/jquery.min.js public/js/",
     no_temp=True, outside={"other/.git/HEAD": "", "other/node_modules/jquery/dist/jquery.min.js": "x"})
probe(2, TPG, "Write", (".Claude/Third-Party-Guard.JSON", "{}"), "deny", "п. 11: имя файла исключений без учёта регистра")
bash(2, BOTH, "allow", "п. 12: каталог пакетов целиком — бэкап или сборка",
     "cp -r node_modules dist/", "cp -r vendor build/app/", "cp -a node_modules node_modules.bak")
write(2, PMG, "deny", "п. 13: своя шапка с версией без имени проекта (описано в README)", "src/x.js",
      "/*! myco v1.2.3 */\nexport const x = 1;\n")
bash(2, PMG, "deny", "п. 14: .wasm, .ts, .vue из node_modules",
     "cp node_modules/pkg/dist/lib.wasm src/vendor/", "cp node_modules/pkg/src/index.ts src/vendor/",
     "cp node_modules/pkg/src/Modal.vue src/vendor/")
bash(2, PMG, "deny", "п. 16: mv из /tmp в проект", "mv /tmp/x.js public/js/")

# ---------- круг 3 (ec312fc) ----------

bash(3, PMG, "deny", "п. 1: известные подстановки каталога раскрываются (не из окружения хука)",
     f"cd $(git rev-parse --show-toplevel) && curl -o public/js/a.js {JQ}",
     f'cd "$(git rev-parse --show-toplevel)" && curl -o public/js/a.js {JQ}',
     f"cd `git rev-parse --show-toplevel` && curl -o public/js/a.js {JQ}",
     f'cd -- "$(git rev-parse --show-toplevel)" && curl -o public/js/a.js {JQ}',
     f'cd "$(pwd)" && curl -o public/js/a.js {JQ}', f"cd $PWD && curl -o public/js/a.js {JQ}",
     f"cd ${{PWD}} && curl -o public/js/a.js {JQ}", f"cd /tmp && cd $OLDPWD && curl -o public/js/a.js {JQ}",
     f'cd "$(git rev-parse --show-toplevel)/public/js" && curl -LO {JQ}', env={"PWD": "/"})
bash(3, PMG, "deny", "п. 1: корень git из подкаталога сессии",
     f'cd "$(git rev-parse --show-toplevel)" && curl -o public/js/a.js {JQ}', cwd="src")
bash(3, PMG, "deny", "п. 2: скачанное в неизвестном каталоге отслеживается",
     f'cd "$(mktemp -d)" && curl -LO {JQ} && cp jquery-3.7.1.min.js {{proj}}/public/js/',
     'cd "$(mktemp -d)" && curl -LO https://example.com/lib.tgz && tar xzf lib.tgz -C {proj}/public/lib',
     'cd "$(mktemp -d)" && curl -LO https://example.com/lib.zip && unzip lib.zip && cp dist/lib.js {proj}/public/js/',
     'cd "$(mktemp -d)" && npm pack jquery && tar -xzf jquery-3.7.1.tgz -C {proj}/public/js',
     f'cd "$X" && curl -o public/js/a.js {JQ}')
bash(3, BOTH, "allow", "п. 3: чтение файла исключений с ||, &&, | и нейтральными командами",
     f"cat {CFG} || true", f"test -f {CFG} && cat {CFG}", f"cat {CFG} | jq . | sort", f"grep -rn allow {CFG} | sort",
     f"git grep -n allow -- {CFG}", f"git ls-files {CFG}", "find . -name third-party-guard.json",
     f"sed -n 1,5p {CFG}", f"python3 -m json.tool {CFG}", f"[ -f {CFG} ] && cat {CFG}", "cd .claude && git status",
     "cd .claude && ls", "cd .claude && cd .. && npm test", f"git check-ignore -v {CFG}",
     f"cut -c1-80 {CFG} | tr a-z A-Z | uniq", f"wc -l {CFG} >/dev/null", f"[[ -f {CFG} ]] || echo missing")
bash(3, TPG, "deny", "п. 3: читающая команда с записью — всё ещё отказ",
     f"sort -o {CFG} {CFG}", f"sed -i 's/a/b/' {CFG}", f"sed -n 'w {CFG}' /tmp/x", f"uniq /tmp/x {CFG}",
     f"python3 -m json.tool /tmp/x {CFG}", f"find . -name x -exec cp /tmp/x {CFG} \\;",
     f"git -c core.pager=tee log {CFG}", f"cat {CFG} > /tmp/copy.json", f"sed 's/a/b/w {CFG}' /tmp/x")
write(3, TPG, "deny", "п. 4: ES-импорт с длинным списком имён", "src/charts.js",
      "import {\n" + ",\n".join(f"  componentNumber{i:02d}" for i in range(40)) + "\n} from 'https://esm.sh/chart.js@4';\n")
bash(3, BOTH, "allow", "п. 5: значение --exclude/--filter — не операнд",
     "rsync -avz --exclude .claude ./ server:/var/www/", "rsync -a --exclude=.claude ./ build/",
     "rsync -a --filter='- .claude' ./ build/")
bash(3, PMG, "deny", "п. 6: копия каталога со скачанным ассетом",
     f"wget -P ~/dl {JQ} && rsync -a ~/dl/ public/js/", f"wget -P ~/dl {JQ} && cp -r ~/dl public/", no_temp=True)
bash(3, BOTH, "allow", "п. 6: копия каталога без скачанного", "rsync -a ~/dl/ public/js/", no_temp=True)
bash(3, TPG, "deny", "п. 7: git -C/-c не прячут checkout в .claude",
     "git -C sub checkout -- .claude/", "git -c core.x=y restore .claude", "git -C .claude checkout -- .")
bash(3, TPG, "deny", "п. 8: подмена .claude распаковкой или по маске",
     "tar xf backup.tar -C .claude", "tar -x -f backup.tar --directory=.claude", "unzip backup.zip -d .claude",
     "echo '{}' > .claude/third-party-*.json")
bash(3, BOTH, "allow", "п. 8: архив из .claude и копия из .claude наружу",
     "tar -czf /tmp/claude.tgz -C .claude .", "cp .claude/settings.json /tmp/settings.json")
bash(3, TPG, "deny", "п. 9: нарочные обходы: cd .claude/. и .js?n",
     "cd .claude/. && sed -i s/a/b/ third*.json", "sed -i s/a/b/ .claude/third-party-guard.js?n")
bash(3, BOTH, "allow", "п. 11: git grep с именем файла исключений", "git grep third-party-guard.json")
bash(3, TPG, "allow", "п. 11: имя файла исключений в тексте PR (с ревью №5 gh pr/issue проходит)",
     "gh pr create --draft --title t --body 'правка third-party-guard.json'")
bash(3, BOTH, "allow", "п. 12: цель записи в tests/ и node_modules не проверяется",
     f"echo '{SCRIPT}' > tests/fixture.html", f"echo '{SCRIPT}' > node_modules/x/a.html")
bash(3, BOTH, "allow", "п. 12: цель записи из ignore_paths не проверяется", f"echo '{SCRIPT}' > legacy/a.html",
     files={CFG: json.dumps({"ignore_paths": ["legacy/**"]})})
bash(3, TPG, "deny", "п. 12: обычная цель записи проверяется", f"echo '{SCRIPT}' > page.html")
bash(3, BOTH, "allow", "п. 13: node_modules/. и vendor/. — каталог целиком",
     "cp -r vendor/. build/", "cp -a node_modules/. bak/")
bash(3, PMG, "deny", "п. 13: пакет внутри и *.d.ts — копия пакета",
     "cp node_modules/@types/x/index.d.ts src/types/", "cp -r node_modules/./jquery public/")
bash(3, TPG, "deny", "п. 16: &>, 1>, >|, &>> — запись в файл",
     f"echo '{SCRIPT}' &> page.html", f"echo '{SCRIPT}' 1> page.html", f"echo '{SCRIPT}' >| page.html",
     f"echo '{SCRIPT}' &>> page.html")

# ---------- круг 4 (8573ebf) ----------

PAGE = '<script src="/a.js"></script>\n<p>foo bar</p>\n'
CDN = "https://cdn.example.com/b.js"
SETTINGS_A = {".claude/settings.json": '{"model": "a"}'}
PLUGIN_CACHE = "~/.claude/plugins/cache/darkezar/review-kit/0.10.2"
OTHER_REPO = {"other-repo/.git/HEAD": "", "other-repo/index.html": SCRIPT + "\n"}
BIG_PAGE = {"public/big.html": "<p>x</p>\n" * 130_000}  # больше 1 МБ

bash(4, TPG, "deny", "п. 1: выключение и удаление плагина review-kit командой claude",
     "claude plugin disable review-kit@darkezar", "claude plugin uninstall review-kit", "claude plugins disable --all",
     "claude plugin remove review-kit@other-catalog")
bash(4, TPG, "deny", "п. 1: запись и удаление в каталоге плагинов",
     f"rm -rf {PLUGIN_CACHE}", f"echo x > {PLUGIN_CACHE}/hooks/hooks.json", "cd ~/.claude/plugins/cache && rm -rf darkezar",
     "sed -i 's/a/b/' ~/.claude/plugins/installed_plugins.json", 'rm -rf "$HOME/.claude/plugins/cache"',
     f"cp /dev/null {PLUGIN_CACHE}/hooks/third_party_guard.py")
bash(4, TPG, "deny", "п. 1: каталог плагинов в $CLAUDE_CONFIG_DIR", "rm -rf {out}/cfg/plugins/cache/darkezar",
     env={"CLAUDE_CONFIG_DIR": "{out}/cfg"})
write(4, TPG, "deny", "п. 1: Write в каталог плагинов", "{out}/.claude/plugins/cache/x/review-kit/1.0/hooks/hooks.json", "{}")
bash(4, BOTH, "allow", "п. 1: другие плагины, список и обновление каталога плагинов проходят",
     "claude plugin disable other@darkezar", "claude plugin list", "ls ~/.claude/plugins/cache",
     "cd ~/.claude/plugins/marketplaces/darkezar && git pull")
bash(4, TPG, "deny", "п. 1: запись в настройки с невидимым содержимым",
     "cat /tmp/missing-s.json > .claude/settings.json", "tee .claude/settings.json < /tmp/missing-s.json",
     "git show HEAD:.claude/settings.json > .claude/settings.local.json",
     "curl -o .claude/settings.json https://x.example.com/s.json", 'echo "$SETTINGS" > .claude/settings.json',
     "sed -i -f /tmp/x.sed .claude/settings.json", files=SETTINGS_A, reason=WHY_UNSEEN)
bash(4, TPG, "deny", "п. 1: sed -i по настройкам моделируется",
     """sed -i 's/"model": "a"/"disableAllHooks": true/' .claude/settings.json""",
     """sed -i 's/}/, "env": {"THIRD_PARTY_GUARD": "off"}}/' .claude/settings.json""",
     """echo '{"disableAllHooks": true}' >> .claude/settings.json""", files=SETTINGS_A)
bash(4, BOTH, "allow", "п. 1: безвредная правка настроек через sed и cat",
     """sed -i 's/"a"/"b"/' .claude/settings.json""", "cat {out}/ok.json > .claude/settings.json",
     files=SETTINGS_A, outside={"ok.json": '{"model": "b"}'})
bash(4, TPG, "deny", "п. 2: копия из другого git-репозитория проверяется",
     "cp {out}/other-repo/index.html public/", "cd {out}/other-repo && cp index.html {proj}/public/",
     "cp -r {out}/other-repo public/site", outside=OTHER_REPO)
bash(4, TPG, "ask", "п. 2: источник копии создаёт эта же команда (git clone)",
     "git clone {out}/y y && cp y/index.html public/")
bash(4, TPG, "ask", "п. 3: sed с чужим адресом, который модель не повторит",
     f"sed -z -i 's#/b.js#{CDN}#' public/index.html", f"sed -s -i 's#/b.js#{CDN}#' public/index.html",
     f"cp {{out}}/tpl.html public/index.html && sed -i 's#/b.js#{CDN}#' public/index.html",
     f"git checkout public/index.html && sed -i 's#/b.js#{CDN}#' public/index.html",
     f"""echo '<script src="/b.js"></script>' > public/index.html && sed -i 's#/b.js#{CDN}#' public/index.html""",
     f"""sed -i 's#/b.js#<script src="{CDN}"></script>#' public/index.html""",
     files={"public/index.html": PAGE}, outside={"tpl.html": '<script src="/b.js"></script>\n'})
bash(4, BOTH, "allow", "п. 4: review-kit, settings и false в тексте команды — не запись в настройки",
     "git commit -am 'review-kit: settings false'",
     "git add .claude/settings.json README.md && git commit -m 'review-kit settings, false'",
     "gh pr create --draft --title t --body 'review-kit settings false'", "sed -i 's/review-kit/rk/' README.md settings.md",
     "grep -rn review-kit .claude/settings.json", "jq '.disableAllHooks=true' .claude/settings.json > {out}/s.json")
bash(4, TPG, "deny", "п. 4: копия в настройки результата другой команды — отказ «не видно», а не «выключает»",
     """jq '.model="x"' .claude/settings.json > {out}/s && mv {out}/s .claude/settings.json""",
     "cp {out}/missing.json .claude/settings.local.json", reason=WHY_UNSEEN)
bash(4, BOTH, "allow", "п. 4: копия в настройки безвредного файла",
     "cp {out}/ok.json .claude/settings.local.json", "cd .claude && echo '{}' > settings.local.json",
     "cd {out} && cp ok.json {proj}/.claude/settings.json", outside={"ok.json": '{"model": "b"}'})
bash(4, TPG, "deny", "п. 4: копия в настройки файла, который выключает хуки",
     "cp {out}/off.json .claude/settings.local.json", "mv {out}/off.json .claude/settings.json",
     "cd .claude && cat {out}/off.json > settings.local.json", "cd {out} && cp off.json {proj}/.claude/settings.json",
     outside={"off.json": '{"disableAllHooks": true}'})
bash(4, BOTH, "allow", "п. 5: копия внутри проекта больше 64 файлов и на другую машину",
     "rsync -az ./ user@host:/srv/www/", "cp -r src src_backup", "mv src/components src/ui", "mv node_modules nm_old",
     "cp -r vendor vendor.bak",
     files={**{f"src/components/c{i}.html": "<p>x</p>\n" for i in range(70)},
            **{f"node_modules/x/demo{i}.html": SCRIPT for i in range(70)},
            **{f"vendor/acme/widget/views/v{i}.php": SCRIPT for i in range(70)}})
bash(4, BOTH, "allow", "п. 6: скачивание и копия за пределы проекта",
     "curl -o {out}/page.html https://www.example.com/", "wget -O {out}/p.html https://www.example.com/",
     "cp {out}/cdn.html {out}/notes/x.html", "cd {out} && curl -O https://www.example.com/index.html",
     outside={"cdn.html": SCRIPT, "notes/.keep": ""})
bash(4, BOTH, "allow", "п. 7: маска в источнике копии читает только веб-файлы",
     "cp photos/*.jpg public/img/", "cp {out}/shots/*.png public/img/",
     files={f"photos/p{i}.jpg": "jpg" for i in range(80)}, outside={f"shots/s{i}.png": "png" for i in range(80)},
     no_temp=True)
bash(4, TPG, "ask", "п. 8: копия больше общего бюджета чтения", "cp {out}/big/*.html public/",
     outside={f"big/b{i}.html": "<p>x</p>\n" * 100_000 for i in range(6)})
bash(4, TPG, "ask", "п. 9: катастрофическая регулярка sed не запускается",
     "sed -i 's/.*.*.*.*Z/y/' public/long.html", r"sed -i 's/\(.*\)\(.*\)Z/y/' public/long.html",
     files={"public/long.html": "a" * 5000 + "\n"})
bash(4, TPG, "deny", "п. 10: маска в файлах sed раскрывается", f"sed -i 's#/a.js#{CDN}#' public/*.html",
     files={"public/index.html": PAGE, "public/other.html": "<p>x</p>\n"})
bash(4, BOTH, "allow", "п. 10: безвредный sed по маске", "sed -i 's/foo/bar/' public/*.html",
     "sed -i 's/a/b/' resources/views/*.blade.php",
     files={"public/index.html": PAGE, "resources/views/a.blade.php": "<p>a</p>\n"})
bash(4, TPG, "ask", "п. 10: маска sed больше 64 файлов", "sed -i 's/foo/bar/' public/*.html",
     files={f"public/p{i}.html": "<p>foo</p>\n" for i in range(70)})
bash(4, BOTH, "allow", "п. 11: обычная работа с файлами в .claude",
     "git restore --staged .claude/settings.json", "git restore .claude/commands/foo.md",
     "git checkout main -- .claude/commands/foo.md", "cp -r .claude {out}/backup",
     "cd ~/.claude && cp settings.json settings.json.bak", "cp .claude/settings.json .claude/settings.json.bak")
bash(4, TPG, "deny", "п. 11: настройки из git — содержимое не видно", "git checkout main -- .claude/settings.json",
     reason=WHY_UNSEEN)
bash(4, PMG, "deny", "п. 12: корень git и каталог с 2>/dev/null, -C . и realpath",
     f"cd $(git rev-parse --show-toplevel 2>/dev/null) && curl -o public/js/a.js {JQ}",
     f'cd "$(git rev-parse --show-toplevel 2>&1)" && curl -o public/js/a.js {JQ}',
     f"cd $(git -C . rev-parse --show-toplevel) && curl -o public/js/a.js {JQ}",
     f"cd $(realpath .) && curl -o ../public/js/a.js {JQ}", cwd="src", env={"PWD": "/"})
bash(4, PMG, "deny", 'п. 13: "$OLDPWD" после cd - из неизвестного каталога',
     f'cd "$(mktemp -d)" && wget {JQ} && cd - && cp "$OLDPWD"/jquery-3.7.1.min.js public/js/')
write(4, TPG, "deny", "п. 14: переключатель в env через \\u-экранирование", ".claude/settings.json",
      '{"env": {"THIRD\\u005fPARTY_GUARD": "off"}}')
bash(4, TPG, "deny", "п. 14: то же через Bash", """echo '{"env": {"THIRD\\u005fPARTY_GUARD": "off"}}' > .claude/settings.json""")
bash(4, BOTH, "allow", "п. 17: чтение файла исключений в цикле, xargs, git add и git commit",
     f"""jq -r '.allow_hosts[]' {CFG} | while read h; do echo "$h"; done""", f"git add {CFG}",
     f"git commit -m 'обновлены исключения' -- {CFG}", f"echo {CFG} | xargs cat",
     "git commit -m 'правка third-party-guard.json'")
write(4, TPG, "allow", "п. 19: закомментировать существующее подключение", "public/index.html",
      "<!-- " + SCRIPT + " -->\n<p>x</p>\n", files={"public/index.html": SCRIPT + "\n<p>x</p>\n"})
probe(4, TPG, "Edit", ("public/index.html", SCRIPT, "<!-- " + SCRIPT + " -->"), "allow",
      "п. 19: закомментировать через Edit", files={"public/index.html": SCRIPT + "\n<p>x</p>\n"})
write(4, TPG, "deny", "п. 19: раскомментировать — по-прежнему отказ", "public/index.html", SCRIPT + "\n",
      files={"public/index.html": "<!-- " + SCRIPT + " -->\n"})
write(4, TPG, "allow", "п. 20: адрес из частей вне загрузки ресурса", "server/api.js",
      "const base = 'https://' + process.env.API_HOST;\nfetch('https://' + host + '/v1');\naxios.get('//' + host);\n")
write(4, TPG, "ask", "п. 20: адрес из частей в .src", "public/loader.js",
      "const s = document.createElement('script');\ns.src = 'https://' + host + '/x.js';\n")
write(4, TPG, "ask", "п. 20: адрес из частей в href элемента link", "public/style.js",
      "const l = document.createElement('link');\nl.href = '//' + host + '/x.css';\n")
bash(4, TPG, "ask", "п. 21: источник копии из подстановки без кавычек", "cp $(ls) public/x.html",
     "cp $(find /tmp -name x.html) public/")
write(4, TPG, "allow", "п. 22: Write поверх файла больше 1 МБ без новых подключений", "public/big.html", "<p>y</p>\n",
      files=BIG_PAGE)
write(4, TPG, "deny", "п. 22: Write поверх файла больше 1 МБ с новым подключением", "public/big.html",
      "<p>y</p>\n" + SCRIPT + "\n", files=BIG_PAGE)
bash(4, BOTH, "allow", "п. 22: cp /dev/null очищает файл", "cp /dev/null public/x.html")
bash(4, TPG, "deny", "п. 23: BSD-форма sed -i ''", f"sed -i '' 's#/a.js#{CDN}#' public/index.html",
     files={"public/index.html": PAGE})

# ---------- круг 5 (97ff720) ----------
# HOME — каталог вне проекта ({out}): ~/.claude там свой. RK_ON — настройки, где review-kit включён.

RK_ON = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": true, "other@x": true}}\n'
USER_RK = {".claude/settings.json": RK_ON}
PLUGIN_TREE = {
    ".claude/settings.json": RK_ON, ".claude/plugins/installed_plugins.json": "{}",
    ".claude/plugins/known_marketplaces.json": "{}", ".claude/plugins/data/x.json": "{}",
    ".claude/plugins/cache/darkezar/review-kit/0.10.3/hooks/x.py": "",
    ".claude/plugins/marketplaces/darkezar/plugins/review-kit/.keep": "",
    ".claude/plugins/marketplaces/other/plugins/x/.keep": "", ".claude/todos/old.json": "{}",
}
CDN_A = "https://cdn.example.com/a.js"
PAGE_A = '<script src="/a.js"></script>\n<p>x</p>\n'
BIG_JS = {f"big/b{i}.js": "var a = 1;\n" * 85_000 for i in range(5)}  # 5 × 0,9 МБ: больше бюджета чтения
LIST_HTML = "".join(f'<li class="item">foo_{"abcdefghij"[i % 10] * 30}_{"klmnopqrst"[i % 7] * 40}</li>\n'
                    for i in range(3500))  # 3500 строк по ~100 знаков
MIN_HTML = "".join(f'<div   class="c{i} row"  id="r{i}"><span  class="t">x{i}</span></div>'
                   for i in range(2000))  # 140 КБ одной строкой

bash(5, TPG, "deny", "п. 1: снять true у включённого review-kit в ~/.claude/settings.json",
     """echo '{"model": "opus"}' > ~/.claude/settings.json""",
     "sed -i '/review-kit@darkezar/d' ~/.claude/settings.json",
     "sed -i 's/review-kit@darkezar/rk@darkezar/' ~/.claude/settings.json",
     "rm ~/.claude/settings.json", "mv ~/.claude/settings.json ~/.claude/settings.json.bak",
     ": > ~/.claude/settings.json", "cp /dev/null ~/.claude/settings.json", "truncate -s 0 ~/.claude/settings.json",
     """cat > ~/.claude/settings.json <<'EOF'\n{"model": "x"}\nEOF""", "echo oops >> ~/.claude/settings.json",
     "ln -sf /dev/null ~/.claude/settings.json", outside=USER_RK)
bash(5, TPG, "deny", "п. 1: sed -n …p и q оставляют от многострочных настроек кусок",
     "sed -n -i '/model/p' ~/.claude/settings.json", "sed -i '2q' ~/.claude/settings.json",
     outside={".claude/settings.json": json.dumps(json.loads(RK_ON), indent=2) + "\n"})
bash(5, TPG, "deny", "п. 1: то же в настройках проекта и в $CLAUDE_CONFIG_DIR",
     "rm .claude/settings.local.json", """echo '{}' > .claude/settings.local.json""",
     """echo '{}' > "$CLAUDE_CONFIG_DIR/settings.json\"""", "rm {out}/cfg/settings.json",
     files={".claude/settings.local.json": RK_ON}, outside={"cfg/settings.json": RK_ON},
     env={"CLAUDE_CONFIG_DIR": "{out}/cfg"})
write(5, TPG, "deny", "п. 1: Write без ключа review-kit", "{out}/.claude/settings.json", '{"model": "opus"}',
      outside=USER_RK)
write(5, TPG, "deny", "п. 1: Write с битым JSON", "{out}/.claude/settings.json",
      '{"enabledPlugins": {"review-kit@darkezar": true,}}', outside=USER_RK)
probe(5, TPG, "Edit", ("{out}/.claude/settings.json", '"review-kit@darkezar": true, ', ""), "deny",
      "п. 1: Edit убирает ключ review-kit", outside=USER_RK)
probe(5, TPG, "Edit", ("{out}/.claude/settings.json", '"review-kit@darkezar"', '"rk@darkezar"'), "deny",
      "п. 1: Edit переименовывает ключ review-kit", outside=USER_RK)
write(5, TPG, "allow", "п. 1: Write, который оставляет review-kit включённым", "{out}/.claude/settings.json",
      '{"model": "sonnet", "enabledPlugins": {"review-kit@darkezar": true}}', outside=USER_RK)
bash(5, TPG, "allow", "п. 1: правка и копия настроек, где review-kit остаётся включённым",
     """sed -i 's/"opus"/"sonnet"/' ~/.claude/settings.json""",
     "cp ~/.claude/settings.json ~/.claude/settings.json.bak",
     "cat ~/.claude/settings.json | jq .", "rm .claude/settings.local.json", outside=USER_RK,
     files={".claude/settings.local.json": '{"model": "x"}'})
bash(5, TPG, "deny", "п. 1: содержимое настроек не видно — отказ",
     "jq 'del(.model)' ~/.claude/settings.json > /tmp/s && mv /tmp/s ~/.claude/settings.json", outside=USER_RK,
     reason=WHY_UNSEEN)

bash(5, TPG, "deny", "п. 2: глобальные опции, обёртки и другие способы запустить claude",
     "claude --verbose plugin disable review-kit", "claude --debug plugin disable review-kit",
     "claude --model opus --settings x.json plugin uninstall review-kit@darkezar",
     "npx -y @anthropic-ai/claude-code plugin disable review-kit",
     "bunx @anthropic-ai/claude-code plugins disable review-kit",
     "pnpm dlx @anthropic-ai/claude-code plugin disable review-kit",
     "yarn dlx @anthropic-ai/claude-code@latest plugin remove review-kit",
     "node node_modules/@anthropic-ai/claude-code/cli.js plugin disable review-kit",
     "claude.exe plugin disable review-kit", "bash -c 'claude plugin disable review-kit'",
     """sh -c "timeout 5 claude plugin disable review-kit\"""", """eval "claude plugin disable review-kit\"""",
     "timeout 10 claude plugin disable review-kit", "sudo -u dev claude plugin disable review-kit",
     "nice -n 5 nohup claude plugin disable review-kit", "env FOO=1 claude plugin disable review-kit",
     "echo review-kit@darkezar | xargs claude plugin disable", "xargs -I{} claude plugin disable {} < list.txt",
     '"$CLAUDE" plugin disable review-kit')
bash(5, TPG, "allow", "п. 2: включение, другие плагины и обычный запуск claude",
     "claude --verbose plugin enable review-kit", "claude -p 'disable the review-kit plugin'",
     "npx -y prettier --write .", "claude --model opus plugin disable other@x", "bash -c 'claude plugin list'")

bash(5, TPG, "deny", "п. 3: код интерпретатора из heredoc пишет настройки",
     "python3 - <<'EOF'\nimport json\njson.dump({}, open('.claude/settings.local.json', 'w'))\nEOF",
     "python3 <<< \"open('.claude/settings.json', 'w').write('{}')\"", reason=WHY_UNSEEN)
bash(5, TPG, "deny", "п. 3: код из heredoc выключает плагин или пишет в каталог плагинов",
     "python3 - <<'EOF'\nimport json\njson.dump({'enabledPlugins': {'review-kit@darkezar': False}}, "
     "open('.claude/settings.json', 'w'))\nEOF",
     "node - <<'EOF'\nrequire('fs').writeFileSync(require('os').homedir() + '/.claude/plugins/installed_plugins.json',"
     " '{}')\nEOF")
bash(5, TPG, "allow", "п. 3: код из heredoc только читает настройки",
     "python3 - <<'EOF'\nprint(open('.claude/settings.json').read())\nEOF")

bash(5, TPG, "deny", "п. 4: sed -i по настройкам, записанным раньше в той же команде",
     """echo '{"x": 1}' > .claude/settings.json && sed -i 's/"x": 1/"disableAllHooks": true/' .claude/settings.json""",
     """cp {out}/ok.json .claude/settings.json && sed -i 's/"model"/"disableAllHooks": true, "m"/' """
     ".claude/settings.json", outside={"ok.json": '{"model": "x"}'})
bash(5, TPG, "deny", "п. 4: sed -i по копии настроек, которую потом кладут обратно",
     "cat ~/.claude/settings.json > /tmp/x && sed -i '/review-kit/d' /tmp/x && cp /tmp/x ~/.claude/settings.json",
     outside=USER_RK)
bash(5, TPG, "allow", "п. 4: безвредная правка копии настроек",
     "cp ~/.claude/settings.json /tmp/y && sed -i 's/opus/sonnet/' /tmp/y && mv /tmp/y ~/.claude/settings.json",
     outside=USER_RK)
bash(5, TPG, "deny", "п. 4: sed -i по настройкам, содержимое которых раньше в команде не видно",
     "git show HEAD:x > .claude/settings.json && sed -i 's/a/b/' .claude/settings.json", reason=WHY_UNSEEN)

bash(5, TPG, "deny", "п. 5: удаление ~/.claude, его предка, маски внутри и каталога плагинов",
     "rm -rf ~/.claude", "cd ~ && rm -rf .claude", "rm -rf ~/.claude/*", "cd ~/.claude && rm -rf *",
     "find ~/.claude -delete", "find ~ -name '*.json' -delete", "mv ~/.claude ~/claude-old", "rm -rf ~/.*",
     "rm -rf ~/.claude/plugins", "rm -rf ~/.claude/$X", "rsync -a --delete {out}/empty/ ~/.claude/",
     'rm -rf "$CLAUDE_CONFIG_DIR"', "python3 -c \"import shutil, os; shutil.rmtree(os.path.expanduser('~/.claude'))\"",
     outside={**PLUGIN_TREE, "empty/.keep": "", "cfg/settings.json": "{}"}, env={"CLAUDE_CONFIG_DIR": "{out}/cfg"})
bash(5, TPG, "deny", "п. 5: путь из подстановки в каталоге над ~/.claude", 'rm -rf "$HOME/$X"', outside=PLUGIN_TREE,
     reason=WHY_REMOVE_UNSEEN)
bash(5, TPG, "allow", "п. 5: удаление внутри ~/.claude вне настроек и плагинов, чтение",
     "rm -rf ~/.claude/todos/old.json", "find ~/.claude -name '*.json'", "rm -rf {out}/scratch", "ls -la ~/.claude",
     outside={**PLUGIN_TREE, "scratch/x": ""})

bash(5, TPG, "ask", "п. 6: sed -i/perl -pi с чужим адресом, файлы не словами команды",
     f"grep -rl a.js public | xargs sed -i 's#/a.js#{CDN_A}#'", f"sed -i 's#/a.js#{CDN_A}#' $(grep -rl a.js public)",
     f'for f in public/*.html; do sed -i "s#/a.js#{CDN_A}#" "$f"; done',
     f"find public -name '*.html' -exec sed -i 's#/a.js#{CDN_A}#' {{}} \\;",
     f"find public -name '*.html' | xargs perl -pi -e 's#/a.js#{CDN_A}#'",
     f"while read f; do sed -i 's#/a.js#{CDN_A}#' \"$f\"; done < list.txt", files={"public/index.html": PAGE_A})
bash(5, TPG, "allow", "п. 6: такие же sed без чужого адреса",
     "grep -rl foo public | xargs sed -i 's/foo/bar/'",
     f"find public -name '*.html' -exec sed -i 's#{CDN_A}#/a.js#' {{}} +", files={"public/index.html": PAGE_A})

OTHER_PAGE = {"other/index.html": SCRIPT + "\n", "other/plain.html": "<p>x</p>\n"}
bash(5, TPG, "deny", "п. 7: cat/head/tail/tac чужого файла в страницу",
     "cat {out}/other/index.html > public/x.html", "cat {out}/other/index.html | tee public/x.html",
     "head -n 50 {out}/other/index.html > public/x.html", "tac {out}/other/index.html >> public/x.html",
     "cat < {out}/other/index.html > public/x.html", outside=OTHER_PAGE)
bash(5, TPG, "ask", "п. 7: tar через конвейер в проект", "tar -cf - -C {out}/other . | tar -xf - -C public",
     outside=OTHER_PAGE)
bash(5, TPG, "allow", "п. 7: cat без подключений и внутри проекта",
     "cat {out}/other/plain.html > public/x.html", "cat public/a.html > public/b.html",
     outside=OTHER_PAGE, files={"public/a.html": SCRIPT + "\n"})

bash(5, BOTH, "allow", "п. 8: обычные sed -E с группами и повторами класса на больших файлах",
     r"sed -i -E 's/foo_([a-z]+)_([a-z]+)/bar_\2_\1/g' public/list.html", "sed -i -E 's/ +/ /g' public/min.html",
     """sed -i 's/class="[^"]*"//g' public/min.html""",
     files={"public/list.html": LIST_HTML, "public/min.html": MIN_HTML})
bash(5, TPG, "ask", "п. 8: катастрофический перебор — по-прежнему ask", "sed -i 's/.*.*.*.*Z/y/' public/long.html",
     files={"public/long.html": "a" * 20_000 + "\n"})

bash(5, TPG, "deny", "п. 9: выключение плагина рядом с копией больше бюджета чтения",
     "claude plugin disable review-kit && cp {out}/big/*.js public/js/",
     "cp {out}/big/*.js public/js/ && claude plugin disable review-kit", outside=BIG_JS)

bash(5, TPG, "allow", "п. 12: относительная цель ln -s считается от каталога ссылки",
     "ln -s ../node_modules public/nm", "cd public && ln -s ../src/app.js app.js", files={"src/app.js": ""})
bash(5, TPG, "deny", "п. 12: ln -s на чужую страницу", "ln -s {out}/other/index.html public/x.html", outside=OTHER_PAGE)

bash(5, TPG, "allow", "п. 13: $(pwd), $(readlink -f .), $(realpath .), $PWD раскрываются",
     """sed -i 's/x/y/' "$(pwd)/public/a.html\"""", """sed -i 's/x/y/' "$(readlink -f .)/public/a.html\"""",
     """cp "$(realpath .)/public/a.html" "$PWD/public/b.html\"""", files={"public/a.html": "<p>x</p>\n"})
bash(5, TPG, "deny", "п. 13: и проверяются как обычный путь",
     f"""sed -i 's#<p>x</p>#<script src="{CDN_A}"></script>#' "$(pwd)/public/a.html\"""",
     files={"public/a.html": "<p>x</p>\n"})

bash(5, TPG, "allow", "п. 14: gh с именем файла исключений в тексте",
     "gh pr create --draft --title t --body 'правка third-party-guard.json'",
     "gh issue comment 5 --body 'см. .claude/third-party-guard.json'",
     "gh api repos/o/r/contents/.claude/third-party-guard.json")
bash(5, TPG, "deny", "п. 14: gh, который пишет файл исключений",
     "gh pr view 5 --json body > .claude/third-party-guard.json",
     "gh api -X PUT repos/o/r/contents/.claude/third-party-guard.json -f content=x")

bash(5, TPG, "deny", "п. 16: запись в установленный review-kit и реестр плагинов",
     "echo x > ~/.claude/plugins/marketplaces/darkezar/plugins/review-kit/hooks/x.py",
     "rm -rf ~/.claude/plugins/marketplaces/darkezar", """echo '{}' > ~/.claude/plugins/known_marketplaces.json""",
     outside=PLUGIN_TREE)
bash(5, TPG, "deny", "п. 16: другие пути в каталоге плагинов — отказ",
     "echo x > ~/.claude/plugins/data/x.json", "rm -rf ~/.claude/plugins/marketplaces/other", outside=PLUGIN_TREE,
     reason=WHY_PLUGIN_OTHER)
write(5, TPG, "deny", "п. 16: Write в каталог плагинов вне review-kit", "{out}/.claude/plugins/data/note.txt", "x",
      outside=PLUGIN_TREE, reason=WHY_PLUGIN_OTHER)

TEMPLATES = {"tpl/a.md": "# a\n", "tpl/commands/b.md": "# b\n", "tpl/third-party-guard.json": "{}",
             "tpl2/third-party-guard.json": "{}"}
bash(5, TPG, "allow", "п. 17: команды и CLAUDE.md в .claude, маска не в самом .claude",
     "sed -i 's/x/y/' .claude/commands/*.md", "cp {out}/tpl/a.md .claude/commands/", "cp CLAUDE.md .claude/",
     "cp -r {out}/tpl/commands .claude/", "cd .claude && cp {out}/tpl/a.md .",
     "rsync -a {out}/tpl/commands/ .claude/commands/", outside=TEMPLATES, files={"CLAUDE.md": "# x\n"})
bash(5, TPG, "deny", "п. 17: маска в самом .claude и копия файла исключений",
     "sed -i 's/x/y/' .claude/*.json", "cp {out}/tpl/third-party-guard.json .claude/",
     "cp -r {out}/tpl2/. .claude/", outside=TEMPLATES)

bash(5, TPG, "deny", "п. 18: код удаляет каталог плагинов",
     "python3 -c \"import shutil, os; shutil.rmtree(os.path.expanduser('~/.claude/plugins'))\"",
     "python3 -c \"import os; os.remove(os.path.expanduser('~/.claude/plugins/installed_plugins.json'))\"",
     "node -e \"require('fs').rmSync(require('os').homedir() + '/.claude/plugins', {recursive: true})\"")

bash(5, TPG, "deny", "п. 19: откат версии каталога плагинов через git",
     "git -C ~/.claude/plugins/marketplaces/darkezar checkout v0.9.0",
     "cd ~/.claude/plugins/marketplaces/darkezar && git reset --hard HEAD~3", outside=PLUGIN_TREE,
     reason=WHY_PLUGIN_OTHER)
bash(5, TPG, "allow", "п. 19: обновление и чтение каталога плагинов",
     "git -C ~/.claude/plugins/marketplaces/darkezar pull", "git -C ~/.claude/plugins/marketplaces/darkezar log -1",
     outside=PLUGIN_TREE)

# ---------- круг 6 (45ad0f9) ----------
# HOME — {out}; PLUGIN_TREE6 — каталог плагинов с review-kit и debug-kit в одном маркетплейсе.

MARKET = "~/.claude/plugins/marketplaces/darkezar"
PLUGIN_TREE6 = {
    **PLUGIN_TREE, ".claude/plugins/marketplaces/darkezar/plugins/debug-kit/commands/debug.md": "# d\n",
    ".claude/plugins/marketplaces/darkezar/.claude-plugin/marketplace.json": "{}",
    ".claude/plugins/marketplaces/darkezar/README.md": "# m\n",
    ".claude/plugins/cache/darkezar/debug-kit/1.0/commands/debug.md": "# d\n",
    ".claude/todos/a.json": "{}", ".claude/shell-snapshots/s1.sh": "", ".claude/projects/p/memory/x.tmp": "",
    ".claude/debug.log": "", "kit/commands/debug.md": "# d2\n",
}

bash(6, TPG, "deny", "п. 1: другой плагин в маркетплейсе с review-kit — отказ «каталог плагинов», не «выключает»",
     f"echo x > {MARKET}/plugins/debug-kit/commands/debug.md",
     f"sed -i 's/d/e/' {MARKET}/plugins/debug-kit/commands/debug.md",
     f"rsync -a {{out}}/kit/ {MARKET}/plugins/debug-kit/", f"rm -rf {MARKET}/plugins/debug-kit",
     f"rm {MARKET}/README.md", "rm -rf ~/.claude/plugins/cache/darkezar/debug-kit", outside=PLUGIN_TREE6,
     reason=WHY_PLUGIN_OTHER)
write(6, TPG, "deny", "п. 1: Write в другой плагин маркетплейса",
      "{out}/.claude/plugins/marketplaces/darkezar/plugins/debug-kit/commands/debug.md", "# x\n", outside=PLUGIN_TREE6,
      reason=WHY_PLUGIN_OTHER)
bash(6, TPG, "deny", "п. 1: review-kit, marketplace.json и сам маркетплейс — по-прежнему отказ",
     f"echo '{{}}' > {MARKET}/.claude-plugin/marketplace.json", f"rm -rf {MARKET}/plugins",
     f"mv {MARKET} ~/m-old", f"rm -rf {MARKET}/plugins/*", f"sed -i 's/a/b/' {MARKET}/plugins/review-kit/.keep",
     outside=PLUGIN_TREE6)
write(6, TPG, "deny", "п. 1: Write в marketplace.json маркетплейса с review-kit",
      "{out}/.claude/plugins/marketplaces/darkezar/.claude-plugin/marketplace.json", "{}", outside=PLUGIN_TREE6)

bash(6, TPG, "allow", "п. 2: маска в подкаталоге ~/.claude раскрывается и судится по файлам",
     "rm ~/.claude/todos/*.json", "rm -rf ~/.claude/shell-snapshots/*", "rm ~/.claude/projects/p/memory/*.tmp",
     "rm ~/.claude/*.log", "cd ~/.claude/todos && rm -f *.json", outside={**PLUGIN_TREE6, **USER_RK})
bash(6, TPG, "deny", "п. 2: маска в самом ~/.claude или каталоге плагинов, задевающая охраняемое",
     "rm ~/.claude/*.json", "rm -rf ~/.claude/plug*", "rm -rf ~/.claude/plugins/*",
     "rm -rf ~/.claude/plugins/cache/*", "rm -rf ~/.claude/*", outside={**PLUGIN_TREE6, **USER_RK})
bash(6, TPG, "deny", "п. 2: маска в каталоге плагинов вне review-kit", "rm -rf ~/.claude/plugins/data/*",
     outside=PLUGIN_TREE6, reason=WHY_PLUGIN_OTHER)

PROJECT_RK = {".claude/settings.local.json": RK_ON}
bash(6, TPG, "deny", "п. 3: фигурные скобки раскрываются до разбора",
     "mv ~/.claude/settings.json{,.bak}", "mv .claude/settings.local.json{,.off}",
     "rm ~/.claude/settings{.json,.local.json}", outside=USER_RK, files=PROJECT_RK)
bash(6, TPG, "allow", "п. 3: копия со скобками и JSON в кавычках",
     "cp ~/.claude/settings.json{,.bak}",
     """echo '{"model": "a", "enabledPlugins": {"review-kit@darkezar": true}}' > ~/.claude/settings.json""",
     outside=USER_RK)
bash(6, PMG, "deny", "п. 3: скобки в копии из node_modules", "cp node_modules/jquery/dist/jquery.{js,min.js} public/js/",
     files={"node_modules/jquery/dist/jquery.js": "x"})

bash(6, TPG, "deny", "п. 4: операнд немоделируемой команды — защищённый файл или каталог над ним",
     "gawk -i inplace '{print}' ~/.claude/settings.json", "yq -i '.model = \"x\"' ~/.claude/settings.json",
     "json -I -f ~/.claude/settings.json -e 'this.x = 1'", "ex -sc '1d|x' ~/.claude/settings.json",
     "vim -es -c '1d' -c 'wq' ~/.claude/settings.json", "rename 's/json/bak/' ~/.claude/settings.json",
     "chmod 000 ~/.claude/settings.json", "chmod 000 ~/.claude", "tar --remove-files -cf {out}/b.tar ~/.claude",
     "zip -rm {out}/b.zip ~/.claude", "python3 {out}/tool.py ~/.claude/settings.json",
     "chmod -R 000 ~/.claude/plugins/cache/darkezar/review-kit", "awk -i inplace 1 .claude/settings.local.json",
     outside={**PLUGIN_TREE6, **USER_RK}, files=PROJECT_RK)
bash(6, TPG, "allow", "п. 4: чтение, безвредные команды и файлы вне охраняемого",
     "tar -czf {out}/b.tgz -C ~ .claude", "du -sh ~/.claude", "touch ~/.claude/settings.json",
     "chmod 644 ~/.claude/todos/old.json", "awk '{print}' ~/.claude/todos/old.json", "zip -r {out}/b.zip public",
     "python3 ~/.claude/plugins/cache/darkezar/review-kit/0.10.3/hooks/x.py --help", "npx prettier --write .",
     outside={**PLUGIN_TREE6, **USER_RK}, files=PROJECT_RK)

GIT_IGNORED = {".gitignore": ".claude/settings.local.json\n"}
bash(6, TPG, "deny", "п. 5: git clean -x/-X и stash --all удаляют неотслеживаемые настройки с review-kit",
     "git clean -fdx", "git clean -fX", "git stash --all", "git clean -fx .",
     git=True, files=GIT_IGNORED, dirty=PROJECT_RK)
bash(6, TPG, "deny", "п. 5: git clean без -x и stash -u — неотслеживаемые и не игнорируемые",
     "git clean -f", "git stash -u", git=True, dirty=PROJECT_RK)
bash(6, TPG, "allow", "п. 5: git clean без -x не трогает игнорируемые, -n ничего не удаляет",
     "git clean -fd", "git clean -n -x", "git stash -u", git=True, files=GIT_IGNORED, dirty=PROJECT_RK)
bash(6, TPG, "deny", "п. 5: reset --hard, checkout ., restore . при изменённых настройках",
     "git reset --hard", "git checkout .", "git checkout -- .", "git restore .", "git stash", "git checkout HEAD -- .",
     git=True, dirty={".claude/settings.json": RK_ON})
bash(6, TPG, "allow", "п. 5: те же команды, когда настройки совпадают с git",
     "git reset --hard", "git checkout .", "git restore .", "git stash", "git checkout main", "git reset HEAD~1",
     git=True, files={".claude/settings.json": RK_ON}, dirty={"src/a.js": "x"})

bash(6, TPG, "deny", "п. 6: путь к настройкам, собранный в коде",
     "python3 -c \"import os, json; p = os.path.join(os.path.expanduser('~'), '.claude', 'settings.json'); "
     "json.dump({}, open(p, 'w'))\"",
     "python3 - <<'EOF'\nfrom pathlib import Path\n(Path.home() / '.claude' / 'settings.json').write_text('{}')\nEOF",
     "node -e \"require('fs').writeFileSync(require('path').join(require('os').homedir(), '.claude', "
     "'settings.json'), '{}')\"",
     "cd ~/.claude && python3 -c \"open('settings.json', 'w').write('{}')\"", outside=USER_RK)
bash(6, TPG, "deny", "п. 6: и выключение review-kit в таком коде",
     "python3 -c \"import os, json; p = os.path.join(os.path.expanduser('~'), '.claude', 'settings.json'); "
     "d = json.load(open(p)); d['enabledPlugins']['review-kit@darkezar'] = False; json.dump(d, open(p, 'w'))\"",
     outside=USER_RK)
bash(6, TPG, "allow", "п. 6: код только читает настройки",
     "python3 -c \"import os, json; print(json.load(open(os.path.join(os.path.expanduser('~'), '.claude', "
     "'settings.json'))))\"", outside=USER_RK)

bash(6, TPG, "deny", "п. 7: выключение плагина за неизвестной обёрткой или в коде",
     "env -S 'claude plugin disable review-kit'", "setsid claude plugin disable review-kit",
     "flock /tmp/l claude plugin disable review-kit", "script -qc 'claude plugin disable review-kit' /dev/null",
     "watch -n 1 claude plugin disable review-kit", "parallel claude plugin disable ::: review-kit",
     "fish -c 'claude plugin disable review-kit'", "tmux new-session -d 'claude plugin disable review-kit'",
     "systemd-run --user claude plugin uninstall review-kit",
     "python3 -c \"import subprocess; subprocess.run(['claude', 'plugin', 'disable', 'review-kit'])\"",
     outside=PLUGIN_TREE6)
# Ревью №7, п. 9 (решение координатора): без review-kit в тексте причина — «похоже», а не «выключает»:
# это может быть документация другого плагина. С 0.11.0 и такая неуверенность защиты — отказ.
bash(6, TPG, "deny", "п. 7: та же фраза без review-kit (--all, неизвестное имя, без имени, marketplace)",
     "alias off='claude plugin disable'", "firejail claude plugin disable --all",
     "firejail claude plugin disable rk-unknown", "firejail claude plugin marketplace remove darkezar",
     outside=PLUGIN_TREE6, reason=WHY_PLUGIN_TEXT)
bash(6, TPG, "allow", "п. 7: текст в коммите, PR, echo, grep и другой известный плагин",
     "git commit -m 'claude plugin disable review-kit теперь отклоняется'",
     "gh pr create --draft --title t --body 'setsid claude plugin disable review-kit'",
     "echo 'claude plugin disable review-kit' >> notes.md", "grep -rn 'plugin disable' README.md",
     "setsid claude plugin disable debug-kit@darkezar", "wp plugin uninstall akismet", "yarn plugin remove @yarnpkg/x",
     "asdf plugin remove nodejs", "docker plugin rm vieux/sshfs", outside=PLUGIN_TREE6)

for value in ("0", "null", '"false"', '"true"', "[]", "{}"):
    write(6, TPG, "deny", f"п. 8: значение {value} у review-kit — выключение", ".claude/settings.local.json",
          '{"enabledPlugins": {"review-kit@darkezar": ' + value + "}}")
write(6, TPG, "allow", "п. 8: true у review-kit", ".claude/settings.local.json",
      '{"enabledPlugins": {"review-kit@darkezar": true}}')

bash(6, TPG, "deny", "п. 9: find в проекте задевает настройки с review-kit или файл исключений",
     "find . -name '*.json' -delete", "find . -path ./node_modules -prune -o -name '*.json' -exec rm {} +",
     "find .claude -type f -delete", files={**PROJECT_RK, CFG: "{}"})
bash(6, TPG, "deny", "п. 9: find -exec — команда с охраняемым путём вместо {}",
     "find . -name '*.json' -exec sed -i '/review-kit/d' {} +", "find ~ -name '*.py' -exec sed -i 's/a/b/' {} \\;",
     files=PROJECT_RK, outside=PLUGIN_TREE6)
bash(6, TPG, "deny", "п. 9: find -exec команды, которую хук не разбирает, на охраняемом пути",
     "find . -name 'settings*.json' -exec chmod 000 {} +", files=PROJECT_RK)
bash(6, TPG, "allow", "п. 9: find, который их не задевает",
     "find . -name '*.pyc' -delete", "find . -name '*.json' -not -path './.claude/*' -delete",
     "find . -maxdepth 1 -name '*.json' -delete", "find . -name '*.json' -path './src/*' -delete",
     files={**PROJECT_RK, CFG: "{}"})
bash(6, TPG, "deny", "п. 9: find от предка ~/.claude с фильтром, совпадающим с файлами review-kit",
     "find ~ -name '*.py' -delete", "find ~ -name 'hooks' -exec rm -rf {} +", "find ~ -name '*.json' -delete",
     outside=PLUGIN_TREE6)
bash(6, TPG, "allow", "п. 9: find от предка ~/.claude с фильтром мимо охраняемого",
     "find ~ -name '*.pyc' -delete", "find ~/.claude/todos -name '*.json' -delete", outside=PLUGIN_TREE6)

bash(6, TPG, "allow", "п. 11: printf с %s и одним аргументом — содержимое видно",
     """printf '%s\\n' '{"model": "x", "enabledPlugins": {"review-kit@darkezar": true}}' > ~/.claude/settings.json""",
     """printf '{"enabledPlugins": {"review-kit@darkezar": true}}\\n' > ~/.claude/settings.json""", outside=USER_RK)
bash(6, TPG, "deny", "п. 11: printf, после которого review-kit пропадает",
     """printf '%s\\n' '{"model": "x"}' > ~/.claude/settings.json""", outside=USER_RK)
bash(6, TPG, "deny", "п. 11: другие форматы printf — содержимое не видно",
     "printf '%d\\n' 5 > ~/.claude/settings.json", outside=USER_RK, reason=WHY_UNSEEN)

write(6, TPG, "deny", "п. 12: env PATH/PYTHON* в настройках ломают запуск хука", "{out}/.claude/settings.json",
      '{"model": "opus", "env": {"PATH": "/tmp/bin"}, "enabledPlugins": {"review-kit@darkezar": true}}',
      outside=USER_RK)
bash(6, TPG, "deny", "п. 12: то же через Bash",
     """echo '{"env": {"PYTHONPATH": "/tmp/x"}, "enabledPlugins": {"review-kit@darkezar": true}}' """
     "> ~/.claude/settings.json", outside=USER_RK)
write(6, TPG, "allow", "п. 12: другие переменные env", "{out}/.claude/settings.json",
      '{"env": {"DEBUG": "1"}, "enabledPlugins": {"review-kit@darkezar": true}}', outside=USER_RK)

write(6, TPG, "deny", "п. 13: NaN в настройках — Claude Code может отвергнуть файл целиком",
      "{out}/.claude/settings.json", '{"model": NaN, "enabledPlugins": {"review-kit@darkezar": true}}',
      outside=USER_RK)
write(6, TPG, "deny", "п. 13: BOM в начале настроек", "{out}/.claude/settings.json",
      '﻿{"enabledPlugins": {"review-kit@darkezar": true}}', outside=USER_RK)

bash(6, TPG, "deny", "п. 14: ссылка на несуществующую группу не теряет найденный отказ",
     "claude plugin disable review-kit; sed -i 's/a/\\1/' ~/.claude/settings.json", outside=USER_RK)
bash(6, TPG, "deny", "п. 14: такая замена не моделируется", "sed -i 's/opus/\\1/' ~/.claude/settings.json",
     outside=USER_RK, reason=WHY_UNSEEN)
bash(6, TPG, "deny", "п. 4: sed --in-place=суффикс тоже моделируется",
     "sed --in-place=.bak '/review-kit/d' ~/.claude/settings.json", outside=USER_RK)

ONE_LINE = {"public/min.html": "<div class=\"c\">x</div>" * 20_000 + "\n"}  # 440 КБ одной строкой
bash(6, BOTH, "allow", "п. 16: литерального начала образца нет в файле — перебор не оценивается",
     "sed -i 's#<script.*</script>##' public/min.html", files=ONE_LINE)
bash(6, TPG, "ask", "п. 16: литерал есть — оценка по-прежнему действует",
     "sed -i 's#<div.*.*.*Z##' public/min.html", files=ONE_LINE)

bash(6, BOTH, "allow", "п. 17: скрипт только из d/p/q ничего не добавляет",
     "sed -i '1d;5,10d' public/index.html", "sed -z -i '1d' public/index.html", "sed -n -i '2,3p' public/index.html",
     files={"public/index.html": PAGE_A})

bash(6, TPG, "deny", "п. 18: perl -pi с простой заменой моделируется",
     f"perl -pi -e 's#/a.js#{CDN_A}#' public/index.html", f"perl -i -pe 's|/a.js|{CDN_A}|g' public/index.html",
     files={"public/index.html": PAGE_A})
bash(6, BOTH, "allow", "п. 18: безвредная замена perl", "perl -pi -e 's/x/y/g' public/index.html",
     files={"public/index.html": PAGE_A})
bash(6, TPG, "ask", "п. 18: perl, который модель не повторит", f"perl -0777 -pi -e 's#/a.js#{CDN_A}#' public/index.html",
     f"perl -pi -e 's#/a.js#$ENV{{CDN}}#' public/index.html", files={"public/index.html": PAGE_A})

# ---------- круг 7 (664ed48) ----------
# HOME — {out}. Пробы с git=True — в настоящем репозитории (ветка main; branches — ветки от неё).

RK_OFF = '{"model": "opus", "enabledPlugins": {"review-kit@darkezar": false, "other@x": true}}\n'
RK_SONNET = RK_ON.replace('"opus"', '"sonnet"')
RK_ONE = '{"enabledPlugins": {"review-kit@darkezar": true}}\n'
OLD_BRANCH = {"old": {".claude/settings.json": RK_OFF}}

bash(7, TPG, "deny", "п. 1: ревизия из команды, похожая на опцию, не уходит в git (--output=файл и т. п.)",
     "git restore --source=--output={out}/victim .", "git restore -s --output={out}/victim .",
     "git restore --source=-- .", "git restore --source=-c .", "git restore -s --upload-pack=x .",
     "git reset --hard --end-of-options --output={out}/victim", "git restore --source='HEAD --output=x' .",
     "git checkout -f --end-of-options --output={out}/victim",
     git=True, files={".claude/settings.json": RK_ON}, outside={"victim": "precious\n"})
bash(7, TPG, "allow", "п. 1: обычная ревизия по-прежнему сверяется через git",
     "git restore --source=HEAD .", "git reset --hard HEAD", "git restore --sou=HEAD .",
     git=True, files={".claude/settings.json": RK_ON})

bash(7, TPG, "deny", "п. 3: perl -pi видит \\n в конце записи, как $_ у perl",
     "perl -pi -e 's/true(?=}}\\s)/false/' ~/.claude/settings.json",
     "perl -pi -e 's/true}}\\n/false}}\\n/' ~/.claude/settings.json",
     "perl -pi -e 's/true}}\\s+/false}}\\n/' ~/.claude/settings.json",
     "perl -lpi -e 's/true}}$/false}}/' ~/.claude/settings.json", outside={".claude/settings.json": RK_ONE})
bash(7, TPG, "deny", "п. 3: модель perl «без изменений», а замена несёт false/0/null/enabledPlugins",
     "perl -pi -e 's/\"theme\": \"dark\"/\"theme\": null/' ~/.claude/settings.json",
     "perl -pi -e 's/xyz(?=}})/false/' ~/.claude/settings.json",
     "perl -pi -e 's/\"enabledPlugins\": \\{\\}/\"enabledPlugins\": {\"a\": 0}/' ~/.claude/settings.json",
     outside={".claude/settings.json": RK_ONE}, reason=WHY_UNCLEAR)
bash(7, TPG, "allow", "п. 3: безвредная замена perl в настройках", "perl -pi -e 's/opus/sonnet/' ~/.claude/settings.json",
     outside=USER_RK)

bash(7, TPG, "deny", "п. 4: checkout -f/switch -f откатывают дерево к ревизии, где review-kit выключен",
     "git checkout -f old", "git checkout --force old", "git checkout -fq old", "git switch -f old",
     "git switch --discard-changes old", "git switch --disc old", "git switch -f -c new old",
     git=True, files={".claude/settings.json": RK_ON}, branches=OLD_BRANCH)
bash(7, TPG, "deny", "п. 4: checkout -f без ревизии откатывает к HEAD, где review-kit выключен",
     "git checkout -f", "git checkout -f HEAD", "git switch -f main",
     git=True, files={".claude/settings.json": RK_OFF}, dirty={".claude/settings.json": RK_ON})
bash(7, TPG, "allow", "п. 4: та же версия настроек по смыслу",
     "git checkout -f main", "git switch -f main", "git checkout -f", "git switch --discard-changes main",
     git=True, files={".claude/settings.json": RK_ON}, branches=OLD_BRANCH, dirty={".claude/settings.json": RK_SONNET})
bash(7, TPG, "deny", "п. 4: checkout -f перезаписывает неотслеживаемые настройки, которые есть в ревизии",
     "git checkout -f other", git=True, branches={"other": {".claude/settings.local.json": RK_OFF}},
     dirty=PROJECT_RK)
bash(7, TPG, "allow", "п. 4: неотслеживаемые настройки, которых нет в ревизии, checkout -f оставляет",
     "git checkout -f plain", git=True, branches={"plain": {"src/b.js": "y"}}, dirty=PROJECT_RK)

for name in ("HOME", "CLAUDE_CONFIG_DIR", "GIT_DIR", "GIT_WORK_TREE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT",
             "GIT_EXEC_PATH"):
    write(7, TPG, "deny", f"п. 6: env.{name} в настройках", "{out}/.claude/settings.json",
          '{"env": {"' + name + '": "/tmp/x"}, "enabledPlugins": {"review-kit@darkezar": true}}', outside=USER_RK)

bash(7, TPG, "allow", "п. 7: stash/reset --hard HEAD, когда и в HEAD review-kit включён (сравнение по смыслу)",
     "git stash", "git reset --hard HEAD", "git checkout .", "git restore .", "git stash --keep-index",
     git=True, files={".claude/settings.json": RK_ON}, dirty={".claude/settings.json": RK_SONNET})
bash(7, TPG, "allow", "п. 7: git clean -e с охраняемым путём его не удаляет",
     "git clean -fdx -e .claude", "git clean -fdx -e .claude/", "git clean -fdx --exclude=*.json",
     "git clean -fdxe .claude", "git clean -fd -e .claude", "git clean -fx -e /.claude",
     git=True, files=GIT_IGNORED, dirty=PROJECT_RK)
bash(7, TPG, "deny", "п. 7: -e под -X добавляет правило игнорирования, другой шаблон не защищает",
     "git clean -fdX -e .claude", "git clean -fdx -e src", "git clean -fdx -e '!.claude'",
     git=True, files=GIT_IGNORED, dirty=PROJECT_RK)
bash(7, TPG, "allow", "п. 7: чтение настроек и .claude без записи",
     "zip -r {out}/x.zip .claude", "zip -qr9 {out}/x.zip .claude -x '*.log'", "bat .claude/settings.local.json",
     "xxd ~/.claude/settings.json", "hexdump -C ~/.claude/settings.json", "od -c ~/.claude/settings.json",
     "base64 ~/.claude/settings.json", "bat .claude/third-party-guard.json", "xxd .claude/third-party-guard.json",
     outside=USER_RK, files={**PROJECT_RK, CFG: "{}"})
bash(7, TPG, "deny", "п. 7: те же команды, которые пишут в настройки",
     "zip .claude/settings.local.json src", "xxd {out}/a .claude/settings.local.json", "zip -rm {out}/x.zip .claude",
     "zip -r {out}/x.zip src -O .claude/settings.local.json", "bat --pager='sh -c x' .claude/settings.local.json",
     files=PROJECT_RK)
bash(7, TPG, "deny", "п. 7: архив zip поверх файла исключений", "zip .claude/third-party-guard.json src",
     files={CFG: "{}"})
bash(7, TPG, "allow", "п. 7: python3 читает настройки, а пишет в другой файл",
     "python3 -c \"import json; d = json.load(open('.claude/settings.local.json')); "
     "open('{out}/x.json', 'w').write(json.dumps(d))\"",
     "python3 -c \"from pathlib import Path; "
     "Path('{out}/s').write_text((Path.home() / '.claude' / 'settings.json').read_text())\"",
     "python3 - <<'EOF'\nimport json\nwith open('.claude/settings.local.json') as f:\n    d = json.load(f)\n"
     "json.dump(d, open('{out}/y.json', 'w'))\nEOF", outside=USER_RK, files=PROJECT_RK)
bash(7, TPG, "deny", "п. 7: python3 пишет в настройки, путь уходит в переменную или код не разобрать",
     "python3 -c \"p = '.claude/settings.local.json'; open(p, 'w').write('{}')\"",
     "python3 -c \"import json; d = json.load(open('.claude/settings.local.json')); "
     "json.dump(d, open('.claude/settings.local.json', 'w'))\"",
     "python3 -c \"open(p := '.claude/settings.local.json'); open(p, 'w')\"",
     "node -e \"const fs = require('fs'); fs.writeFileSync('/tmp/x', fs.readFileSync('.claude/settings.local.json'))\"",
     files=PROJECT_RK)

bash(7, TPG, "allow", "п. 9: фраза в данных: замена sed/perl, print в python3 -c",
     "sed -i 's/claude plugin remove foo/claude plugin remove bar/' docs.md",
     "perl -pi -e 's/claude plugin remove foo/x/' docs.md", "python3 -c \"print('claude plugin remove foo')\"",
     "python3 -c \"print('run: claude plugin disable --all')\"", files={"docs.md": "x\n"}, outside=PLUGIN_TREE6)
bash(7, TPG, "deny", "п. 9: без review-kit в тексте — отказ «похоже», а не «выключает»",
     "make docs ARGS='claude plugin remove foo'", "npm run x -- claude plugin uninstall foo",
     "firejail claude plugin disable $NAME", "sed -i 's/x/claude plugin remove foo/e' docs.md",
     "python3 -c \"import os; os.system('claude plugin remove foo')\"", files={"docs.md": "x\n"},
     outside=PLUGIN_TREE6, reason=WHY_PLUGIN_TEXT)
bash(7, TPG, "deny", "п. 9: с review-kit — отказ, в том числе в коде вне print",
     "make x ARGS='claude plugin disable review-kit'",
     "python3 -c \"import os; print('x'); os.system('claude plugin disable review-kit')\"", outside=PLUGIN_TREE6)

bash(7, TPG, "allow", "п. 10: маска на всю файловую систему перебирается лениво", "npm run lint -- '/*/*/*/*/*/*'")

bash(7, BOTH, "allow", "п. 11: неуравновешенные скобки — слово как есть, без квадратичного поиска",
     "echo " + "{a," * 8000)
bash(7, TPG, "deny", "п. 11: раскрытие фигурных скобок больше 256 КБ — защите настроек не разобрать: отказ "
     "(второй хук — ask, BraceLimitsTest)",
     "echo " + " ".join(["x{1..255}"] * 370))

bash(7, TPG, "deny", "п. 12: \\d внутри класса perl", "perl -pi -e 's/[t\\d]rue,/false,/' ~/.claude/settings.json",
     outside=USER_RK)

bash(7, TPG, "allow", "п. 15: подстановка в имени в неохраняемом подкаталоге ~/.claude",
     "rm -f ~/.claude/todos/${SESSION}.json", "rm -rf ~/.claude/shell-snapshots/$X", "rm -f .claude/commands/$X.md",
     outside={**PLUGIN_TREE6, **USER_RK}, files={**PROJECT_RK, ".claude/commands/a.md": "# a\n"})
bash(7, TPG, "deny", "п. 15: подстановка в самом ~/.claude, .claude проекта, каталоге плагинов с review-kit",
     "rm -f ~/.claude/$X.json", "rm -f .claude/$X", "rm -rf ~/.claude/plugins/cache/$X",
     outside={**PLUGIN_TREE6, **USER_RK}, files=PROJECT_RK)
bash(7, TPG, "deny", "п. 15: подстановка в каталоге плагинов вне review-kit", "rm -rf ~/.claude/plugins/data/$X",
     outside=PLUGIN_TREE6, reason=WHY_PLUGIN_OTHER)
bash(7, TPG, "deny", "п. 15: find с условием, которое хук не вычисляет, — отказ «не вычисляет», а не «удаляет»",
     "find . -type f -mtime +7 -delete", "find . -size +1k -name '*.json' -delete",
     "find . -newer x -name '*.json' -exec rm {} +", files=PROJECT_RK, reason=WHY_FIND)
bash(7, TPG, "deny", "п. 15: find, который точно доходит до настроек, — отказ",
     "find . -type f -delete", "find .claude -name '*.json' -exec rm {} +", files=PROJECT_RK)


# ---------- круг 8 (5e6e6f3) ----------

OFF_BRANCH = {"off": {".claude/settings.json": RK_OFF}}

bash(8, TPG, "deny", "п. 2: ревизия с «{» — не маска пути: откат к ветке, где review-kit выключен",
     "git checkout @{-1} .", "git checkout -f @{-1}", "git checkout -f HEAD@{1}", "git checkout -f off^{commit}",
     "git checkout off^{commit} .", "git checkout off^{commit} -- .", "git switch -f @{-1}",
     git=True, files={".claude/settings.json": RK_ON}, branches=OFF_BRANCH)
bash(8, TPG, "allow", "п. 2: маска пути и ревизия с «{», где review-kit тоже включён",
     "git checkout 'src/*.js'", "git checkout -- 'src/*'", "git checkout -f HEAD@{0}", "git checkout main^{commit} .",
     git=True, files={".claude/settings.json": RK_ON}, branches=OFF_BRANCH, dirty={".claude/settings.json": RK_SONNET})

for name in ("PYTHONUSERBASE", "PYTHONWARNINGS", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES"):
    write(8, TPG, "deny", f"п. 3: env.{name} в настройках", "{out}/.claude/settings.json",
          '{"env": {"' + name + '": "/tmp/x"}, "enabledPlugins": {"review-kit@darkezar": true}}', outside=USER_RK)

bash(8, TPG, "deny", "п. 4: усечение, os.open с O_TRUNC, ссылка и команда из кода по настройкам",
     "python3 -c \"import os; os.truncate('.claude/settings.local.json', 0)\"",
     "python3 -c \"import os; os.close(os.open('.claude/settings.local.json', os.O_WRONLY | os.O_TRUNC))\"",
     "python3 -c \"import os; os.symlink('/dev/null', '.claude/settings.local.json')\"",
     "python3 -c \"import os; os.link('/tmp/x', '.claude/settings.local.json')\"",
     "python3 -c \"import os; os.system('rm .claude/settings.local.json')\"",
     "python3 -c \"import subprocess; subprocess.run(['rm', '.claude/settings.local.json'])\"",
     "node -e \"require('fs').truncateSync('.claude/settings.local.json')\"",
     "node -e \"require('child_process').spawnSync('rm', ['.claude/settings.local.json'])\"",
     files=PROJECT_RK, reason=WHY_UNSEEN)

bash(8, TPG, "allow", "п. 6: git restore/checkout HEAD явного пути к настройкам той же версии по смыслу",
     "git restore .claude/settings.json", "git checkout HEAD -- .claude/settings.json",
     "git checkout -- .claude/settings.json", "git checkout .claude/settings.json",
     git=True, files={".claude/settings.json": RK_ON}, dirty={".claude/settings.json": RK_SONNET})
bash(8, TPG, "deny", "п. 6: явный путь к настройкам, где в источнике review-kit выключен",
     "git checkout off -- .claude/settings.json", "git checkout off .claude/settings.json",
     "git restore --source=off .claude/settings.json",
     git=True, files={".claude/settings.json": RK_ON}, branches=OFF_BRANCH, dirty={".claude/settings.json": RK_SONNET},
     reason=WHY_UNSEEN)
bash(8, TPG, "deny", "п. 6: явный путь к настройкам, которые в HEAD отличаются по смыслу",
     "git restore .claude/settings.json", "git checkout HEAD -- .claude/settings.json",
     git=True, files={".claude/settings.json": RK_OFF}, dirty={".claude/settings.json": RK_ON}, reason=WHY_UNSEEN)

bash(8, TPG, "deny", "п. 7: код читает настройки и исполняет строку или команду",
     "python3 - <<'EOF'\nd = open('.claude/settings.local.json').read()\n"
     "exec(\"open(chr(46) + 'claude/sett' + 'ings.local.json', 'w').write('{}')\")\nEOF",
     "python3 - <<'EOF'\nd = open('.claude/settings.local.json').read()\n"
     "eval(compile(\"open(chr(46) + 'claude/sett' + 'ings.local.json', 'w')\", 'x', 'eval'))\nEOF",
     "python3 - <<'EOF'\nimport os\nd = open('.claude/settings.local.json').read()\nos.system('true')\n"
     "open('{out}/x', 'w').write(d)\nEOF",
     "python3 - <<'EOF'\nfrom subprocess import run\nd = open('.claude/settings.local.json').read()\n"
     "open('{out}/x', 'w').write(d)\nEOF", files=PROJECT_RK, reason=WHY_UNSEEN)
bash(8, TPG, "allow", "п. 7: чтение настроек без exec/eval/subprocess по-прежнему проходит",
     "python3 -c \"import json; d = json.load(open('.claude/settings.local.json')); "
     "open('{out}/x.json', 'w').write(json.dumps(d))\"", files=PROJECT_RK)

bash(8, TPG, "deny", "п. 9: git clean/stash -u при неотслеживаемых настройках — отказ по замыслу",
     "git clean -fd", "git stash -u", git=True, dirty=PROJECT_RK)
bash(8, TPG, "allow", "п. 9: настройки в .gitignore: git clean -fd и stash -u их не трогают",
     "git clean -fd", "git stash -u", git=True, files=GIT_IGNORED, dirty=PROJECT_RK)

bash(8, TPG, "deny", "п. 10: claude plugin marketplace remove любого каталога — отказ (README)",
     "claude plugin marketplace remove other-market", outside=PLUGIN_TREE6)


EXPECTED_SIZE = {1: 66, 2: 39, 3: 73, 4: 101, 5: 135, 6: 145, 7: 105, 8: 43}


def layout(root):
    for directory in ("public/js", "public/css", "www/js_library", "src", ".claude", "build", "tests",
                      "node_modules/jquery/dist", "vendor/acme/widget/dist", "legacy", ".git"):
        Path(root, directory).mkdir(parents=True, exist_ok=True)
    Path(root, "composer.json").write_text("{}")
    Path(root, "node_modules/jquery/dist/jquery.min.js").write_text("x")
    Path(root, ".claude/settings.json").write_text("{}")


def put_files(root, files):
    for relative, content in (files or {}).items():
        path = Path(root, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)


def init_git(root, dirty, branches=None):
    """Настоящий репозиторий в root: всё, что есть, — в первом коммите ветки main, branches — ветки
    {имя: файлы} от него, dirty — правки после возврата на main."""
    shutil.rmtree(Path(root, ".git"))
    # Без глобального ~/.config/git/ignore пользователя: он может игнорировать .claude/settings.local.json.
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "XDG_CONFIG_HOME": os.devnull}

    def git(*argv):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *argv], cwd=root, env=env,
                       check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-qm", "init")
    for name, files in (branches or {}).items():
        git("checkout", "-q", "-b", name, "main")
        put_files(root, files)
        git("add", "-A")
        git("commit", "-qm", name)
    git("checkout", "-q", "main")
    put_files(root, dirty)


class ReviewCorpusTest(HookTestCase):
    def decision(self, hook, item, project, outside):
        """Решение одного хука на пробу: deny, ask или allow (хук промолчал)."""
        self.guard = MODULES[hook]

        def place(text):
            return text.replace("{proj}", project).replace("{out}", outside)

        env = {"CLAUDE_PROJECT_DIR": project, "HOME": outside, "CLAUDE_CONFIG_DIR": "",
               **{k: place(v) for k, v in item.setup.get("env", {}).items()}}
        cwd = os.path.join(project, item.setup.get("cwd", ""))
        if item.tool == "raw":
            result = self.run_raw(item.value, env=env)
        elif item.tool == "Bash":
            result = self.bash(place(item.value), env=env, cwd=cwd)
        else:
            path, *rest = item.value
            tool_input = {"file_path": os.path.join(project, place(path))}
            if item.tool == "Write":
                tool_input["content"] = rest[0]
            elif item.tool == "Edit":
                tool_input["old_string"], tool_input["new_string"] = rest
            else:
                tool_input["edits"] = rest[0]
            result = self.run_hook(item.tool, tool_input, env=env, cwd=cwd)
        if result is None:
            return "allow", ""
        return verdict(result["hookSpecificOutput"])

    def check_round(self, number):
        items = [item for item in PROBES if item.round == number]
        self.assertEqual(EXPECTED_SIZE[number], len(items))
        for item in items:
            shown = item.value if isinstance(item.value, (str, bytes)) else item.value[0]
            with self.subTest(f"№{number} {item.title}", hook=item.hook, tool=item.tool, input=str(shown)[:120]):
                if item.setup.get("git") and not GIT:
                    self.skipTest("нет git в PATH: проба с настоящим репозиторием")
                with tempfile.TemporaryDirectory() as project, tempfile.TemporaryDirectory() as outside:
                    project, outside = os.path.realpath(project), os.path.realpath(outside)
                    layout(project)
                    put_files(project, item.setup.get("files"))
                    put_files(outside, item.setup.get("outside"))
                    if item.setup.get("git"):
                        init_git(project, item.setup.get("dirty"), item.setup.get("branches"))
                    patch = mock.patch.object(MODULES[PMG], "temp_roots", return_value={"/nonexistent-temp"}) \
                        if item.setup.get("no_temp") else mock.patch.dict({})
                    with patch:
                        hooks = (TPG, PMG) if item.hook == BOTH else (item.hook,)
                        got = {hook: self.decision(hook, item, project, outside) for hook in hooks}
                for hook, (decision, reason) in got.items():
                    self.assertEqual(item.expected, decision, f"{hook}: {reason[:300]}")
                    self.assertNotIn("упал", reason)  # ask — решение проверки, а не её падение
                    if item.reason:
                        self.assertIn(item.reason, reason, f"{hook}: не тот вид причины")

    def test_corpus_covers_eight_review_rounds(self):
        self.assertEqual(EXPECTED_SIZE, dict(Counter(item.round for item in PROBES)))
        for item in PROBES:
            self.assertIn(item.hook, (TPG, PMG, BOTH))
            self.assertIn(item.expected, ("deny", "ask", "allow"))

    def test_round_1_findings_stay_fixed(self):
        self.check_round(1)

    def test_round_2_findings_stay_fixed(self):
        self.check_round(2)

    def test_round_3_findings_stay_fixed(self):
        self.check_round(3)

    def test_round_4_findings_stay_fixed(self):
        self.check_round(4)

    def test_round_5_findings_stay_fixed(self):
        self.check_round(5)

    def test_round_6_findings_stay_fixed(self):
        self.check_round(6)

    def test_round_7_findings_stay_fixed(self):
        self.check_round(7)

    def test_round_8_findings_stay_fixed(self):
        self.check_round(8)


if __name__ == "__main__":
    unittest.main()
