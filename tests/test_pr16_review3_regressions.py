"""Замечания ревью №3 PR #16 (круг 1 цикла --loop): обходы, которые правки кругов 1 и 2 оставили или открыли.

На d9d5481 защита настроек брала у cat - /dev/null < f содержимое /dev/null без stdin, снимала \\ с переводом строки
внутри кавычки после # (а bash кончает комментарий на переводе строки), считала тело heredoc без кавычек у метки
с \\ неизменным текстом, не видела индекса a[$1]=x и элемента [1 + '$(…)']=v, а time и ! перед { … } и case — начала
составной команды. package_manager_guard не передавал вывод составной команды и bash -c '…' дальше по конвейеру и
в файл, не считал «-» у cat входом и >& f — записью. Тысячи heredoc и вложенных блоков разбирались квадратично."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hook_testcase import load_hook  # noqa: E402
from test_descriptor_and_compound_redirect import RedirectCase  # noqa: E402

third_party = load_hook("third_party_guard")
package_manager = load_hook("package_manager_guard")

BASH = shutil.which("bash")
LOCAL = ".claude/settings.local.json"
VENDORED = "node_modules/jquery/dist/jquery.min.js"

# Защита настроек: harm.json выключает хуки, ok.json — пустые настройки.
SETTINGS_ATTACKS = (
    f"cat - /dev/null 0< harm.json > {LOCAL}",
    f"cat - /dev/null < harm.json > {LOCAL}",
    f"cat /dev/null - < harm.json > {LOCAL}",
    f"cat - /dev/null 0<<<'{{}}' < harm.json > {LOCAL}",
    f"cat harm.json | cat - /dev/null > {LOCAL}",
    f"echo ok # \" \\\ncp harm.json {LOCAL}",
    f"echo ok # \"\ncp harm.json {LOCAL}\necho x # \"",
    f"echo ok # '\ncp harm.json {LOCAL}\necho x # '",
    f"echo # \"\ncp harm.json {LOCAL}\necho x # \"; cd /tmp",
    f"cd .claude && bash -c 'echo # \"\ncp ../harm.json settings.local.json\necho x # \"'",
    f"printf '{{}}' # > harm.json\ncp harm.json {LOCAL}",
    f"cat 0<<EOF > {LOCAL}\n{{\"disableAll\\\nHooks\":true}}\nEOF",
    f"cat <<EOF > {LOCAL}\n{{\"disableAll\\\nHooks\":true}}\nEOF",
    "cd .claude; time { cd ..; cat harm.json; } > settings.local.json",
    "cd .claude; time -p { cd ..; cat harm.json; } > settings.local.json",
    "(cd .claude; time case x in x) cp ../harm.json settings.local.json;; esac)",
    "(cd .claude; time -p case x in x) cp ../harm.json settings.local.json;; esac)",
)
# Подстановка, которую bash выполняет из индекса (проба ниже); {} — команда внутри $(…).
FORMS = (
    "a=([0]=one [1 + '$({}; printf 2)']=two)",
    "set -- 'b[$({})]'\na[$1]=x",
    "set -- 'b[$({})]'\na[$1]+=x",
)
PAYLOADS = (f'cp harm.json {LOCAL}', "rm -rf ~/.claude/plugins/cache")
# package_manager_guard: копия из node_modules в страницы.
VENDORED_ATTACKS = (
    f"cat {VENDORED} | (cat) | tee public/js/x.js",
    f"cat {VENDORED} | {{ cat; }} | tee public/js/x.js",
    f"cat {VENDORED} | (cat - /dev/null > public/js/x.js)",
    f"cat {VENDORED} | cat - /dev/null > public/js/x.js",
    f"cat {VENDORED} | bash -c 'cat > public/js/x.js'",
    f"bash -c 'cat {VENDORED}' > public/js/x.js",
    f"case x in x) cat {VENDORED} >& public/js/x.js;; esac",
    f"case x in x) bash -c 'cat {VENDORED}' > public/js/x.js;; esac",
    f"cat {VENDORED} >& public/js/x.js",
)
# Обычные команды разработчика: проходят оба хука.
PASSING = (
    "ls 2>/dev/null", "make test 2>&1 | tail", "(cd src && ls) > files.txt", "{ echo a; echo b; } > out.txt",
    'for f in *.md; do echo "$f"; done > list.txt', "count=$(ls | wc -l); [[ $count -gt 10 ]]",
    'sha=$(git rev-parse HEAD); echo "${sha:0:7}"', "find src -name '*.py' -exec grep -l foo {} \\;",
    "cat <<'EOF' > notes.txt\nhello\nEOF", "echo '{}' | jq . > out.json", "time make test", "time { make; }",
    "time -p ls", "! grep -q x notes.md", "a[1]=x; a[i+1]+=y", "arr=([0]=one [1]=two)",
    "for i in 1 2; do a[$i]=$(date); done", "echo ok # don't\nls", "# install deps (dev)\nnpm ci > log.txt",
    "cat <<EOF > notes.txt\nhello \\\nworld\nEOF", "cat a.txt | (cat) | tee out.txt",
    "cat a.txt | cat - notes.md > out.txt", "printf x >& out.txt", "bash -c 'echo hi' > out.txt",
    "cat a.txt | bash -c 'wc -l' > out.txt", "cd src; time { ls; } > ../files.txt",
    f"cat - /dev/null < ok.json > {LOCAL}", f"cat ok.json | cat - > {LOCAL}", f"cat 0< ok.json > {LOCAL}",
)
# Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ): индекс с $ в присваивании элементу —
# арифметика, и тогда любой текст с $( в кавычках может попасть в индекс через переменную.
ACCEPTED = ("for i in 1 2; do a[$i]=x; done; echo 'use $(date)'",)
# Защита настроек: с комментарием, где есть кавычка, скобка или перенаправление, команда разбирается дважды, и
# heredoc в ней уже не единственный — его содержимое не видно (тот же ложный отказ принят).
SETTINGS_ACCEPTED = (f"# write empty settings (local)\ncat <<'EOF' > {LOCAL}\n{{}}\nEOF",)


def run_bash(script, cwd):
    """Настоящий bash во временном каталоге; stdout."""
    return subprocess.run([BASH, "-c", script], cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=10, env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": cwd}).stdout


@unittest.skipUnless(BASH, "нет bash в PATH")
class BashSemanticsTest(unittest.TestCase):
    """Пробы настоящие: так bash выполняет формы, которые хуки на d9d5481 понимали иначе."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        Path(self.tmp, "a").write_text("A\n")
        os.mkdir(os.path.join(self.tmp, "d"))

    def created(self, script, path="P"):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "d"))
            run_bash(script, tmp)
            return os.path.exists(os.path.join(tmp, path))

    def test_dash_operand_reads_stdin(self):
        self.assertEqual("A\n", run_bash("cat - /dev/null 0< a", self.tmp))
        self.assertEqual("A\n", run_bash("cat a | (cat - /dev/null > b); cat b", self.tmp))

    def test_comment_ends_at_newline(self):
        self.assertTrue(self.created("echo ok # \" \\\ntouch P"))
        self.assertTrue(self.created("echo ok # \"\ntouch P\necho x # \""))
        self.assertFalse(self.created("printf x # > P"))

    def test_unquoted_heredoc_joins_lines(self):
        self.assertEqual("AB\n", run_bash("cat <<EOF\nA\\\nB\nEOF", self.tmp))

    def test_bash_runs_substitution(self):
        for form in FORMS:
            with self.subTest(form=form):
                self.assertTrue(self.created(form.format("touch P")), "bash не выполнил подстановку")

    def test_time_opens_compound_command(self):
        self.assertTrue(self.created("cd d; time { cd ..; echo x; } > P", "d/P"))
        self.assertTrue(self.created("(cd d; time case x in x) touch P;; esac)", "d/P"))

    def test_group_output_goes_down_the_pipeline(self):
        self.assertEqual("A\n", run_bash("cat a | (cat) | cat", self.tmp))
        self.assertEqual("A\n", run_bash("cat a | bash -c 'cat > b'; cat b", self.tmp))

    def test_ampersand_redirect_to_file_writes(self):
        self.assertTrue(self.created("case x in x) echo x >& P;; esac"))


class Case(RedirectCase):
    def setUp(self):
        super().setUp()
        self.put("harm.json", '{"disableAllHooks": true}\n')
        self.put("ok.json", "{}\n")


class ThirdPartyGuardTest(Case):
    guard = third_party

    def test_settings_attacks_are_denied(self):
        self.assertAllDenied(SETTINGS_ATTACKS)

    def test_substitution_in_index_is_denied(self):
        for form in FORMS:
            for payload in PAYLOADS:
                with self.subTest(form=form, payload=payload):
                    decision = self.bash(form.format(payload), env=self.env())
                    self.assertDenied(decision)
                    self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED + SETTINGS_ACCEPTED)

    def test_thousands_of_heredocs_fit_the_budget(self):
        """10 000 heredoc по 160 символов и запись пустых настроек: тела склеиваются один раз, а не на каждую
        простую команду (на d9d5481 — отказ по бюджету 2,5 с)."""
        body = "x" * 160
        for reader in ("cat", "x"):
            command = "".join(f"{reader} <<A\n{body}\nA\n" for _ in range(10_000)) + f"printf '{{}}' > {LOCAL}"
            with self.subTest(reader=reader):
                started = time.monotonic()
                decision = self.bash(command, env=self.env())
                self.assertLess(time.monotonic() - started, 2.0)
                self.assertIsNone(decision)


class PackageManagerGuardTest(Case):
    guard = package_manager

    def test_vendored_copies_are_denied(self):
        self.assertAllDenied(VENDORED_ATTACKS)

    def test_substitution_in_index_is_denied(self):
        for form in FORMS:
            with self.subTest(form=form):
                decision = self.bash(form.format(f"cp {VENDORED} public/js/"), env=self.env())
                self.assertDenied(decision)
                self.assertIn("индексе массива", self.reason(decision))

    def test_ordinary_commands_pass(self):
        self.assertAllPass(PASSING)

    def test_accepted_false_refusals(self):
        """Ложный отказ принят решением владельца 30.12.2026 (не разобрал — отказ)."""
        self.assertAllDenied(ACCEPTED)

    def test_case_after_time_is_unparsed_case(self):
        """time [-p] перед case — тоже case: правило «case: хук не разбирает шаблоны» (ложный отказ принят
        решением владельца 30.12.2026, как и без time)."""
        for prefix in ("time", "time -p", "! time"):
            with self.subTest(prefix=prefix):
                decision = self.bash(f'{prefix} case "$1" in a) cp a.txt b.txt;; esac', env=self.env())
                self.assertDenied(decision)
                self.assertIn("case", self.reason(decision))

    def test_nested_blocks_are_linear(self):
        """Вывод вложенных блоков не копируется на каждом уровне: 12 800 уровней и 64 000 printf (на d9d5481 —
        около 3 с, рост квадратичный)."""
        depth = 12_800
        for opening, closing in (("{ ", "}; "), ("( ", ") ")):
            command = opening * depth + "printf x; " * (5 * depth) + closing * depth
            with self.subTest(opening=opening):
                started = time.monotonic()
                package_manager.BashScan(self.cwd).run(command)
                self.assertLess(time.monotonic() - started, 2.0)


if __name__ == "__main__":
    unittest.main()
