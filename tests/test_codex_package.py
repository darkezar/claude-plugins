"""Проверяет полноту и переносимость устанавливаемых пакетов Codex."""

import json
import re
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins/review-kit"
CONTEXT_PLUGIN = ROOT / "plugins/context-kit"
# Плагины каталога без пакета Codex. Новый плагин без него тест не пропустит.
# workflow-gate закрывает инструмент Workflow Claude Code, которого в Codex нет.
CLAUDE_ONLY = {"workflow-gate"}
# Навыки только для Claude Code: Claude отдаёт задачу Codex, самому Codex отдавать её некому.
CLAUDE_ONLY_SKILLS = {"codex-task"}


def catalog_plugins():
    marketplace = json.loads((ROOT / ".claude-plugin/marketplace.json").read_text())
    return {p["name"]: (ROOT / p["source"]).resolve() for p in marketplace["plugins"]}


def codex_plugins():
    return [path for name, path in sorted(catalog_plugins().items()) if name not in CLAUDE_ONLY]


def skill_name(path):
    name = re.search(r"^name: ([a-z0-9-]+)$", path.read_text(), re.MULTILINE)
    return name[1] if name else None


class CodexPackageTest(unittest.TestCase):
    def test_every_catalog_plugin_has_a_codex_package(self):
        catalog = catalog_plugins()
        self.assertLessEqual(CLAUDE_ONLY, set(catalog))
        marketplace = json.loads((ROOT / ".agents/plugins/marketplace.json").read_text())
        listed = {p["name"] for p in marketplace["plugins"]}
        self.assertEqual(set(catalog) - CLAUDE_ONLY, listed)
        for name, path in catalog.items():
            with self.subTest(plugin=name):
                has_package = (path / ".codex-plugin/plugin.json").is_file()
                self.assertEqual(name not in CLAUDE_ONLY, has_package)

    def test_every_claude_entrypoint_is_available_in_codex(self):
        # Независимый список исходных возможностей: новый Claude skill/command тоже
        # потребует адаптации. Регрессия, из-за которой установленный пакет не имел ship.
        for plugin in codex_plugins():
            expected = {p.parent.name for p in (plugin / "skills").glob("*/SKILL.md")}
            expected.update(p.stem for p in (plugin / "commands").glob("*.md"))
            expected -= CLAUDE_ONLY_SKILLS
            manifest = json.loads((plugin / ".codex-plugin/plugin.json").read_text())
            skills = (plugin / manifest["skills"]).resolve()
            self.assertTrue(skills.is_relative_to(plugin))
            actual = set()
            for path in skills.glob("*/SKILL.md"):
                with self.subTest(plugin=plugin.name, skill=path.parent.name):
                    name = skill_name(path)
                    self.assertIsNotNone(name)
                    self.assertEqual(path.parent.name, name)
                    self.assertNotIn(name, actual)
                    self.assertRegex(path.read_text(), r"(?m)^description: \S")
                    actual.add(name)
            with self.subTest(plugin=plugin.name):
                self.assertEqual(expected, actual)

    def test_claude_commands_are_not_migrated_into_duplicate_codex_skills(self):
        # Codex переводит короткую Claude-команду без $ARGUMENTS в навык source-command-<имя>
        # рядом с нашим навыком Codex: проверено на Codex 0.180 (tooling-kit, context-refresh).
        for plugin in codex_plugins():
            for path in (plugin / "commands").glob("*.md"):
                with self.subTest(command=str(path.relative_to(ROOT))):
                    self.assertIn("$ARGUMENTS", path.read_text())

    def test_context_kit_keeps_claude_entrypoints(self):
        for relative in (
            "commands/context-init.md",
            "commands/context-refresh.md",
            "skills/context-audit/SKILL.md",
        ):
            with self.subTest(entrypoint=relative):
                self.assertTrue((CONTEXT_PLUGIN / relative).is_file())

    def test_codex_resources_are_contained_and_resolve_inside_the_package(self):
        # Устанавливается только plugin directory, без checkout и абсолютных путей автора.
        for plugin in codex_plugins():
            self.check_resources(plugin)

    def check_resources(self, plugin):
        manifest = json.loads((plugin / ".codex-plugin/plugin.json").read_text())
        pending = list((plugin / manifest["skills"]).rglob("*.md"))
        visited = set()
        while pending:
            path = pending.pop().resolve()
            if path in visited:
                continue
            visited.add(path)
            for target in re.findall(r"\]\(([^)\s]+)\)", path.read_text()):
                url = urlsplit(target)
                if url.scheme or url.netloc or not url.path:
                    continue
                resource = (path.parent / unquote(url.path)).resolve()
                with self.subTest(
                    plugin=plugin.name, source=str(path.relative_to(plugin)), target=target
                ):
                    self.assertTrue(resource.is_relative_to(plugin))
                    self.assertTrue(resource.is_file(), str(resource))
                if resource.is_file() and resource.suffix == ".md":
                    pending.append(resource)

    def test_clients_share_one_release_and_marketplace_source(self):
        for plugin in codex_plugins():
            with self.subTest(plugin=plugin.name):
                codex = json.loads((plugin / ".codex-plugin/plugin.json").read_text())
                claude = json.loads((plugin / ".claude-plugin/plugin.json").read_text())
                self.assertEqual(claude["name"], codex["name"])
                self.assertEqual(claude["version"], codex["version"])
                marketplace = json.loads((ROOT / ".agents/plugins/marketplace.json").read_text())
                entry = next(p for p in marketplace["plugins"] if p["name"] == codex["name"])
                self.assertEqual(plugin, (ROOT / entry["source"]["path"]).resolve())

    def test_codex_skills_do_not_reference_the_claude_only_executor(self):
        # Справочник исполнителя Codex — только для Claude Code: навыки Codex его не подключают.
        for path in (PLUGIN / "codex-skills").rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8", errors="replace")
                with self.subTest(path=str(path.relative_to(ROOT))):
                    self.assertNotIn("REVIEW_KIT_EXECUTOR", text)
                    self.assertNotIn("codex-executor.md", text)


if __name__ == "__main__":
    unittest.main()
