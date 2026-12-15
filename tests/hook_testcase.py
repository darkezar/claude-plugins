"""Общая основа тестов хуков review-kit: запуск main() на payload и проверка решения."""

import importlib.util
import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_ROOT = ROOT / "plugins/review-kit"
HOOKS_DIR = PLUGIN_ROOT / "hooks"
HOOKS_JSON = HOOKS_DIR / "hooks.json"


def load_hook(name):
    """Модуль хука из hooks/; каталог в sys.path — как при запуске python3 <путь>."""
    if str(HOOKS_DIR) not in sys.path:
        sys.path.insert(0, str(HOOKS_DIR))
    spec = importlib.util.spec_from_file_location(name, HOOKS_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def hook_commands():
    """Команды PreToolUse из hooks.json для Write|Edit|MultiEdit|Bash."""
    entries = json.loads(HOOKS_JSON.read_text())["hooks"]["PreToolUse"]
    return [h["command"] for entry in entries for h in entry["hooks"]
            if {"Write", "Edit", "MultiEdit", "Bash"} <= set(entry["matcher"].split("|"))]


def verdict(output):
    """(решение, причина) из hookSpecificOutput. ask хука — пометка без permissionDecision:
    окна подтверждения нет, причина уходит агенту в additionalContext. permissionDecision "ask"
    открыл бы окно — это ошибка хука."""
    if output.get("permissionDecision") == "ask":
        raise AssertionError("ask открывает окно подтверждения: " + str(output.get("permissionDecisionReason")))
    if "permissionDecision" in output:
        return output["permissionDecision"], output["permissionDecisionReason"]
    return "ask", output["additionalContext"]


class HookTestCase(unittest.TestCase):
    guard = None  # модуль проверяемого хука

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cwd = os.path.realpath(self.tmp.name)
        self.outside = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.outside.cleanup)

    def environment(self, env=None):
        environment = {"CLAUDE_PROJECT_DIR": self.cwd, "THIRD_PARTY_GUARD": "", "PACKAGE_MANAGER_GUARD": ""}
        environment.update(env or {})
        return environment

    def run_hook(self, tool_name, tool_input, env=None, cwd=None):
        payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input, "cwd": cwd or self.cwd})
        return self.run_raw(payload.encode(), env=env)

    def run_raw(self, data, env=None):
        """main() на сырых байтах stdin, как их отдаёт Claude Code."""
        out = io.StringIO()
        with mock.patch.dict(os.environ, self.environment(env), clear=False), \
                mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(data), encoding="utf-8")), redirect_stdout(out):
            self.guard.main()
        return json.loads(out.getvalue()) if out.getvalue().strip() else None

    def run_command(self, command, payload, env=None, timeout=10, raw=None):
        """Хук настоящей командой из hooks.json, как его запускает Claude Code.

        raw — байты stdin вместо JSON из payload (битый или не-UTF-8 вход).
        """
        argv = shlex.split(command.replace("${CLAUDE_PLUGIN_ROOT}", str(PLUGIN_ROOT)))
        data = raw if raw is not None else json.dumps(payload).encode()
        result = subprocess.run(argv, input=data, capture_output=True,
                                cwd=self.outside.name, timeout=timeout,
                                env={**os.environ, **self.environment(env)})
        self.assertEqual(0, result.returncode, result.stderr.decode(errors="replace"))
        stdout = result.stdout.decode("utf-8")
        return json.loads(stdout) if stdout.strip() else None

    def bash(self, command, **kwargs):
        return self.run_hook("Bash", {"command": command}, **kwargs)

    def write(self, relative, content, **kwargs):
        return self.run_hook("Write", {"file_path": os.path.join(self.cwd, relative), "content": content}, **kwargs)

    def edit(self, relative, old, new, replace_all=None, **kwargs):
        tool_input = {"file_path": os.path.join(self.cwd, relative), "old_string": old, "new_string": new}
        if replace_all is not None:
            tool_input["replace_all"] = replace_all
        return self.run_hook("Edit", tool_input, **kwargs)

    def multiedit(self, relative, edits, **kwargs):
        return self.run_hook("MultiEdit", {"file_path": os.path.join(self.cwd, relative), "edits": edits}, **kwargs)

    def put(self, relative, content=""):
        path = Path(self.cwd, relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return str(path)

    @staticmethod
    def reason(result):
        return verdict(result["hookSpecificOutput"])[1]

    def assertDecision(self, expected, result, message):
        self.assertIsNotNone(result, message)
        self.assertEqual(expected, verdict(result["hookSpecificOutput"])[0], self.reason(result))

    def assertDenied(self, result):
        self.assertDecision("deny", result, "хук пропустил действие, которое должен отклонить")

    def assertAsks(self, result):
        self.assertDecision("ask", result, "хук не пометил действие как непроверенное")
