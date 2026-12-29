import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

INSTALLER = pathlib.Path(__file__).resolve().parents[1] / "install.sh"
GUARD = INSTALLER.with_name("slopsquat-guard.py")
BASH = shutil.which("bash")
OTHER_HOOK = {"type": "command", "command": "echo other"}


@unittest.skipUnless(BASH, "bash is not available")
class Installer(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = pathlib.Path(folder.name)
        self.settings = self.home / ".claude" / "settings.json"
        self.settings.parent.mkdir()
        self.tools = self.home / "tools"
        self.tools.mkdir()

    def add_tool(self, name, body):
        path = self.tools / name
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8", newline="\n")
        path.chmod(0o755)

    def python_tool(self):
        return f'exec "{pathlib.Path(sys.executable).as_posix()}" "$@"'

    def install(self, *args, piped=False):
        env = dict(os.environ, HOME=self.home.as_posix())
        env["PATH"] = str(self.tools) + os.pathsep + env["PATH"]
        return subprocess.run(
            [BASH, "-s", "--", *args] if piped else [BASH, INSTALLER.as_posix(), *args],
            input=INSTALLER.read_text(encoding="utf-8") if piped else "",
            env=env, cwd=self.home, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", timeout=60,
        )

    def write(self, data):
        self.settings.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

    def read(self):
        return json.loads(self.settings.read_text(encoding="utf-8"))

    def guard_entries(self):
        entries = self.read()["hooks"]["PreToolUse"]
        return [e for e in entries if any("slopsquat-guard.py" in h["command"] for h in e["hooks"])]

    def test_registers_once_for_both_shell_tools(self):
        self.add_tool("python3", self.python_tool())
        self.write({})
        for _ in range(2):
            result = self.install()
            self.assertEqual(result.returncode, 0, result.stdout)
        entries = self.guard_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["matcher"], "Bash|PowerShell")
        self.assertEqual(entries[0]["hooks"][0]["timeout"], 30)

    def test_keeps_non_ascii_settings(self):
        self.add_tool("python3", self.python_tool())
        self.write({"note": "שלום"})
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.read()["note"], "שלום")

    def test_uses_another_python_when_python3_does_not_run(self):
        self.add_tool("python3", "exit 49")
        self.add_tool("python", self.python_tool())
        self.write({})
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout)
        command = self.guard_entries()[0]["hooks"][0]["command"]
        self.assertTrue(command.startswith("python ~/"), command)

    def test_uninstall_keeps_other_hooks_in_the_same_entry(self):
        self.add_tool("python3", self.python_tool())
        ours = {"type": "command", "command": "python3 ~/.claude/hooks/slopsquat-guard.py"}
        self.write({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [ours, OTHER_HOOK]}]}})
        result = self.install("--uninstall")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.read()["hooks"]["PreToolUse"], [{"matcher": "Bash", "hooks": [OTHER_HOOK]}])

    def test_piped_install_downloads_the_script_and_ignores_the_current_folder(self):
        self.add_tool("python3", self.python_tool())
        self.add_tool("curl", f'cp "{GUARD.as_posix()}" "$4"')
        (self.home / GUARD.name).write_text("planted")
        self.write({})
        result = self.install(piped=True)
        self.assertEqual(result.returncode, 0, result.stdout)
        installed = self.settings.parent / "hooks" / GUARD.name
        self.assertEqual(installed.read_bytes(), GUARD.read_bytes())
        self.assertEqual(len(self.guard_entries()), 1)

    def test_failed_download_changes_nothing(self):
        self.add_tool("python3", self.python_tool())
        self.add_tool("curl", "exit 22")
        self.write({"model": "x"})
        result = self.install(piped=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Nothing was installed", result.stdout)
        self.assertEqual(self.read(), {"model": "x"})
        self.assertFalse((self.settings.parent / "hooks").exists())


if __name__ == "__main__":
    unittest.main()
