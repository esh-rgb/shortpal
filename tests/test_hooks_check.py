#!/usr/bin/env python3
"""install-claude-hooks.py --check: exit 0 only when every ShortPal hook points to this folder."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(HERE, "install-claude-hooks.py")


class HooksCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="shortpal-hooks-")
        self.settings = os.path.join(self.tmp, "settings.json")
        self.env = dict(os.environ, CLAUDE_SETTINGS=self.settings)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_installer(self, *args, installer=INSTALLER):
        return subprocess.run([sys.executable, installer] + list(args), capture_output=True, text=True, env=self.env)

    def test_check_fails_without_hooks(self):
        with open(self.settings, "w") as f:
            json.dump({"hooks": {}}, f)
        self.assertEqual(self.run_installer("--check").returncode, 1)

    def test_check_passes_after_apply(self):
        self.assertEqual(self.run_installer("--apply").returncode, 0)
        self.assertEqual(self.run_installer("--check").returncode, 0)

    def test_check_fails_when_hooks_point_to_another_folder(self):
        moved = os.path.join(self.tmp, "old-shortpal")
        os.mkdir(moved)
        other = shutil.copy(INSTALLER, moved)
        self.assertEqual(self.run_installer("--apply", installer=other).returncode, 0)
        self.assertEqual(self.run_installer("--check", installer=other).returncode, 0)
        self.assertEqual(self.run_installer("--check").returncode, 1)


if __name__ == "__main__":
    unittest.main()
