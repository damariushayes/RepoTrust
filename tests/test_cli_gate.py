import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI_GATE = ROOT / "cli_gate.py"


class TestCliGate(unittest.TestCase):
    def setUp(self):
        self.assertTrue(CLI_GATE.exists() and CLI_GATE.stat().st_size > 0, "cli_gate.py is missing or empty")

    def run_gate(self, *args):
        return subprocess.run(
            [sys.executable, str(CLI_GATE), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )

    def test_safe_python_file_passes(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write("def add(a: int, b: int) -> int:\n    return a + b\n")
            target = Path(f.name)
        try:
            res = self.run_gate(str(target))
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout!r} stderr={res.stderr!r}")
            self.assertIn("PASSED", res.stdout)
        finally:
            target.unlink(missing_ok=True)

    def test_os_system_vetoed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write("import os\nos.system('echo pwned')\n")
            target = Path(f.name)
        try:
            res = self.run_gate(str(target))
            self.assertEqual(res.returncode, 1, f"stdout={res.stdout!r} stderr={res.stderr!r}")
            self.assertIn("OS_SHELL_SINK", res.stdout)
        finally:
            target.unlink(missing_ok=True)

    def test_eval_vetoed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write("x = eval('1 + 1')\n")
            target = Path(f.name)
        try:
            res = self.run_gate(str(target))
            self.assertEqual(res.returncode, 1, f"stdout={res.stdout!r} stderr={res.stderr!r}")
            self.assertIn("DYNAMIC_CODE_EXEC", res.stdout)
        finally:
            target.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
