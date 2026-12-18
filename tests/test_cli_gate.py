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



    def test_non_ascii_and_json_ledger(self):
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "café_mod.py"
            report_file = Path(tmp) / "ledger.json"
            py_file.write_text("# comment\nrésumé = 'ok'\nval = eval('1+1')\n", encoding="utf-8")
            res = self.run_gate(str(py_file), "--report-json", str(report_file))
            self.assertEqual(res.returncode, 1)
            data = __import__("json").loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(data["schema_version"], "1.0")
            self.assertEqual(data["coverage"]["analyzed"], 1)
            self.assertEqual(data["findings"][0]["rule"], "DYNAMIC_CODE_EXEC")

    def test_fail_on_skip_exit_code_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            txt_file = Path(tmp) / "notes.txt"
            report_file = Path(tmp) / "ledger.json"
            txt_file.write_text("hello\n", encoding="utf-8")
            res = self.run_gate(str(txt_file), "--fail-on-skip", "--report-json", str(report_file))
            self.assertEqual(res.returncode, 2)
            data = __import__("json").loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(data["coverage"]["skipped_count"], 1)
            self.assertTrue(data["escalation"]["recommended"])


if __name__ == "__main__":
    unittest.main()
