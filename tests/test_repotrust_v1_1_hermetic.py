import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = REPO_ROOT / "cli_gate.py"


class RepoTrustV11HermeticTests(unittest.TestCase):
    def _run_gate(self, tmp: Path, targets, diff_paths, allowlist_text, head_sha="sha-head", approved_sha="", fail_on_skip=False):
        allow_path = tmp / "allowlist.yaml"
        allow_path.write_text(allowlist_text, encoding="utf-8")
        diff_path = tmp / "changed.txt"
        diff_path.write_text("\n".join(diff_paths) + ("\n" if diff_paths else ""), encoding="utf-8")
        ledger_path = tmp / "repotrust-ledger.json"

        cmd = [
            sys.executable,
            str(CLI),
            "--repo-root",
            str(tmp),
            "--allowlist",
            str(allow_path),
            "--diff-file",
            str(diff_path),
            "--head-sha",
            head_sha,
            "--approved-policy-sha",
            approved_sha,
            "--report-json",
            str(ledger_path),
        ]
        if fail_on_skip:
            cmd.append("--fail-on-skip")
        cmd.extend(str(t) for t in targets)

        proc = subprocess.run(cmd, capture_output=True, text=True)
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        return proc.returncode, ledger

    def test_unapproved_allowlist_edit_fails_closed_and_invalidates_stale_sha(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            safe_py = tmp / "pkg/safe.py"
            safe_py.parent.mkdir(parents=True)
            safe_py.write_text("VALUE = 1\n", encoding="utf-8")

            allow = (
                'version: 1\nentries:\n'
                '  - id: w1\n    rule: HIGH_RISK_IMPORT\n    module: subprocess\n'
                '    paths:\n      - "pkg/runner.py"\n    expires_at: "2028-12-31"\n'
            )
            rc, ledger = self._run_gate(
                tmp,
                targets=[safe_py],
                diff_paths=[".repotrust/allowlist.yaml"],
                allowlist_text=allow,
                head_sha="sha-new-force-push",
                approved_sha="sha-old-commit",
            )
            self.assertEqual(rc, 1)
            self.assertTrue(ledger["policy_mutation_detected"])
            self.assertEqual(ledger["exceptions"]["status"], "blocked")
            self.assertIn("unapproved_policy_mutation", ledger["escalation"]["reasons"])

    def test_raw_subprocess_outside_wrapper_vetoes_and_escalates(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bad_py = tmp / "pkg/bad.py"
            bad_py.parent.mkdir(parents=True)
            bad_py.write_text("import subprocess\nsubprocess.run(['echo', 'hi'])\n", encoding="utf-8")

            allow = (
                'version: 1\nentries:\n'
                '  - id: w1\n    rule: HIGH_RISK_IMPORT\n    module: subprocess\n'
                '    paths:\n      - "pkg/runner.py"\n    expires_at: "2028-12-31"\n'
            )
            rc, ledger = self._run_gate(tmp, targets=[bad_py], diff_paths=["pkg/bad.py"], allowlist_text=allow)
            self.assertEqual(rc, 1)
            self.assertEqual(ledger["status"], "fail")
            self.assertTrue(ledger["escalation"]["recommended"])
            self.assertEqual(len(ledger["exceptions"]["unapproved_subprocess"]), 1)

    def test_subprocess_inside_approved_wrapper_passes(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            wrapper_py = tmp / "pkg/runner.py"
            wrapper_py.parent.mkdir(parents=True)
            wrapper_py.write_text("import subprocess\n\ndef run_git():\n    return subprocess.CompletedProcess([], 0)\n", encoding="utf-8")

            allow = (
                'version: 1\nentries:\n'
                '  - id: w1\n    rule: HIGH_RISK_IMPORT\n    module: subprocess\n'
                '    paths:\n      - "pkg/runner.py"\n    expires_at: "2028-12-31"\n'
            )
            rc, ledger = self._run_gate(tmp, targets=[wrapper_py], diff_paths=["pkg/runner.py"], allowlist_text=allow)
            self.assertEqual(rc, 0)
            self.assertEqual(ledger["status"], "pass")
            self.assertEqual(len(ledger["exceptions"]["allowlisted_subprocess"]), 1)
            self.assertEqual(len(ledger["exceptions"]["unapproved_subprocess"]), 0)

    def test_skipped_files_with_fail_on_skip_exits_2(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            readme = tmp / "README.md"
            readme.write_text("# docs\n", encoding="utf-8")

            allow = 'version: 1\nentries: []\n'
            rc, ledger = self._run_gate(
                tmp,
                targets=[readme],
                diff_paths=["README.md"],
                allowlist_text=allow,
                fail_on_skip=True,
            )
            self.assertEqual(rc, 2)
            self.assertEqual(ledger["status"], "escalate")
            self.assertEqual(ledger["coverage"]["skipped_count"], 1)


if __name__ == "__main__":
    unittest.main()
