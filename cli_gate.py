#!/usr/bin/env python3
"""RepoTrust Deterministic AST Risk Gate."""
import argparse
import ast
import datetime
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROHIBITED_MODULES = {"subprocess", "ctypes", "pty", "telnetlib"}
PROHIBITED_CALLS = {"eval", "exec", "compile", "__import__"}
DANGEROUS_OS_ATTRS = {
    "system", "popen", "spawnl", "spawnle", "spawnlp",
    "spawnv", "spawnve", "execl", "execve",
}
REFLECTION_ATTRS = {"__subclasses__", "__globals__", "__builtins__", "__code__"}
RULE_SEVERITY = {
    "HIGH_RISK_IMPORT": "high",
    "DYNAMIC_CODE_EXEC": "high",
    "OS_SHELL_SINK": "high",
    "REFLECTION_GADGET": "medium",
}


class DeterministicASTGate(ast.NodeVisitor):
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.findings: List[Tuple[int, int, str, str]] = []

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            root_mod = alias.name.split(".")[0]
            if root_mod in PROHIBITED_MODULES:
                self.findings.append(
                    (node.lineno, node.col_offset, "HIGH_RISK_IMPORT", f"Direct import of '{root_mod}'")
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module:
            root_mod = node.module.split(".")[0]
            if root_mod in PROHIBITED_MODULES:
                self.findings.append(
                    (node.lineno, node.col_offset, "HIGH_RISK_IMPORT", f"From-import of '{root_mod}'")
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in PROHIBITED_CALLS:
            self.findings.append(
                (node.lineno, node.col_offset, "DYNAMIC_CODE_EXEC", f"Call to '{node.func.id}()'")
            )
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.func.attr in DANGEROUS_OS_ATTRS:
                    self.findings.append(
                        (node.lineno, node.col_offset, "OS_SHELL_SINK", f"Call to 'os.{node.func.attr}()'")
                    )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        if node.attr in REFLECTION_ATTRS:
            self.findings.append(
                (node.lineno, node.col_offset, "REFLECTION_GADGET", f"Access to '{node.attr}'")
            )
        self.generic_visit(node)


def scan_file(path: Path) -> List[Tuple[int, int, str, str]]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    gate = DeterministicASTGate(str(path))
    gate.visit(tree)
    return gate.findings


def _normalize_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _in_hunk(line: int, ranges: List[List[int]]) -> bool:
    for pair in ranges:
        if len(pair) == 2 and pair[0] <= line <= pair[1]:
            return True
    return False


def _load_diff_context(diff_path: Optional[str]) -> Dict[str, Any]:
    if not diff_path:
        return {"provided": False, "changed_paths": [], "hunk_ranges": {}}
    raw = json.loads(Path(diff_path).read_text(encoding="utf-8"))
    changed_paths = [str(p) for p in raw.get("changed_paths", [])]
    hunk_ranges = raw.get("hunk_ranges", {})
    return {
        "provided": True,
        "changed_paths": changed_paths,
        "hunk_ranges": hunk_ranges if isinstance(hunk_ranges, dict) else {},
    }


# === REPOTRUST_V1_1_HOOKS ===
import datetime as _dt
import os as _os

PROTECTED_POLICY_PATHS = {
    ".repotrust/allowlist.yaml",
    ".repotrust/allowlist.yml",
    ".github/workflows/repotrust-escalation.yml",
}

def _parse_simple_allowlist(path: Path) -> Tuple[List[Dict[str, Any]], List[str]]:
    errors: List[str] = []
    entries: List[Dict[str, Any]] = []
    if not path.exists():
        return entries, errors
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        raw_entries = data.get("entries") or []
    except Exception:
        # Minimal deterministic parser fallback (no external PyYAML required)
        raw_entries = []
        current: Optional[Dict[str, Any]] = None
        in_paths = False
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line in ("version: 1", "policy:"):
                continue
            if line.startswith("- id:"):
                if current:
                    raw_entries.append(current)
                current = {"id": line.split(":", 1)[1].strip().strip('"\''), "paths": []}
                in_paths = False
            elif current is not None:
                if line.startswith("rule:"):
                    current["rule"] = line.split(":", 1)[1].strip().strip('"\'')
                elif line.startswith("module:"):
                    current["module"] = line.split(":", 1)[1].strip().strip('"\'')
                elif line.startswith("expires_at:"):
                    current["expires_at"] = line.split(":", 1)[1].strip().strip('"\'')
                elif line.startswith("paths:"):
                    in_paths = True
                elif in_paths and line.startswith("- "):
                    current["paths"].append(line[2:].strip().strip('"\''))
                elif line.startswith(("owner:", "reason:")):
                    in_paths = False
        if current:
            raw_entries.append(current)

    today = _dt.date.today()
    for entry in raw_entries:
        eid = str(entry.get("id", "")).strip()
        rule = str(entry.get("rule", "")).strip()
        module = str(entry.get("module", "")).strip()
        expires = str(entry.get("expires_at", "")).strip()
        paths = [str(p).strip() for p in (entry.get("paths") or [])]
        if not eid or not rule or not expires or not paths:
            errors.append(f"invalid_entry:{eid or 'unnamed'}")
            continue
        if any("*" in p or p in (".", "/", "**") for p in paths) or module in ("", "*"):
            errors.append(f"wildcard_denied:{eid}")
            continue
        try:
            exp_date = _dt.date.fromisoformat(expires)
        except ValueError:
            errors.append(f"bad_expiry:{eid}")
            continue
        if exp_date < today:
            errors.append(f"expired_entry:{eid}")
            continue
        entries.append({"id": eid, "rule": rule, "module": module, "paths": paths, "expires_at": expires})
    return entries, errors

def _normalize_rel_diff_path(raw: str) -> str:
    s = raw.strip().replace(chr(92), "/")
    while s.startswith("./") or s.startswith("/"):
        s = s[2:] if s.startswith("./") else s[1:]
    return s

def _load_diff_paths(diff_file: Optional[str], diff_context: Dict[str, Any]) -> List[str]:
    paths = list(diff_context.get("changed_paths") or [])
    if diff_file:
        p = Path(diff_file)
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                norm = _normalize_rel_diff_path(line)
                if norm:
                    paths.append(norm)
    seen: List[str] = []
    for item in paths:
        norm = _normalize_rel_diff_path(item)
        if norm and norm not in seen:
            seen.append(norm)
    return seen

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="RepoTrust Deterministic AST Risk Gate.")
    parser.add_argument("targets", nargs="*", help="Files or directories to scan.")
    parser.add_argument("--repo-root", default=".", help="Repository root for relative paths.")
    parser.add_argument("--report-json", help="Write JSON coverage ledger to path.")
    parser.add_argument(
        "--fail-on-skip",
        action="store_true",
        help="Exit with code 2 if any candidate file is skipped or errors.",
    )
    parser.add_argument("--allowlist", default=".repotrust/allowlist.yaml", help="Scoped allowlist YAML path.")
    parser.add_argument("--diff-file", help="Newline-delimited changed file paths for policy-diff check.")
    parser.add_argument("--head-sha", default="", help="Current commit SHA for approval binding.")
    parser.add_argument("--approved-policy-sha", default="", help="Commit SHA approved for protected policy edits.")
    parser.add_argument(
        "--diff-context",
        help="Optional JSON file containing changed_paths and hunk_ranges for PR triage.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root)
    diff_context = _load_diff_context(args.diff_context)
    changed_set = set(diff_context["changed_paths"])
    hunk_map = diff_context["hunk_ranges"]

    raw_targets = [Path(p) for p in args.targets] if args.targets else list(repo_root.rglob("*.py"))

    candidates = 0
    analyzed = 0
    skipped: List[Dict[str, str]] = []
    errors: List[Dict[str, Any]] = []
    findings_out: List[Dict[str, Any]] = []

    for target in raw_targets:
        candidates += 1
        rel_path = _normalize_path(target, repo_root)

        if not target.exists() or not target.is_file():
            skipped.append({"path": rel_path, "reason": "not_a_file"})
            continue
        if target.name in {"cli_gate.py", "action_runner.py"} or "tests" in target.parts:
            skipped.append({"path": rel_path, "reason": "excluded_path"})
            continue
        if target.suffix != ".py":
            skipped.append({"path": rel_path, "reason": "non_python"})
            continue

        try:
            file_findings = scan_file(target)
        except (SyntaxError, UnicodeDecodeError, OSError) as exc:
            stage = "syntax_error" if isinstance(exc, SyntaxError) else "read_error"
            lineno = getattr(exc, "lineno", None)
            msg = f"{type(exc).__name__} at line {lineno}: {exc}" if lineno else str(exc)
            errors.append({"path": rel_path, "stage": stage, "message": msg})
            print(f"[{stage.upper()}] {target}:{lineno or 0} -> {msg}")
            continue

        analyzed += 1
        ranges = hunk_map.get(rel_path) or hunk_map.get(target.as_posix()) or []
        for lineno, col, rule, detail in file_findings:
            in_hunk = _in_hunk(lineno, ranges) if (diff_context["provided"] and ranges) else (
                rel_path in changed_set if diff_context["provided"] else False
            )
            severity = RULE_SEVERITY.get(rule, "medium")
            findings_out.append({
                "file": rel_path,
                "line": lineno,
                "col": col,
                "rule": rule,
                "severity": severity,
                "in_diff_hunk": in_hunk,
            })
            print(f"[VETO] {target}:{lineno} [{rule}] {detail}")

    skipped_count = len(skipped)
    error_count = len(errors)
    coverage_ratio = round(analyzed / candidates, 4) if candidates > 0 else 1.0

    escalation_reasons: List[str] = []
    if coverage_ratio < 1.0 and candidates > 0:
        escalation_reasons.append("partial_coverage")
    if error_count > 0:
        escalation_reasons.append("parse_errors")
    if any(f["severity"] == "high" for f in findings_out):
        escalation_reasons.append("high_risk_sink")

    has_findings = len(findings_out) > 0
    has_coverage_failure = args.fail_on_skip and (skipped_count > 0 or error_count > 0)

    if has_findings:
        exit_code = 1
        status = "fail"
    elif has_coverage_failure:
        exit_code = 2
        status = "escalate"
    else:
        exit_code = 0
        status = "pass"

    ledger = {
        "schema_version": "1.0",
        "tool": "repotrust-cli-gate",
        "license": "Apache-2.0",
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repo_root": repo_root.as_posix(),
        "status": status,
        "exit_code": exit_code,
        "fail_on_skip": args.fail_on_skip,
        "coverage": {
            "candidates": candidates,
            "analyzed": analyzed,
            "skipped_count": skipped_count,
            "error_count": error_count,
            "coverage_ratio": coverage_ratio,
            "skipped": skipped,
            "errors": errors,
        },
        "diff_context": diff_context,
        "findings": findings_out,
        "escalation": {
            "recommended": len(escalation_reasons) > 0,
            "reasons": escalation_reasons,
        },
    }

    diff_paths = _load_diff_paths(args.diff_file, diff_context)
    policy_edits = sorted(p for p in diff_paths if p in PROTECTED_POLICY_PATHS)
    policy_mutation_detected = len(policy_edits) > 0
    allowlist_entries, allowlist_errors = _parse_simple_allowlist(Path(args.allowlist))

    head_sha = (args.head_sha or _os.environ.get("GITHUB_SHA", "")).strip()
    approved_sha = (args.approved_policy_sha or _os.environ.get("REPOTRUST_APPROVED_POLICY_SHA", "")).strip()
    policy_approved = bool(policy_mutation_detected and head_sha and approved_sha and head_sha == approved_sha)

    filtered_findings = []
    unapproved_subprocess = []
    allowlisted_subprocess = []
    for f in findings_out:
        fpath = f.get("file", "")
        matched_entry = None
        if f.get("rule") == "HIGH_RISK_IMPORT":
            for ent in allowlist_entries:
                if ent["rule"] == "HIGH_RISK_IMPORT" and ent["module"] == "subprocess" and fpath in ent["paths"]:
                    matched_entry = ent
                    break
        if matched_entry is not None:
            allowlisted_subprocess.append({**f, "allowlist_id": matched_entry["id"]})
        else:
            filtered_findings.append(f)
            if f.get("rule") == "HIGH_RISK_IMPORT":
                unapproved_subprocess.append(f)

    findings_out = filtered_findings
    policy_violation = policy_mutation_detected and (not policy_approved or len(allowlist_errors) > 0)
    has_findings = len(findings_out) > 0
    has_coverage_failure = args.fail_on_skip and (skipped_count > 0 or error_count > 0)

    if policy_violation:
        exit_code = 1
        status = "fail"
        escalation_reasons.append("unapproved_policy_mutation")
    elif has_findings:
        exit_code = 1
        status = "fail"
        if any(f.get("rule") == "HIGH_RISK_IMPORT" for f in findings_out):
            escalation_reasons.append("raw_subprocess_veto")
    elif has_coverage_failure:
        exit_code = 2
        status = "escalate"
    else:
        exit_code = 0
        status = "pass"

    escalation_reasons = list(dict.fromkeys(escalation_reasons))
    ledger["status"] = status
    ledger["exit_code"] = exit_code
    ledger["findings"] = findings_out
    ledger["escalation"] = {
        "recommended": len(escalation_reasons) > 0 or len(unapproved_subprocess) > 0,
        "reasons": escalation_reasons,
    }
    ledger["policy_mutation_detected"] = policy_mutation_detected
    ledger["exceptions"] = {
        "head_sha": head_sha,
        "status": "approved" if (policy_mutation_detected and policy_approved and not allowlist_errors) else ("blocked" if policy_violation else "none"),
        "policy_edits": policy_edits,
        "allowlist_errors": allowlist_errors,
        "allowlisted_subprocess": allowlisted_subprocess,
        "unapproved_subprocess": unapproved_subprocess,
    }

    if args.report_json:
        report_path = Path(args.report_json)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")

    if policy_violation:
        print(f"RepoTrust Gate BLOCKED merge: unapproved protected policy/workflow edit ({policy_edits}).")
    elif has_findings:
        print(f"RepoTrust Gate BLOCKED merge: {len(findings_out)} deterministic AST hazard(s) detected.")
    elif has_coverage_failure:
        print(
            f"RepoTrust Gate ESCALATED: partial coverage "
            f"(analyzed={analyzed}, skipped={skipped_count}, errors={error_count})."
        )
    else:
        print("RepoTrust Gate PASSED: Zero deterministic AST execution hazards detected.")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
