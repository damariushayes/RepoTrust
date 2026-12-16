#!/usr/bin/env python3
"""RepoTrust Deterministic AST Risk Gate."""
import ast
import sys
from pathlib import Path
from typing import List, Tuple

PROHIBITED_MODULES = {"subprocess", "ctypes", "pty", "telnetlib"}
PROHIBITED_CALLS = {"eval", "exec", "compile", "__import__"}
DANGEROUS_OS_ATTRS = {
    "system", "popen", "spawnl", "spawnle", "spawnlp",
    "spawnv", "spawnve", "execl", "execve",
}
REFLECTION_ATTRS = {"__subclasses__", "__globals__", "__builtins__", "__code__"}


class DeterministicASTGate(ast.NodeVisitor):
    def __init__(self, filepath: str):
        self.filepath = filepath
        self.findings: List[Tuple[int, str, str]] = []

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            root_mod = alias.name.split(".")[0]
            if root_mod in PROHIBITED_MODULES:
                self.findings.append((node.lineno, "HIGH_RISK_IMPORT", f"Direct import of '{root_mod}'"))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.module:
            root_mod = node.module.split(".")[0]
            if root_mod in PROHIBITED_MODULES:
                self.findings.append((node.lineno, "HIGH_RISK_IMPORT", f"From-import of '{root_mod}'"))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in PROHIBITED_CALLS:
            self.findings.append((node.lineno, "DYNAMIC_CODE_EXEC", f"Call to '{node.func.id}()'"))
        elif isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                if node.func.attr in DANGEROUS_OS_ATTRS:
                    self.findings.append((node.lineno, "OS_SHELL_SINK", f"Call to 'os.{node.func.attr}()'"))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        if node.attr in REFLECTION_ATTRS:
            self.findings.append((node.lineno, "REFLECTION_GADGET", f"Access to '{node.attr}'"))
        self.generic_visit(node)


def scan_file(path: Path) -> List[Tuple[int, str, str]]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    gate = DeterministicASTGate(str(path))
    gate.visit(tree)
    return gate.findings


def main() -> int:
    targets = [Path(arg) for arg in sys.argv[1:]] or list(Path(".").rglob("*.py"))
    total_violations = 0

    for target in targets:
        if not target.is_file() or target.name in {"cli_gate.py", "action_runner.py"} or "tests" in target.parts or "tests" in target.parts:
            continue
        try:
            findings = scan_file(target)
        except SyntaxError as exc:
            print(f"[SYNTAX_ERROR] {target}:{exc.lineno} -> {exc.msg}")
            total_violations += 1
            continue

        for lineno, rule, detail in findings:
            print(f"[VETO] {target}:{lineno} [{rule}] {detail}")
            total_violations += 1

    if total_violations > 0:
        print(f"RepoTrust Gate BLOCKED merge: {total_violations} deterministic AST hazard(s) detected.")
        return 1

    print("RepoTrust Gate PASSED: Zero deterministic AST execution hazards detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
