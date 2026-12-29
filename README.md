# RepoTrust - Deterministic AST Risk Gate

Reduce PR review fatigue and block unsafe execution sinks before code merges into `main`.

Probabilistic LLMs cannot reliably audit probabilistic LLM output. RepoTrust combines a deterministic Python Abstract Syntax Tree (`ast.NodeVisitor`) gate (`cli_gate.py`) with a browser extension (`extension/`) for inline PR hunk profiling.

## Repository Structure
- `cli_gate.py`: Zero-dependency Python AST scanner that flags high-risk imports (`subprocess`, `ctypes`, `pty`, `telnetlib`), dynamic execution (`eval`, `exec`, `compile`, `__import__`), `os` shell sinks, and reflection attributes (`__subclasses__`, `__globals__`, `__builtins__`, `__code__`). Exits `1` on violations.
- `action.yml` & `action_runner.py`: Deferred 0-byte placeholders (empty since commit `07ce737e` / Oct 15; not active runners in v1.1).
- `.github/workflows/example-usage.yml`: Reference CI workflow running `cli_gate.py` on pushes and pull requests to `main`.
- `extension/`: Browser extension (`manifest.json`, `content.js`, `ast_worker.js`, `license_validator.js`, `options.html`, `options.js`, `popup.html`, `popup.js`).
- `tests/test_cli_gate.py`: Unit tests covering safe code pass behavior and deterministic vetoes.

## Usage
python3 cli_gate.py path/to/file.py
python3 -m unittest discover -s tests -v

## License
Licensed under the [Apache License, Version 2.0](LICENSE) (Copyright 2026 Damarius Hayes).

## RepoTrust v1.1 Guardrails & Action Wrapper Status

- **Action wrapper status (deferred):** `action.yml` and `action_runner.py` remain 0-byte placeholders (empty since commit `07ce737e` / Oct 15) and are not active GitHub Action runners in v1.1.
- **Scoped allowlist & ownership:** `.repotrust/allowlist.yaml` holds narrow, expiring entries (rejecting wildcards, globals, and expired dates), paired with `.github/CODEOWNERS` protecting `.repotrust/allowlist.*` and `.github/workflows/repotrust-escalation.yml`.
- **Coverage & ledger behavior:** Use `--fail-on-skip` with `--report-json repotrust-ledger.json` so skipped/error coverage gaps surface (exit `2` when no veto/policy failure occurs) and `.github/workflows/repotrust-escalation.yml` always uploads the ledger artifact while enforcing SHA-bound policy approval and one-way monotonicity.
- **License baseline:** Remains Apache-2.0 (matching `LICENSE` and `cli_gate.py` ledger metadata).
