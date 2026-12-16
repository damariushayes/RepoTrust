# RepoTrust - Deterministic AST Risk Gate

Reduce PR review fatigue and block unsafe execution sinks before code merges into `main`.

Probabilistic LLMs cannot reliably audit probabilistic LLM output. RepoTrust combines a deterministic Python Abstract Syntax Tree (`ast.NodeVisitor`) gate (`cli_gate.py`, `action.yml`, `action_runner.py`) with a browser extension (`extension/`) for inline PR hunk profiling.

## Repository Structure
- `cli_gate.py`: Zero-dependency Python AST scanner that flags high-risk imports (`subprocess`, `ctypes`, `pty`, `telnetlib`), dynamic execution (`eval`, `exec`, `compile`, `__import__`), `os` shell sinks, and reflection attributes (`__subclasses__`, `__globals__`, `__builtins__`, `__code__`). Exits `1` on violations.
- `action.yml` & `action_runner.py`: Composite GitHub Action entrypoint running `cli_gate.py`.
- `.github/workflows/example-usage.yml`: Reference CI workflow running `cli_gate.py` on pushes and pull requests to `main`.
- `extension/`: Browser extension (`manifest.json`, `content.js`, `ast_worker.js`, `license_validator.js`, `options.html`, `options.js`, `popup.html`, `popup.js`).
- `tests/test_cli_gate.py`: Unit tests covering safe code pass behavior and deterministic vetoes.

## Usage
python3 cli_gate.py path/to/file.py
python3 -m unittest discover -s tests -v

## License
Licensed under the [Apache License, Version 2.0](LICENSE) (Copyright 2026 Damarius Hayes).
