# Contributing to ThreatLens

Thank you for your interest in improving ThreatLens!

## Development Setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -e ".[dev]"
```

## Guidelines

1. Keep the runtime dependency-free (Python 3.11+ standard library) unless a
   strong justification is discussed first.
2. Add type hints and docstrings to new public functions and classes.
3. Never commit real malicious artifacts, live credentials, or private logs.
4. Run quality checks before opening a pull request:
   ```bash
   ruff check src tests
   bandit -r src -q
   pytest
   ```
5. Write clear, focused commit messages explaining *why* a change is needed.
