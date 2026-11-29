# Contributing to defensive-ai

Thanks for taking a look. Issues and pull requests are welcome.

## Set up

```bash
git clone https://github.com/anurag-gr/defensive-ai.git && cd defensive-ai
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
pip install pytest jsonschema
```

## Before you open a pull request

```bash
pytest -q
make check-results     # README numbers must match results/*.json
```

All of these run in CI. A pull request is ready when they pass.

## Ground rules for this project

- **No hand-typed numbers.** Every number in the README comes from a file in `results/` and is
  rendered by the results script. If you change a result, change the data or the analysis, not the text.
- Scans must never touch the network. Anything that downloads data belongs in `update-data`.
- Every finding carries an evidence grade. A version-banner match never goes above WARNING.
- Fixes stay dry-run by default and keep the backup → apply → re-scan → rollback cycle.
- Keep pull requests small and focused, with a clear description of what changed and why.

## Reporting bugs

Open an issue with the template that fits. For anything security-sensitive, follow [SECURITY.md](SECURITY.md).

By contributing you agree that your contributions are licensed under the project's
[Apache-2.0 license](LICENSE).
