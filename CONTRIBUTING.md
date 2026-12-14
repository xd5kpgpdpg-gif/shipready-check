# Contributing

Issues and pull requests are welcome.

- New detection rules need a test in `tests/test_scanner.py`. Build any
  sample secret in the test by string concatenation so the test file
  itself never contains a credential-shaped literal.
- Keep the runtime dependency-free: standard library only, Python 3.11+.
- Run the full check before opening a pull request:

```bash
python -m unittest discover -s tests -v
PYTHONPATH=src python -m shipready_check . --strict
```

False-positive reports are especially useful — include the line that was
flagged (with any real secret redacted) and the rule name from the output.
