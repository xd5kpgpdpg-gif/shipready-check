# Changelog

## 0.1.0 — 2026-12-14

First public release.

- Rules: `hardcoded-secret`, `env-file`, `debug-statement`,
  `merge-conflict`, `unfinished-work`, `large-file`
- Respects `.gitignore` inside Git repositories; skips vendored and
  build directories otherwise
- `shipready.toml` configuration: ignore globs, line allowlist,
  disabled rules, large-file threshold
- Text and JSON reports, `--strict` mode, CI-friendly exit codes
