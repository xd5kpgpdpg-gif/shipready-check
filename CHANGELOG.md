# Changelog

## 0.2.0 — 2026-12-23

- New rule `os-junk` (warning): committed operating-system metadata —
  `.DS_Store`, AppleDouble `._*` sidecars, `Thumbs.db`, `desktop.ini`
- New rule `path-collision` (error): paths that differ only by letter
  case or Unicode normalization form and therefore collide on
  case-insensitive filesystems such as the default APFS setup on macOS

## 0.1.0 — 2026-12-14

First public release.

- Rules: `hardcoded-secret`, `env-file`, `debug-statement`,
  `merge-conflict`, `unfinished-work`, `large-file`
- Respects `.gitignore` inside Git repositories; skips vendored and
  build directories otherwise
- `shipready.toml` configuration: ignore globs, line allowlist,
  disabled rules, large-file threshold
- Text and JSON reports, `--strict` mode, CI-friendly exit codes
