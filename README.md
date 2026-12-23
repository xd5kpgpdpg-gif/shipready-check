# shipready-check

A pre-release gate for repositories. One command, no dependencies, and the
build fails before the embarrassing stuff ships:

- **Leaked secrets** — API keys, GitHub and AWS tokens, private keys,
  bearer-token credentials and hardcoded credential assignments
- **Committed `.env` files** (`.env.example` is fine)
- **Debug statements** left in shipped source (`console` logging,
  `debugger;`, Python breakpoints)
- **Unresolved merge conflict markers**
- **Unfinished-work markers** and oversized files, as warnings
- **OS metadata junk** (`.DS_Store`, AppleDouble `._*` sidecars) and
  **path collisions** — paths differing only by letter case or Unicode
  normalization, which silently shadow each other on case-insensitive
  filesystems such as default APFS on macOS

It respects your `.gitignore` when the target is a Git repository, skips
vendored and build directories, and prints machine-readable JSON for CI.

## Install

```bash
pip install shipready-check
# or run it straight from a checkout, no install needed:
python -m shipready_check .
```

Requires Python 3.11+. Standard library only.

## Usage

```bash
shipready-check .              # scan the current repository
shipready-check path/to/repo   # scan somewhere else
shipready-check . --strict     # warnings fail the build too
shipready-check . --json       # JSON report for CI tooling
shipready-check . --disable debug-statement
```

Exit code is `1` when any error-severity finding is present, `0` when the
tree is clean (warnings pass unless `--strict` is given), and `2` for a
bad invocation — so it drops straight into a CI step or a pre-push hook:

```yaml
# .github/workflows/ci.yml
- uses: actions/setup-python@v5
  with:
    python-version: "3.12"
- run: pip install shipready-check && shipready-check . --strict
```

## Configuration

Drop a `shipready.toml` in the repository root:

```toml
[shipready]
ignore = ["fixtures/*", "docs/examples/*"]  # paths to skip, glob syntax
allowlist = ["test-vector"]                  # lines matching these regexes pass
disable = ["unfinished-work"]                # rules to turn off
max_file_mib = 5                             # large-file warning threshold
```

## Rules

| Rule | Severity | Catches |
| --- | --- | --- |
| `hardcoded-secret` | error | API keys, tokens, private keys, credential assignments |
| `env-file` | error | `.env` and `.env.*` files (except `.env.example`) |
| `debug-statement` | error | JS/TS console logging, `debugger;`, Python breakpoints |
| `merge-conflict` | error | `<<<<<<<`, `=======`, `>>>>>>>` markers |
| `unfinished-work` | warning | Unfinished-work markers left at release time |
| `large-file` | warning | Files over the size threshold that bloat every clone |
| `os-junk` | warning | `.DS_Store`, AppleDouble `._*`, `Thumbs.db`, `desktop.ini` |
| `path-collision` | error | Paths colliding on case-insensitive filesystems (default APFS on macOS) |

## Why another scanner?

Full secret-scanning platforms are heavy: accounts, dashboards, history
rewriting. Maintainers of small projects mostly need one fast gate that
runs the same way locally, in a hook, and in CI, and fails loudly on the
handful of mistakes that actually happen the night before a release.
That is all this tool does, and it does it with zero dependencies.

False positives are handled with `allowlist` line patterns and `ignore`
globs rather than inline suppression comments scattered through the code.

## Development

```bash
python -m unittest discover -s tests -v
PYTHONPATH=src python -m shipready_check . --strict
```

The project scans itself in CI; a release that would flag its own tree
does not ship.

## License

MIT. See [LICENSE](LICENSE).

---

## 中文说明

`shipready-check` 是一个仓库发布前的检查工具：一条命令、零依赖，在代码
公开之前拦下泄漏的密钥、误提交的 `.env` 文件、残留的调试语句和未解决的
合并冲突标记。支持 `--strict`（警告也算失败）和 `--json`（给 CI 用），
可通过仓库根目录的 `shipready.toml` 配置忽略路径、白名单和关闭的规则。
需要 Python 3.11 以上，仅用标准库。还会拦下 `.DS_Store` 等系统垃圾文件，以及在 macOS 默认 APFS（大小写不敏感）上会互相覆盖的路径冲突。
