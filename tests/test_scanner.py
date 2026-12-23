import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from shipready_check.cli import main
from shipready_check.scanner import scan


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def rules(self, **kwargs):
        return [f.rule for f in scan(self.root, **kwargs)]

    def test_clean_repo_passes(self):
        self.write("README.md", "# demo\n\nNothing to see here.\n")
        self.write("app.py", "def add(a, b):\n    return a + b\n")
        self.assertEqual(scan(self.root), [])
        self.assertEqual(main([str(self.root)]), 0)

    def test_api_key_is_an_error(self):
        self.write("config.py", 'KEY = "' + "sk-" + "a" * 32 + '"\n')
        findings = scan(self.root)
        self.assertEqual([f.rule for f in findings], ["hardcoded-secret"])
        self.assertEqual(findings[0].severity, "error")
        self.assertEqual(main([str(self.root)]), 1)

    def test_github_and_aws_tokens(self):
        self.write("a.txt", "ghp_" + "b" * 36 + "\n")
        self.write("b.txt", "AKIA" + "C" * 16 + "\n")
        self.assertEqual(self.rules().count("hardcoded-secret"), 2)

    def test_private_key_header(self):
        header = "-----BEGIN " + "PRIVATE KEY-----"
        self.write("id.pem", header + "\nabc\n")
        self.assertIn("hardcoded-secret", self.rules())

    def test_env_file_blocked_but_example_allowed(self):
        self.write(".env", "SECRET=1\n")
        self.write(".env.example", "SECRET=\n")
        findings = scan(self.root)
        self.assertEqual([(f.path, f.rule) for f in findings],
                         [(".env", "env-file")])

    def test_debug_statements(self):
        self.write("app.js", "console" + ".log('hi');\n")
        self.write("tool.py", "break" + "point()\n")
        self.assertEqual(self.rules().count("debug-statement"), 2)

    def test_merge_conflict_marker(self):
        self.write("notes.md", "<" * 7 + " HEAD\nours\n")
        self.assertIn("merge-conflict", self.rules())

    def test_unfinished_marker_is_only_a_warning(self):
        self.write("notes.md", "TO" + "DO: write docs\n")
        findings = scan(self.root)
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(main([str(self.root)]), 0)
        self.assertEqual(main([str(self.root), "--strict"]), 1)

    def test_ignore_globs_and_allowlist(self):
        self.write("fixtures/sample.txt", "sk-" + "d" * 32 + "\n")
        self.write("src/app.txt", "sk-" + "e" * 32 + "  # test-vector\n")
        findings = scan(self.root, ignore_globs=["fixtures/*"],
                        allowlist=[r"test-vector"])
        self.assertEqual(findings, [])

    def test_disabled_rule(self):
        self.write("app.js", "console" + ".log('hi');\n")
        self.assertEqual(scan(self.root, disabled_rules={"debug-statement"}), [])

    def test_excluded_directories_are_skipped(self):
        self.write("node_modules/pkg/index.js", "console" + ".log(1);\n")
        self.assertEqual(scan(self.root), [])

    def test_os_junk_files_warn(self):
        (self.root / ".DS_Store").write_bytes(b"\x00\x01")
        (self.root / "._README.md").write_bytes(b"\x00\x01")
        self.write("README.md", "# demo\n")
        findings = scan(self.root)
        self.assertEqual(sorted(f.path for f in findings),
                         [".DS_Store", "._README.md"])
        self.assertTrue(all(f.rule == "os-junk" for f in findings))
        self.assertEqual(scan(self.root, disabled_rules={"os-junk"}), [])

    def test_case_collision_is_an_error(self):
        # On a case-insensitive filesystem these two writes land in the
        # same file, so only assert when both really exist.
        self.write("docs/Guide.md", "a\n")
        self.write("docs/guide.md", "b\n")
        if len(list((self.root / "docs").iterdir())) < 2:
            self.skipTest("case-insensitive filesystem")
        findings = [f for f in scan(self.root)
                    if f.rule == "path-collision"]
        self.assertEqual(sorted(f.path for f in findings),
                         ["docs/Guide.md", "docs/guide.md"])
        self.assertTrue(all(f.severity == "error" for f in findings))

    def test_unicode_normalization_collision(self):
        import unicodedata
        nfc = unicodedata.normalize("NFC", "caf\u00e9.md")
        nfd = unicodedata.normalize("NFD", "caf\u00e9.md")
        self.write(nfc, "a\n")
        self.write(nfd, "b\n")
        if len(list(self.root.iterdir())) < 2:
            self.skipTest("normalizing filesystem")
        findings = [f for f in scan(self.root)
                    if f.rule == "path-collision"]
        self.assertEqual(len(findings), 2)

    def test_large_file_warning(self):
        path = self.root / "blob.bin"
        path.write_bytes(b"\0" * 2048)
        findings = scan(self.root, max_file_bytes=1024)
        self.assertEqual([f.rule for f in findings], ["large-file"])


if __name__ == "__main__":
    unittest.main()
