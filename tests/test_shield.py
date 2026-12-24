"""Tests for shield.py. Fake secrets are assembled at run time so no scanner flags this file."""
import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import shield  # noqa: E402

FAKES = {
    "private-key": "-----BEGIN RSA " + "PRIVATE KEY-----",
    "github-token": "ghp" + "_" + "a1B2" * 9,
    "huggingface-token": "hf" + "_" + "aBcD" * 9,
    "anthropic-key": "sk-" + "ant-" + "x9Y8" * 8,
    "openai-key": "sk-" + "proj-" + "x9Y8" * 12,
    "aws-access-key": "AK" + "IA" + "ABCD2345" * 2,
    "google-api-key": "AI" + "za" + "aB3dE" * 7,
    "slack-token": "xo" + "xb-" + "1234567890ab",
    "stripe-key": "sk" + "_live_" + "a1b2" * 6,
    "password-in-url": "postgres" + "://user:" + "hunter22@db.example.org/x",
    "private-drive-link": "https://drive." + "google.com/drive/folders/" + "a1B2c" * 6,
    "local-user-path": "C:" + "\\Users\\" + "someone\\file.txt",
}


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = shield.main(list(argv))
    return code, out.getvalue()


def git(folder, *args):
    subprocess.run(
        ["git", "-C", str(folder), "-c", "user.name=t", "-c", "user.email=t@example.org",
         "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


class ShieldTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()

    def test_every_rule_fires_and_hides_the_value(self):
        self.assertEqual(set(FAKES), {name for name, _ in shield.RULES})
        for rule, value in FAKES.items():
            with self.subTest(rule=rule):
                (self.dir / "a.txt").write_text("ok\nx = '" + value + "'\n")
                code, out = run("check", str(self.dir))
                self.assertEqual(code, 1)
                self.assertIn("a.txt:2: " + rule, out)
                self.assertNotIn(value, out)

    def test_clean_text_passes(self):
        (self.dir / "a.md").write_text(
            "https://github.com/a/b and git@github.com:a/b.git\nsk-learn, task-force\n"
            "https://user:${TOKEN}@example.org\nhttps://docs.google.com/\n")
        self.assertEqual(run("check", str(self.dir))[0], 0)

    def test_sensitive_files(self):
        for name in (".env", ".env.local", "server.pem", "ID_RSA", "client_secret_1.json"):
            self.assertTrue(shield.is_sensitive(name), name)
        for name in (".env.example", "keys.md", "environment.yml"):
            self.assertFalse(shield.is_sensitive(name), name)

    def test_ignore_mark_does_not_hide_denylist(self):
        deny = self.dir.parent / (self.dir.name + "-deny.txt")
        deny.write_text("# comment\nJane Example\n")
        self.addCleanup(deny.unlink)
        line = FAKES["aws-access-key"] + "  # repo-shield: ignore"
        (self.dir / "a.txt").write_text(line + "\n")
        self.assertEqual(run("check", str(self.dir), "--denylist", str(deny))[0], 0)
        (self.dir / "a.txt").write_text(line + " jane example\n")
        code, out = run("check", str(self.dir), "--denylist", str(deny))
        self.assertEqual(code, 1)
        self.assertIn("denylist-word", out)
        self.assertNotIn("jane", out.lower())

    def test_binary_is_reported_as_skipped(self):
        (self.dir / "a.bin").write_bytes(b"\0\1\2")
        code, out = run("check", str(self.dir))
        self.assertEqual(code, 0)
        self.assertIn("SKIPPED a.bin", out)

    def test_history_finds_a_deleted_secret(self):
        git(self.dir, "init", "-q")
        (self.dir / "old.txt").write_text(FAKES["github-token"] + "\n")
        (self.dir / ".env").write_text("A=1\n")
        git(self.dir, "add", "-A")
        git(self.dir, "commit", "-qm", "add")
        (self.dir / "old.txt").unlink()
        (self.dir / ".env").unlink()
        git(self.dir, "commit", "-qam", "remove")
        self.assertEqual(run("check", str(self.dir))[0], 0)
        code, out = run("check", str(self.dir), "--history")
        self.assertEqual(code, 1)
        self.assertIn("old.txt: github-token", out)
        self.assertIn(".env: sensitive-file", out)

    def test_history_without_git_is_an_error(self):
        self.assertEqual(run("check", str(self.dir), "--history")[0], 2)

    def test_init_pins_and_keeps_existing_files(self):
        (self.dir / "SECURITY.md").write_text("mine")
        self.assertEqual(run("init", str(self.dir), "--ref", "main")[0], 2)
        sha = "a" * 40
        self.assertEqual(run("init", str(self.dir), "--ref", sha, "--version", "v1.0.0")[0], 0)
        text = (self.dir / ".github/workflows/shield.yml").read_text()
        self.assertIn("shield.yml@" + sha + " # v1.0.0", text)
        self.assertNotIn("__SHIELD", text)
        self.assertEqual((self.dir / "SECURITY.md").read_text(), "mine")


if __name__ == "__main__":
    unittest.main()
