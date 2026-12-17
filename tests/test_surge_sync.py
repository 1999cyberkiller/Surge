"""Run with: python3 -B -m unittest discover -s tests -v
All tests create synthetic source profiles and disposable local Git repositories.
"""
import fcntl
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("surge_sync", ROOT / "scripts/surge_sync.py")
SYNC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SYNC)

PROFILE = "[Proxy]\nfake-secret-name = ss, fake-secret-host, 443, PASSWORD=fake-secret-pass\n[Rule]\nDOMAIN,example.invalid,fake-secret-policy\n[MITM]\nca-p12 = fake-secret-ca\n"
SECRET = "fake-secret"


class TestSync(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.src = self.root / "icloud"
        self.src.mkdir()
        self.repo.mkdir()
        shutil.copytree(ROOT / "scripts", self.repo / "scripts")
        (self.repo / "Profiles").mkdir()
        self.old = self.repo / "Profiles/old.conf"
        self.old.write_text("# old backup\n")
        (self.src / "old.conf").write_text(PROFILE)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("add", ".")
        self.git("commit", "-qm", "initial")
        self.env = dict(os.environ, SURGE_SRC=str(self.src), SURGE_PUSH="0", SURGE_DRY_RUN="0", SURGE_REDACT="1", SURGE_ALLOW_DELETE="0", SURGE_DEST="Profiles", SURGE_REQUIRED_PROFILE="")

    def git(self, *args, cwd=None):
        return subprocess.check_output(["git", *args], cwd=cwd or self.repo, stderr=subprocess.STDOUT)

    def run_sync(self, *args, **env):
        return subprocess.run(["bash", str(self.repo / "scripts/surge-sync.sh"), *args],
                              cwd=self.repo, env=dict(self.env, **env),
                              capture_output=True, text=True, timeout=20)

    def assert_ok(self, run):
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def before(self):
        return (self.git("rev-parse", "HEAD"), (self.repo / ".git/index").read_bytes(),
                (self.repo / ".git/index").stat().st_mtime_ns,
                {p.relative_to(self.repo).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                 for p in (self.repo / "Profiles").rglob("*") if p.is_file()},
                {p.relative_to(self.src).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                 for p in self.src.rglob("*") if p.is_file() and not p.is_symlink()})

    def attach_remote(self):
        self.remote = self.root / "remote.git"
        self.git("init", "--bare", "-q", str(self.remote))
        self.git("remote", "add", "origin", str(self.remote))
        self.git("push", "-qu", "origin", "main")

    def test_dry_run_preserves_dirty_worktree_and_staged_index(self):
        self.old.write_text("user staged edit\n")
        self.git("add", "Profiles/old.conf")
        self.old.write_text("user unstaged edit\n")
        before = self.before()
        result = self.run_sync(SURGE_DRY_RUN="1", SURGE_PUSH="1")
        self.assert_ok(result)
        self.assertIn("DRY RUN", result.stdout)
        self.assertEqual(before, self.before())
        self.assertFalse((self.repo / ".git/surge-sync.lock").exists())
        self.assertFalse((self.repo / ".git/FETCH_HEAD").exists())

    def test_recursion_and_all_extensions_redacted(self):
        nested = self.src / "sub" / "deeper" / "level"
        nested.mkdir(parents=True)
        for ext in SYNC.EXTENSIONS:
            (nested / ("fixture" + ext)).write_text(PROFILE + "# fake-secret-comment\nhttps://fake-secret-url.invalid\n" +
                                                  "script-path=https://example.invalid/?TOKEN=fake-secret-token\n")
        self.assert_ok(self.run_sync())
        expected = 1 + len(SYNC.EXTENSIONS)
        paths = list((self.repo / "Profiles").rglob("*"))
        self.assertEqual(sum(p.is_file() for p in paths), expected)
        for p in paths:
            if p.is_file():
                self.assertNotIn(SECRET, p.read_text())
                self.assertNotIn("https://", p.read_text())
        self.assertIn("DOMAIN,<redacted>", self.old.read_text())
        self.assertIn("<redacted-name> = ss", self.old.read_text())
        self.assertEqual(self.git("status", "--porcelain"), b"")

    def test_noop_and_source_value_change_identified_as_structural_only(self):
        self.assert_ok(self.run_sync())
        before = self.git("rev-parse", "HEAD")
        (self.src / "old.conf").write_text(PROFILE.replace("fake-secret-pass", "new-secret"))
        result = self.run_sync()
        self.assert_ok(result)
        self.assertIn("No structural", result.stdout)
        self.assertEqual(before, self.git("rev-parse", "HEAD"))

    def test_placeholder_aborts(self):
        (self.src / ".new.conf.icloud").write_text("")
        before = self.before()
        result = self.run_sync(SURGE_ALLOW_DELETE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cloud-only", result.stderr)
        self.assertEqual(before, self.before())

    def test_dataless_flag_unit(self):
        class St:
            st_flags = 0x40000000
        with patch.object(SYNC, "DATALESS", 0x40000000):
            self.assertTrue(SYNC.is_dataless(St()))

    def test_missing_previous_file_blocked(self):
        (self.src / "old.conf").unlink()
        (self.src / "new.conf").write_text(PROFILE)
        before = self.before()
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("deletion blocked", result.stderr)
        self.assertEqual(before, self.before())

    def test_explicit_delete(self):
        (self.src / "old.conf").unlink()
        (self.src / "new.conf").write_text(PROFILE)
        self.assert_ok(self.run_sync(SURGE_ALLOW_DELETE="1"))
        self.assertFalse(self.old.exists())
        self.assertTrue((self.repo / "Profiles/new.conf").is_file())

    def test_no_source_files(self):
        (self.src / "old.conf").unlink()
        before = self.before()
        self.assertNotEqual(self.run_sync(SURGE_ALLOW_DELETE="1").returncode, 0)
        self.assertEqual(before, self.before())

    def test_empty_file(self):
        (self.src / "old.conf").write_bytes(b"")
        before = self.before()
        self.assertNotEqual(self.run_sync().returncode, 0)
        self.assertEqual(before, self.before())

    def test_binary_file(self):
        (self.src / "new.dconf").write_bytes(b"\xff\x00")
        before = self.before()
        self.assertNotEqual(self.run_sync().returncode, 0)
        self.assertEqual(before, self.before())

    def test_symlink_refused(self):
        (self.src / "link.conf").symlink_to(self.old)
        before = self.before()
        self.assertNotEqual(self.run_sync().returncode, 0)
        self.assertEqual(before, self.before())

    def test_read_mutation_detected(self):
        files, issues = SYNC.scan(self.src)
        self.assertFalse(issues)
        (self.src / "old.conf").write_text(PROFILE + "changed")
        with self.assertRaises(SYNC.Stop):
            SYNC.checked_read(self.src / "old.conf", files["old.conf"])
        with self.assertRaises(SYNC.Stop):
            SYNC.verify_source(self.src, files)

    def test_enumeration_error(self):
        with patch.object(SYNC.os, "scandir", side_effect=PermissionError):
            files, issues = SYNC.scan(self.src)
        self.assertFalse(files)
        self.assertIn(("directory enumeration failed", "."), issues)

    def test_concurrent_write_lock_and_unlocked_dry_run(self):
        lock = self.repo / ".git/surge-sync.lock"
        with lock.open("wb") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            before = self.before()
            result = self.run_sync()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("another surge-sync", result.stderr)
            self.assert_ok(self.run_sync("--dry-run"))
            self.assertEqual(before, self.before())
        self.assert_ok(self.run_sync())

    def test_dirty_actual_run_blocked(self):
        self.old.write_text("manual edits")
        before = self.before()
        self.assertNotEqual(self.run_sync().returncode, 0)
        self.assertEqual(before, self.before())

    def test_ignored_existing_destination_preserved(self):
        (self.repo / ".git/info/exclude").write_text("Profiles/ignored.txt\n")
        secret = self.repo / "Profiles/ignored.txt"
        secret.write_text("user owns this")
        before = self.before()
        r = self.run_sync()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("untracked/ignored", r.stderr)
        self.assertEqual(before, self.before())

    def test_git_add_missing_file_rolls_back(self):
        (self.repo / ".git/info/exclude").write_text("Profiles/new.conf\n")
        (self.src / "new.conf").write_text(PROFILE)
        before = self.git("rev-parse", "HEAD"), self.old.read_bytes()
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing files", result.stderr)
        self.assertEqual(before, (self.git("rev-parse", "HEAD"), self.old.read_bytes()))
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertFalse(list((self.repo / ".git").glob("surge-sync-txn-*")))

    def test_commit_hook_failure_rolls_back(self):
        hook = self.repo / ".git/hooks/pre-commit"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        old = self.old.read_bytes()
        head = self.git("rev-parse", "HEAD")
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("git commit failed", result.stderr)
        self.assertEqual(self.old.read_bytes(), old)
        self.assertEqual(self.git("rev-parse", "HEAD"), head)
        self.assertEqual(self.git("status", "--porcelain"), b"")

    def test_recovery_directory_blocks_writes(self):
        txn = self.repo / ".git/surge-sync-txn-stale"
        txn.mkdir()
        (txn / "previous").write_text("retained")
        result = self.run_sync()
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue((txn / "previous").exists())

    def test_raw_opt_out_rejected(self):
        before = self.before()
        self.assertNotEqual(self.run_sync(SURGE_REDACT="0").returncode, 0)
        self.assertEqual(before, self.before())

    def test_required_profile_missing(self):
        before = self.before()
        r = self.run_sync(SURGE_REQUIRED_PROFILE="𝕏.conf")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("required profile missing", r.stderr)
        self.assertEqual(before, self.before())

    def test_destination_traversal_rejected(self):
        before = self.before()
        self.assertNotEqual(self.run_sync(SURGE_DEST="../..").returncode, 0)
        self.assertEqual(before, self.before())

    def test_diagnose_and_compare_only_read(self):
        iphone = self.root / "iphone.conf"
        iphone.write_text(PROFILE)
        before = self.before()
        result = self.run_sync("--diagnose", "--profile", "old.conf", "--compare", str(iphone), SURGE_PUSH="1")
        self.assert_ok(result)
        self.assertIn("IDENTICAL", result.stdout)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        iphone.write_text(PROFILE + "different")
        result = self.run_sync("--diagnose", "--profile", "old.conf", "--compare", str(iphone))
        self.assertEqual(result.returncode, 3)
        self.assertIn("DIFFERENT", result.stdout)
        self.assertEqual(before, self.before())
        self.assertFalse((self.repo / ".git/surge-sync.lock").exists())
        self.assertFalse((self.repo / ".git/FETCH_HEAD").exists())

    def test_push_to_local_bare_remote_and_noop(self):
        self.attach_remote()
        result = self.run_sync(SURGE_PUSH="1")
        self.assert_ok(result)
        self.assertIn("Pushed", result.stdout)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.git("rev-parse", "refs/heads/main", cwd=self.remote))
        self.assert_ok(self.run_sync(SURGE_PUSH="1"))

    def test_remote_ahead_refuses_without_worktree_changes(self):
        self.attach_remote()
        other = self.root / "other"
        self.git("clone", "-qb", "main", str(self.remote), str(other))
        self.git("config", "user.name", "Fixture", cwd=other)
        self.git("config", "user.email", "fixture@example.invalid", cwd=other)
        self.git("commit", "--allow-empty", "-qm", "remote update", cwd=other)
        self.git("push", "-q", cwd=other)
        before = self.before()
        result = self.run_sync(SURGE_PUSH="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from remote", result.stderr)
        self.assertEqual(before, self.before())

    def test_push_failure_retains_commit_and_does_not_retry_blindly(self):
        self.attach_remote()
        hook = self.remote / "hooks/pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        result = self.run_sync(SURGE_PUSH="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("local commit retained", result.stderr)
        head = self.git("rev-parse", "HEAD")
        self.assertNotEqual(head, self.git("rev-parse", "refs/heads/main", cwd=self.remote))
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertNotEqual(self.run_sync(SURGE_PUSH="1").returncode, 0)
        self.assertEqual(head, self.git("rev-parse", "HEAD"))


if __name__ == "__main__":
    unittest.main()
