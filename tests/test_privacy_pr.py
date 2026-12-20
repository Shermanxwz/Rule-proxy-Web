"""Regression tests for temporary GitHub PR merge metadata, using dummy data."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class PullRequestPrivacyTests(unittest.TestCase):
    def setUp(self):
        script = Path(__file__).resolve().parents[1] / ".github" / "privacy.py"
        spec = importlib.util.spec_from_file_location("privacy", script)
        self.gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.gate)
        self.commit = "3" * 40
        self.parents = ["1" * 40, "2" * 40]
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        event = Path(folder.name) / "event.json"
        event.write_text(json.dumps({"number": 9, "pull_request": {
            "base": {"sha": self.parents[0]}, "head": {"sha": self.parents[1]}}}), encoding="ascii")
        env = patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event), "GITHUB_EVENT_NAME": "pull_request",
                                    "GITHUB_REF": "refs/pull/9/merge", "GITHUB_SHA": self.commit})
        env.start()
        self.addCleanup(env.stop)
        self.mailbox = b"noreply" + b"@github.com"
        self.identity = b"GitHub <" + self.mailbox + b">"
        self.subject = b"Test merge"
        self.gate.git = self.fake_git

    def fake_git(self, command, quiet, fmt, commit):
        self.assertEqual((command, quiet), ("show", "-s"))
        if fmt == "--format=%P":
            return " ".join(self.parents).encode() if commit == self.commit else b"0" * 40
        if fmt == "--format=%s":
            return self.subject
        if fmt == "--format=%cn <%ce>":
            return self.identity
        self.assertIn("%an %ae %cn ", fmt)
        self.assertTrue(fmt.endswith("%B"))
        return b"author name message " + (self.mailbox if "%ce" in fmt else b"")

    def test_only_exact_temporary_committer_field_is_exempt(self):
        record = self.gate.commit_metadata(self.commit)
        self.assertNotIn(self.mailbox, record)
        self.gate.check("commit/test", record)
        self.assertFalse(self.gate.failed)
        self.gate.check("commit/test", record + self.mailbox)
        self.assertIn(("commit/test", "contact address"), self.gate.failed)
        self.gate.check("file.txt", self.mailbox)
        self.assertIn(("file.txt", "contact address"), self.gate.failed)
        self.identity = b"ordinary user"
        self.assertIn(self.mailbox, self.gate.commit_metadata(self.commit))

    def test_github_pr_merge_commit_committer_is_exempt_only_for_two_parent_pr_merge(self):
        self.subject = b"Merge pull request #16 from owner/branch"
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}):
            record = self.gate.commit_metadata(self.commit)
            self.assertNotIn(self.mailbox, record)
            # Single-parent commit with the same subject and committer must remain strict.
            self.assertIn(self.mailbox, self.gate.commit_metadata(self.parents[0]))
            self.identity = b"ordinary user"
            self.assertIn(self.mailbox, self.gate.commit_metadata(self.commit))

    def test_descriptive_github_merge_keeps_author_body_and_other_committer_checks(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main"}):
            self.subject = b"Android network recovery (#17)"
            self.assertNotIn(self.mailbox, self.gate.commit_metadata(self.commit))
            self.assertIn(self.mailbox, self.gate.commit_metadata(self.parents[0]))
            for subject in (b"Merge #17", b"Task (#17) extra", b"Task (#0)", b"Task (#x)"):
                self.subject = subject
                self.assertIn(self.mailbox, self.gate.commit_metadata(self.commit))
            self.subject = b"Android network recovery (#17)"
            self.identity = b"Someone else"
            self.assertIn(self.mailbox, self.gate.commit_metadata(self.commit))

    def test_push_parent_missing_event_and_different_merge_are_strict(self):
        for change in ({"GITHUB_EVENT_NAME": "push"}, {"GITHUB_REF": "refs/heads/main"},
                       {"GITHUB_EVENT_PATH": ""}, {"GITHUB_SHA": "4" * 40}):
            with self.subTest(change=change), patch.dict(os.environ, change):
                self.assertIn(self.mailbox, self.gate.commit_metadata(self.commit))
        self.assertIn(self.mailbox, self.gate.commit_metadata(self.parents[0]))
        self.parents.reverse()
        self.assertIn(self.mailbox, self.gate.commit_metadata(self.commit))
