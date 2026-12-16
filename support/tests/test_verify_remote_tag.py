#!/usr/bin/env python3
"""Regression tests for annotated-tag remote verification.

The release workflow previously ran a single exact refspec,
``git ls-remote origin refs/tags/<tag>``. For an annotated tag that output
contains only the tag object, so a parser that fell back to the direct ref
compared the tag object id with the commit id and failed with a false
"remote tag moved". These tests pin the fixed contract:

* an annotated tag is verified only through its peeled ``^{}`` commit ref;
* missing peeled output fails closed instead of falling back to the tag object;
* a lightweight tag still verifies through its direct ref;
* with ``--require-lightweight`` (the ``v0.1.0-mainnet.5`` workflow) an
  annotated tag is rejected even when it peels to the expected commit,
  while the default peeled mechanics keep historical annotated tags green;
* ambiguous, duplicate, malformed, or unknown refs fail closed.

The parser is exercised both with recorded fixture output and with a real
temporary repository so the actual Git ls-remote shape is covered.
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "support" / "release" / "verify-remote-tag.py"

TAG = "v0.1.0-mainnet.5"
TAG_OBJECT = "03b904f3771fc484b68a9a8fe43845050d992e60"
COMMIT = "8bb12f3f02a3c3753f9ffd4a48b5342817f858c1"
OTHER_COMMIT = "d9c8f519d3363c7738655b1133ce19863cecdaba"


def run_verifier(text: str, *, tag: str = TAG, expected: str = COMMIT, require_lightweight: bool = False) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as handle:
        handle.write(text)
        path = pathlib.Path(handle.name)
    extra = ["--require-lightweight"] if require_lightweight else []
    try:
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(VERIFIER),
                "--tag",
                tag,
                "--expected-commit",
                expected,
                "--ls-remote-file",
                str(path),
                *extra,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        path.unlink(missing_ok=True)


class RemoteTagFixtureTests(unittest.TestCase):
    def assert_passes(self, text: str, kind: str) -> None:
        result = run_verifier(text)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("remote %s tag verified at expected commit %s" % (kind, COMMIT), result.stdout)

    def assert_fails(self, text: str, fragment: str) -> None:
        result = run_verifier(text)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(fragment, result.stderr)

    def test_annotated_tag_with_tag_object_and_peeled_commit_passes(self) -> None:
        # Exact shape of `git ls-remote origin refs/tags/<tag> refs/tags/<tag>^{}`.
        self.assert_passes(
            "%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n" % (TAG_OBJECT, TAG, COMMIT, TAG),
            "annotated",
        )

    def test_annotated_tag_moved_commit_fails(self) -> None:
        self.assert_fails(
            "%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n" % (TAG_OBJECT, TAG, OTHER_COMMIT, TAG),
            "remote tag moved",
        )

    def test_annotated_tag_without_peeled_ref_fails_closed(self) -> None:
        # The regression: the old single-refspec query produced exactly this
        # output. It must never fall back to the tag object id.
        self.assert_fails(
            "%s\trefs/tags/%s\n" % (TAG_OBJECT, TAG),
            "peeled ref missing",
        )

    def test_lightweight_tag_direct_commit_passes(self) -> None:
        self.assert_passes("%s\trefs/tags/%s\n" % (COMMIT, TAG), "lightweight")

    def test_lightweight_tag_moved_commit_fails(self) -> None:
        self.assert_fails("%s\trefs/tags/%s\n" % (OTHER_COMMIT, TAG), "refusing tag-object fallback")

    def test_require_lightweight_accepts_lightweight_at_expected_commit(self) -> None:
        result = run_verifier("%s\trefs/tags/%s\n" % (COMMIT, TAG), require_lightweight=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("remote lightweight tag verified", result.stdout)

    def test_require_lightweight_rejects_annotated_at_expected_commit(self) -> None:
        # Annotated mechanics still pass without the flag (historical tags);
        # the lightweight requirement for the .4 candidate rejects them.
        text = "%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n" % (TAG_OBJECT, TAG, COMMIT, TAG)
        self.assert_passes(text, "annotated")
        result = run_verifier(text, require_lightweight=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("annotated tag rejected", result.stderr)

    def test_require_lightweight_rejects_lightweight_at_wrong_commit(self) -> None:
        result = run_verifier("%s\trefs/tags/%s\n" % (OTHER_COMMIT, TAG), require_lightweight=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("refusing tag-object fallback", result.stderr)

    def test_require_lightweight_rejects_annotated_at_wrong_commit(self) -> None:
        result = run_verifier(
            "%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n" % (TAG_OBJECT, TAG, OTHER_COMMIT, TAG),
            require_lightweight=True,
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("annotated tag rejected", result.stderr)

    def test_ambiguous_peeled_equal_direct_fails(self) -> None:
        self.assert_fails(
            "%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n" % (COMMIT, TAG, COMMIT, TAG),
            "ambiguous tag output",
        )

    def test_duplicate_direct_ref_fails(self) -> None:
        self.assert_fails(
            "%s\trefs/tags/%s\n%s\trefs/tags/%s\n" % (TAG_OBJECT, TAG, TAG_OBJECT, TAG),
            "multiple tag refs",
        )

    def test_duplicate_peeled_ref_fails(self) -> None:
        self.assert_fails(
            "%s\trefs/tags/%s\n%s\trefs/tags/%s^{}\n%s\trefs/tags/%s^{}\n"
            % (TAG_OBJECT, TAG, COMMIT, TAG, COMMIT, TAG),
            "multiple peeled refs",
        )

    def test_unknown_ref_fails(self) -> None:
        self.assert_fails(
            "%s\trefs/tags/other\n%s\trefs/tags/%s\n" % (COMMIT, COMMIT, TAG),
            "unexpected ref",
        )

    def test_empty_output_fails(self) -> None:
        self.assert_fails("", "remote tag ref missing")

    def test_malformed_line_fails(self) -> None:
        self.assert_fails("%s refs/tags/%s extra\n" % (COMMIT, TAG), "ambiguous ls-remote line")

    def test_uppercase_object_id_fails(self) -> None:
        self.assert_fails("%s\trefs/tags/%s\n" % (COMMIT.upper(), TAG), "malformed object id")

    def test_non_release_tag_fails(self) -> None:
        result = run_verifier("%s\trefs/tags/not-a-release\n" % COMMIT, tag="not-a-release")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("required release pattern", result.stderr)

    def test_non_sha_expected_commit_fails(self) -> None:
        result = run_verifier(
            "%s\trefs/tags/%s\n" % (COMMIT, TAG),
            expected="HEAD",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lowercase 40-hex", result.stderr)


class RemoteTagGitIntegrationTests(unittest.TestCase):
    """Exercise the real annotated-tag shape produced by Git itself."""

    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git is required for the integration fixture")
        self.tmp = tempfile.TemporaryDirectory(prefix="astatine-remote-tag-")
        self.root = pathlib.Path(self.tmp.name)
        self.remote = self.root / "remote.git"
        self.work = self.root / "work"
        self.git("init", "--bare", "-q", str(self.remote))
        self.git("init", "-q", str(self.work))
        self.git("-C", str(self.work), "config", "user.email", "release@example.invalid")
        self.git("-C", str(self.work), "config", "user.name", "release")
        (self.work / "file.txt").write_text("candidate\n", encoding="utf-8")
        self.git("-C", str(self.work), "add", "file.txt")
        self.git("-C", str(self.work), "commit", "-q", "-m", "candidate")
        self.commit = self.rev("HEAD")
        self.git("-C", str(self.work), "tag", "-a", TAG, "-m", "annotated release tag")
        self.tag_object = self.rev("refs/tags/%s" % TAG)
        self.assertNotEqual(self.tag_object, self.commit)
        self.git("-C", str(self.work), "remote", "add", "origin", str(self.remote))
        self.git("-C", str(self.work), "push", "-q", "origin", "refs/tags/%s" % TAG)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def git(self, *args: str) -> str:
        completed = subprocess.run(["git", *args], capture_output=True, text=True, check=True)
        return completed.stdout

    def rev(self, ref: str) -> str:
        return self.git("-C", str(self.work), "rev-parse", ref).strip()

    def ls_remote(self, *refspecs: str) -> str:
        return self.git("-C", str(self.work), "ls-remote", "origin", *refspecs)

    def verify(self, text: str, *, tag: str = TAG, expected: str | None = None, require_lightweight: bool = False) -> subprocess.CompletedProcess[str]:
        path = self.root / "ls-remote.txt"
        path.write_text(text, encoding="utf-8")
        extra = ["--require-lightweight"] if require_lightweight else []
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(VERIFIER),
                "--tag",
                tag,
                "--expected-commit",
                expected or self.commit,
                "--ls-remote-file",
                str(path),
                *extra,
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_real_annotated_tag_requires_and_uses_the_peeled_ref(self) -> None:
        both = self.ls_remote("refs/tags/%s" % TAG, "refs/tags/%s^{}" % TAG)
        self.assertEqual(both.count("\n"), 2, both)
        self.assertIn("\trefs/tags/%s^{}\n" % TAG, both)
        result = self.verify(both)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("remote annotated tag verified", result.stdout)

    def test_real_annotated_tag_single_refspec_is_rejected(self) -> None:
        # Reproduces the original defect input: the exact refspec omits the
        # peeled line, and the tag object must never be accepted as a commit.
        direct_only = self.ls_remote("refs/tags/%s" % TAG)
        self.assertEqual(direct_only.count("\n"), 1, direct_only)
        self.assertIn(self.tag_object, direct_only)
        self.assertNotIn("^{}", direct_only)
        result = self.verify(direct_only)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("peeled ref missing", result.stderr)

    def test_real_lightweight_tag_still_verifies(self) -> None:
        lightweight = "v0.1.0-testnet.9"
        self.git("-C", str(self.work), "tag", lightweight)
        self.git("-C", str(self.work), "push", "-q", "origin", "refs/tags/%s" % lightweight)
        output = self.ls_remote("refs/tags/%s" % lightweight, "refs/tags/%s^{}" % lightweight)
        self.assertEqual(output.count("\n"), 1, output)
        result = self.verify(output, tag=lightweight)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("remote lightweight tag verified", result.stdout)

    def test_real_annotated_tag_rejected_when_lightweight_required(self) -> None:
        both = self.ls_remote("refs/tags/%s" % TAG, "refs/tags/%s^{}" % TAG)
        result = self.verify(both, require_lightweight=True)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("annotated tag rejected", result.stderr)

    def test_real_lightweight_tag_passes_when_lightweight_required(self) -> None:
        lightweight = "v0.1.0-mainnet.5"
        self.git("-C", str(self.work), "tag", "-f", lightweight, self.commit)
        self.git("-C", str(self.work), "push", "-q", "-f", "origin", "refs/tags/%s" % lightweight)
        output = self.ls_remote("refs/tags/%s" % lightweight, "refs/tags/%s^{}" % lightweight)
        self.assertEqual(output.count("\n"), 1, output)
        # A lightweight tag has no tag object: cat-file -t is commit, which
        # is the preflight lightweight identity check in the workflow.
        self.assertEqual(self.rev("refs/tags/%s" % lightweight), self.commit)
        result = self.verify(output, require_lightweight=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("remote lightweight tag verified", result.stdout)


if __name__ == "__main__":
    unittest.main()
