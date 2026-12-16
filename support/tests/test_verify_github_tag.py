#!/usr/bin/env python3
"""Tests for GitHub-recorded tag and source-commit verification.

``support/release/verify-github-tag.py`` has two modes. Annotated mode
(the default) requires GitHub itself to record both the tag object and
the source commit as verified (``verified`` true, ``reason`` valid,
signature present); it preserves the historical signed-annotated-tag
mechanics. Lightweight mode (``--require-lightweight``, the
``v0.1.0-mainnet.5`` model) requires only the source commit record,
because a lightweight tag has no tag object. Historical unsigned Mainnet
tags are inputs to the annotated peeling mechanics, not to this
GitHub-record layer.

Coverage: valid SSH and PGP records, ``verified: false``, wrong tag name,
wrong commit, non-commit target, missing/null/empty signature, wrong
reason, malformed JSON, missing input, non-object JSON, missing fields,
non-boolean ``verified``, unverified commit records, and the lightweight
commit-only matrix (pass, unverified/missing/wrong-commit fails, tag
object supplied-or-required mode mismatches fail). Fixtures are
synthetic GitHub API-shaped documents; no network is contacted and no real
signature material is used.
"""

from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "support" / "release" / "verify-github-tag.py"
TAG_OBJECT_STEP = "verify-github-tag.py"

COMMIT = "baaf2c82ef9ac053f59a5fdae897c5cbd2598c76"
OTHER_COMMIT = "d9c8f519d3363c7738655b1133ce19863cecdaba"
TAG = "v0.1.0-mainnet.5"

SSH_SIGNATURE = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ==\n-----END SSH SIGNATURE-----\n"
PGP_SIGNATURE = "-----BEGIN PGP SIGNATURE-----\n\niQEzBAABCg==\n-----END PGP SIGNATURE-----\n"


def tag_document(signature: str = SSH_SIGNATURE) -> dict:
    return {
        "ref": f"refs/tags/{TAG}",
        "node_id": "fixture",
        "url": "https://api.github.com/repos/Jecta-ai/astatine-miner/git/tags/fixture",
        "object": {"sha": COMMIT, "type": "commit", "url": "https://api.github.com/repos/Jecta-ai/astatine-miner/git/commits/fixture"},
        "tag": TAG,
        "tagger": {"name": "emyrinj", "email": "86115037+emyrinj@users.noreply.github.com", "date": "2026-12-12T00:00:00Z"},
        "message": "Astatine Miner v0.1.0-mainnet.5",
        "verification": {"verified": True, "reason": "valid", "signature": signature, "payload": "fixture payload"},
    }


def commit_document() -> dict:
    return {
        "sha": COMMIT,
        "commit": {
            "verification": {"verified": True, "reason": "valid", "signature": PGP_SIGNATURE, "payload": "fixture payload"},
        },
    }


def run_verifier(tag_obj, commit_obj, *, tag: str = TAG, expected: str = COMMIT) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        tag_path = pathlib.Path(tmp) / "tag.json"
        commit_path = pathlib.Path(tmp) / "commit.json"
        for path, value in ((tag_path, tag_obj), (commit_path, commit_obj)):
            if isinstance(value, str):
                path.write_text(value, encoding="utf-8")
            elif value is None:
                pass  # intentionally missing file
            else:
                path.write_text(json.dumps(value), encoding="utf-8")
        return subprocess.run(
            [
                sys.executable,
                "-B",
                str(VERIFIER),
                "--tag",
                tag,
                "--expected-commit",
                expected,
                "--tag-object-json",
                str(tag_path),
                "--commit-json",
                str(commit_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )


class GitHubTagPassTests(unittest.TestCase):
    def test_valid_ssh_tag_and_verified_commit_pass(self) -> None:
        result = run_verifier(tag_document(), commit_document())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("GitHub tag and commit verification passed", result.stdout)
        self.assertIn(TAG, result.stdout)
        self.assertIn(COMMIT, result.stdout)

    def test_valid_pgp_tag_passes(self) -> None:
        result = run_verifier(tag_document(PGP_SIGNATURE), commit_document())
        self.assertEqual(result.returncode, 0, result.stderr)


class GitHubTagFailTests(unittest.TestCase):
    def assert_fails(self, tag_obj, commit_obj, fragment: str) -> None:
        result = run_verifier(tag_obj, commit_obj)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(fragment, result.stderr)
        # Signature material must never be echoed on failure.
        self.assertNotIn("U1NIU0lH", result.stderr)
        self.assertNotIn("U1NIU0lH", result.stdout)

    def test_verified_false_fails(self) -> None:
        document = tag_document()
        document["verification"]["verified"] = False
        self.assert_fails(document, commit_document(), "not recorded as verified")

    def test_reason_not_valid_fails(self) -> None:
        document = tag_document()
        document["verification"]["reason"] = "unsigned"
        self.assert_fails(document, commit_document(), "reason is not valid")

    def test_missing_signature_fails(self) -> None:
        document = tag_document()
        document["verification"]["signature"] = None
        self.assert_fails(document, commit_document(), "signature missing")

    def test_empty_signature_fails(self) -> None:
        document = tag_document()
        document["verification"]["signature"] = "  "
        self.assert_fails(document, commit_document(), "signature missing")

    def test_non_boolean_verified_fails(self) -> None:
        document = tag_document()
        document["verification"]["verified"] = "true"
        self.assert_fails(document, commit_document(), "not recorded as verified")

    def test_missing_verification_fails(self) -> None:
        document = tag_document()
        del document["verification"]
        self.assert_fails(document, commit_document(), "verification record missing")

    def test_wrong_tag_name_fails(self) -> None:
        document = tag_document()
        document["tag"] = "v0.1.0-mainnet.3"
        self.assert_fails(document, commit_document(), "tag object name mismatch")

    def test_wrong_commit_fails(self) -> None:
        document = tag_document()
        document["object"]["sha"] = OTHER_COMMIT
        self.assert_fails(document, commit_document(), "does not point to the expected commit")

    def test_non_commit_target_fails(self) -> None:
        document = tag_document()
        document["object"]["type"] = "blob"
        self.assert_fails(document, commit_document(), "does not point to a commit")

    def test_missing_object_fails(self) -> None:
        document = tag_document()
        del document["object"]
        self.assert_fails(document, commit_document(), "target missing")

    def test_malformed_tag_json_fails(self) -> None:
        self.assert_fails("{not json", commit_document(), "not valid JSON")

    def test_non_object_tag_json_fails(self) -> None:
        self.assert_fails("[1, 2, 3]", commit_document(), "must be a JSON object")

    def test_missing_tag_input_fails(self) -> None:
        self.assert_fails(None, commit_document(), "cannot read tag object JSON input")

    def test_unverified_commit_fails(self) -> None:
        commit = commit_document()
        commit["commit"]["verification"]["verified"] = False
        self.assert_fails(tag_document(), commit, "commit is not recorded as verified")

    def test_commit_missing_signature_fails(self) -> None:
        commit = commit_document()
        commit["commit"]["verification"]["signature"] = None
        self.assert_fails(tag_document(), commit, "commit verification signature missing")

    def test_wrong_commit_sha_fails(self) -> None:
        commit = commit_document()
        commit["sha"] = OTHER_COMMIT
        self.assert_fails(tag_document(), commit, "commit object mismatch")

    def test_malformed_commit_json_fails(self) -> None:
        self.assert_fails(tag_document(), "{not json", "commit input is not valid JSON")

    def test_malformed_expected_commit_fails(self) -> None:
        result = run_verifier(tag_document(), commit_document(), expected="not-a-sha")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lowercase 40-hex", result.stderr)


def run_lightweight_verifier(commit_obj, *, tag: str = TAG, expected: str = COMMIT, extra_tag_obj=None) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as tmp:
        commit_path = pathlib.Path(tmp) / "commit.json"
        if isinstance(commit_obj, str):
            commit_path.write_text(commit_obj, encoding="utf-8")
        elif commit_obj is not None:
            commit_path.write_text(json.dumps(commit_obj), encoding="utf-8")
        args = [
            sys.executable,
            "-B",
            str(VERIFIER),
            "--require-lightweight",
            "--tag",
            tag,
            "--expected-commit",
            expected,
            "--commit-json",
            str(commit_path),
        ]
        if extra_tag_obj is not None:
            tag_path = pathlib.Path(tmp) / "tag.json"
            tag_path.write_text(json.dumps(extra_tag_obj), encoding="utf-8")
            args += ["--tag-object-json", str(tag_path)]
        return subprocess.run(args, capture_output=True, text=True, check=False)


class GitHubLightweightCommitTests(unittest.TestCase):
    def assert_lightweight_passes(self, commit_obj) -> None:
        result = run_lightweight_verifier(commit_obj)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("GitHub commit verification passed", result.stdout)
        self.assertIn(TAG, result.stdout)
        self.assertIn(COMMIT, result.stdout)

    def assert_lightweight_fails(self, commit_obj, fragment: str, **kwargs) -> None:
        result = run_lightweight_verifier(commit_obj, **kwargs)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(fragment, result.stderr)
        self.assertNotIn("U1NIU0lH", result.stderr)
        self.assertNotIn("U1NIU0lH", result.stdout)

    def test_lightweight_verified_commit_passes(self) -> None:
        self.assert_lightweight_passes(commit_document())

    def test_lightweight_unverified_commit_fails(self) -> None:
        commit = commit_document()
        commit["commit"]["verification"]["verified"] = False
        self.assert_lightweight_fails(commit, "commit is not recorded as verified")

    def test_lightweight_reason_not_valid_fails(self) -> None:
        commit = commit_document()
        commit["commit"]["verification"]["reason"] = "unsigned"
        self.assert_lightweight_fails(commit, "reason is not valid")

    def test_lightweight_missing_verification_fails(self) -> None:
        commit = commit_document()
        del commit["commit"]["verification"]
        self.assert_lightweight_fails(commit, "verification record missing")

    def test_lightweight_non_boolean_verified_fails(self) -> None:
        commit = commit_document()
        commit["commit"]["verification"]["verified"] = "true"
        self.assert_lightweight_fails(commit, "not recorded as verified")

    def test_lightweight_missing_signature_fails(self) -> None:
        commit = commit_document()
        commit["commit"]["verification"]["signature"] = None
        self.assert_lightweight_fails(commit, "verification signature missing")

    def test_lightweight_wrong_commit_sha_fails(self) -> None:
        commit = commit_document()
        commit["sha"] = OTHER_COMMIT
        self.assert_lightweight_fails(commit, "commit object mismatch")

    def test_lightweight_wrong_name_fails(self) -> None:
        self.assert_lightweight_fails(commit_document(), "required release pattern", tag="not-a-release")

    def test_lightweight_malformed_commit_json_fails(self) -> None:
        self.assert_lightweight_fails("{not json", "not valid JSON")

    def test_lightweight_missing_commit_input_fails(self) -> None:
        self.assert_lightweight_fails(None, "cannot read commit JSON input")

    def test_lightweight_tag_object_supplied_fails(self) -> None:
        self.assert_lightweight_fails(
            commit_document(),
            "must not be supplied for a lightweight tag",
            extra_tag_obj=tag_document(),
        )

    def test_annotated_mode_without_tag_object_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            commit_path = pathlib.Path(tmp) / "commit.json"
            commit_path.write_text(json.dumps(commit_document()), encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(VERIFIER),
                    "--tag",
                    TAG,
                    "--expected-commit",
                    COMMIT,
                    "--commit-json",
                    str(commit_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("tag object JSON input required", result.stderr)


class GitHubTagWorkflowWiringTests(unittest.TestCase):
    def test_preflight_verifies_lightweight_tag_and_github_commit(self) -> None:
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertEqual(text.count(TAG_OBJECT_STEP), 1)
        self.assertNotIn("support/release/verify-signed-tag.py", text)
        self.assertNotIn("--tag-object-json", text)
        self.assertNotIn("git/tags/", text)
        lightweight_step = text.index("Verify lightweight tag points to the exact commit")
        github_step = text.index("Verify GitHub-recorded commit verification")
        protected = text.index("Verify protected release environment")
        self.assertLess(lightweight_step, github_step)
        self.assertLess(github_step, protected)
        for marker in (
            "--require-lightweight",
            "commits/$GITHUB_SHA",
            "--commit-json",
            "GH_TOKEN: ${{ github.token }}",
        ):
            self.assertIn(marker, text)


if __name__ == "__main__":
    unittest.main()
