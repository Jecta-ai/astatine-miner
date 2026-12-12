#!/usr/bin/env python3
"""Tests for signed release-tag classification and verification.

Signed and unsigned annotated tags share the same peeled-commit shape in
``git ls-remote`` output, so the existing remote-tag verifier already handles
signed tags. Signature enforcement is additive, in
``support/release/verify-signed-tag.py``, on the tag object itself.

Coverage:

* raw tag-object fixtures: signed-SSH, signed-PGP, unsigned future (fails),
  unsigned historical exemption (passes only when named), peeled/tag/type
  mismatch, malformed/ambiguous signature blocks, trailing content, and
  missing allowed-signers handling;
* real Git integration in a temporary repository with a throwaway SSH key
  generated in a temporary ``HOME`` that is discarded after the test;
  no real remote is contacted and no real key is used;
* release workflow wiring: this verifier is retained for historical and
  future optional annotated tags, but the ``v0.1.0-mainnet.4`` workflow
  does not invoke it (``.4`` uses a lightweight tag at a GitHub-verified
  commit); the signed/unsigned annotated mechanics below still pass.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
VERIFIER = ROOT / "support" / "release" / "verify-signed-tag.py"
REMOTE_VERIFIER = ROOT / "support" / "release" / "verify-remote-tag.py"
RELEASE_WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"

COMMIT = "baaf2c82ef9ac053f59a5fdae897c5cbd2598c76"
OTHER_COMMIT = "d9c8f519d3363c7738655b1133ce19863cecdaba"
FUTURE_TAG = "v0.1.0-mainnet.4"
HISTORICAL_TAG = "v0.1.0-mainnet.3"
EMAIL = "release@example.invalid"


def tag_object(
    *,
    tag: str = FUTURE_TAG,
    obj: str = COMMIT,
    type_: str = "commit",
    body: str = "signed test tag\n",
) -> str:
    return (
        "object %s\n"
        "type %s\n"
        "tag %s\n"
        "tagger Release Test <%s> 1797101504 +0000\n"
        "\n"
        "%s" % (obj, type_, tag, EMAIL, body)
    )


SSH_BLOCK = (
    "-----BEGIN SSH SIGNATURE-----\n"
    "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgAAAA\n"
    "-----END SSH SIGNATURE-----\n"
)
PGP_BLOCK = (
    "-----BEGIN PGP SIGNATURE-----\n"
    "iQEzBAABCgAdFiEEAAAA\n"
    "=abcd\n"
    "-----END PGP SIGNATURE-----\n"
)


def run_signed_verifier(
    text: str,
    *,
    tag: str = FUTURE_TAG,
    expected: str = COMMIT,
    extra: list[str] | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as handle:
        handle.write(text)
        path = pathlib.Path(handle.name)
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
                "--tag-object-file",
                str(path),
                *(extra or []),
            ],
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
    finally:
        path.unlink(missing_ok=True)


class SignedTagFixtureTests(unittest.TestCase):
    def assert_passes(self, text: str, fragment: str, **kwargs: object) -> None:
        result = run_signed_verifier(text, **kwargs)  # type: ignore[arg-type]
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(fragment, result.stdout)

    def assert_fails(self, text: str, fragment: str, **kwargs: object) -> None:
        result = run_signed_verifier(text, **kwargs)  # type: ignore[arg-type]
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(fragment, result.stderr)

    def test_signed_ssh_fixture_passes(self) -> None:
        self.assert_passes(tag_object(body="message\n" + SSH_BLOCK), "signed-ssh tag verified")

    def test_signed_pgp_fixture_passes(self) -> None:
        self.assert_passes(tag_object(body="message\n" + PGP_BLOCK), "signed-pgp tag verified")

    def test_unsigned_future_tag_fails(self) -> None:
        self.assert_fails(tag_object(), "signature required for non-historical tags")

    def test_unsigned_historical_tag_passes_only_when_named(self) -> None:
        text = tag_object(tag=HISTORICAL_TAG)
        self.assert_fails(text, "signature required", tag=HISTORICAL_TAG)
        self.assert_passes(
            text,
            "historical-unsigned tag verified",
            tag=HISTORICAL_TAG,
            extra=["--historical-unsigned-tag", HISTORICAL_TAG],
        )

    def test_historical_tag_wrong_commit_still_fails(self) -> None:
        self.assert_fails(
            tag_object(tag=HISTORICAL_TAG),
            "does not point to the expected commit",
            tag=HISTORICAL_TAG,
            expected=OTHER_COMMIT,
            extra=["--historical-unsigned-tag", HISTORICAL_TAG],
        )

    def test_signed_tag_wrong_commit_fails(self) -> None:
        self.assert_fails(
            tag_object(body="message\n" + SSH_BLOCK),
            "does not point to the expected commit",
            expected=OTHER_COMMIT,
        )

    def test_wrong_tag_header_fails(self) -> None:
        self.assert_fails(tag_object(tag="v0.1.0-mainnet.9", body="message\n" + SSH_BLOCK), "tag object name mismatch")

    def test_non_commit_type_fails(self) -> None:
        self.assert_fails(tag_object(type_="tree", body="message\n" + SSH_BLOCK), "does not point to a commit")

    def test_double_signature_block_fails(self) -> None:
        self.assert_fails(tag_object(body="message\n" + SSH_BLOCK + SSH_BLOCK), "ambiguous tag signature")

    def test_trailing_content_after_signature_fails(self) -> None:
        self.assert_fails(tag_object(body="message\n" + SSH_BLOCK + "trailing\n"), "unexpected content after signature")

    def test_mismatched_signature_end_fails(self) -> None:
        block = SSH_BLOCK.replace("END SSH SIGNATURE", "END PGP SIGNATURE")
        self.assert_fails(tag_object(body="message\n" + block), "malformed signature block")

    def test_empty_signature_block_fails(self) -> None:
        block = "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n"
        self.assert_fails(tag_object(body="message\n" + block), "empty signature block")

    def test_standalone_signature_end_marker_fails(self) -> None:
        self.assert_fails(tag_object(body="message\n-----END SSH SIGNATURE-----\n"), "malformed signature block")
        self.assert_fails(tag_object(body="message\n-----END PGP SIGNATURE-----\n"), "malformed signature block")

    def test_standalone_end_marker_fails_even_for_historical_exemption(self) -> None:
        self.assert_fails(
            tag_object(tag=HISTORICAL_TAG, body="message\n-----END SSH SIGNATURE-----\n"),
            "malformed signature block",
            tag=HISTORICAL_TAG,
            extra=["--historical-unsigned-tag", HISTORICAL_TAG],
        )

    def test_verify_command_sets_format_from_signature_kind(self) -> None:
        spec = importlib.util.spec_from_file_location("verify_signed_tag", VERIFIER)
        self.assertIsNotNone(spec)
        module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        ssh_cmd = module.build_verify_command(pathlib.Path("/repo"), pathlib.Path("/allowed_signers"), FUTURE_TAG, "ssh")
        self.assertIn("gpg.format=ssh", ssh_cmd)
        self.assertIn("gpg.ssh.allowedSignersFile=/allowed_signers", ssh_cmd)
        pgp_cmd = module.build_verify_command(pathlib.Path("/repo"), pathlib.Path("/allowed_signers"), FUTURE_TAG, "pgp")
        self.assertIn("gpg.format=openpgp", pgp_cmd)

    def test_unterminated_signature_block_fails(self) -> None:
        block = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAA\n"
        self.assert_fails(tag_object(body="message\n" + block), "unterminated signature block")

    def test_missing_allowed_signers_fails_for_future_signed_tag(self) -> None:
        self.assert_fails(
            tag_object(body="message\n" + SSH_BLOCK),
            "allowed signers file missing",
            extra=["--allowed-signers", "/nonexistent/allowed_signers"],
        )

    def test_missing_allowed_signers_skips_crypto_for_historical_signed_tag(self) -> None:
        self.assert_passes(
            tag_object(tag=HISTORICAL_TAG, body="message\n" + SSH_BLOCK),
            "historical exemption, cryptographic check skipped",
            tag=HISTORICAL_TAG,
            extra=[
                "--historical-unsigned-tag", HISTORICAL_TAG,
                "--allowed-signers", "/nonexistent/allowed_signers",
            ],
        )

    def test_allowed_signers_without_git_repo_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="astatine-allowed-signers-") as tmp:
            allowed = pathlib.Path(tmp) / "allowed_signers"
            allowed.write_text("%s ssh-ed25519 AAAA test\n" % EMAIL, encoding="utf-8")
            self.assert_fails(
                tag_object(body="message\n" + SSH_BLOCK),
                "git repository required",
                extra=["--allowed-signers", str(allowed)],
            )

    def test_commit_object_input_fails(self) -> None:
        commit_object = "tree %s\n\ncandidate\n" % COMMIT
        self.assert_fails(commit_object, "malformed tag object")


class SignedTagGitIntegrationTests(unittest.TestCase):
    """Real signed/unsigned/lightweight tags in a disposable repository."""

    def setUp(self) -> None:
        if shutil.which("git") is None or shutil.which("ssh-keygen") is None:
            self.skipTest("git and ssh-keygen are required for the integration fixture")
        self.tmp = tempfile.TemporaryDirectory(prefix="astatine-signed-tag-")
        self.root = pathlib.Path(self.tmp.name)
        self.home = self.root / "home"
        (self.home / ".ssh").mkdir(parents=True)
        self.env = dict(os.environ)
        self.env["HOME"] = str(self.home)
        self.env["XDG_CONFIG_HOME"] = str(self.home / ".config")
        self.env["GIT_CONFIG_NOSYSTEM"] = "1"
        self.repo = self.root / "repo"
        self.remote = self.root / "remote.git"
        self.git("init", "-q", str(self.repo))
        self.git("-C", str(self.repo), "config", "user.email", EMAIL)
        self.git("-C", str(self.repo), "config", "user.name", "Release Test")
        self.key = self.home / ".ssh" / "id_ed25519"
        completed = subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-f", str(self.key), "-N", "", "-C", EMAIL],
            capture_output=True,
            text=True,
            check=False,
            env=self.env,
        )
        self.assertEqual(completed.returncode, 0, "throwaway ssh-keygen failed")
        self.git("-C", str(self.repo), "config", "gpg.format", "ssh")
        self.git("-C", str(self.repo), "config", "user.signingkey", str(self.key) + ".pub")
        (self.repo / "file.txt").write_text("candidate\n", encoding="utf-8")
        self.git("-C", str(self.repo), "add", "file.txt")
        self.git("-C", str(self.repo), "commit", "-q", "-m", "candidate")
        self.commit = self.rev("HEAD")
        self.git("-C", str(self.repo), "tag", "-s", FUTURE_TAG, "-m", "signed test tag")
        self.git("-C", str(self.repo), "tag", "-a", "v0.1.0-mainnet.5", "-m", "unsigned future tag")
        self.git("-C", str(self.repo), "tag", "-a", HISTORICAL_TAG, "-m", "unsigned historical tag")
        self.git("-C", str(self.repo), "tag", "v0.1.0-mainnet.6")
        publine = (str(self.key) + ".pub")
        key_material = pathlib.Path(publine).read_text(encoding="utf-8").strip()
        self.allowed = self.root / "allowed_signers"
        self.allowed.write_text("%s %s\n" % (EMAIL, key_material), encoding="utf-8")
        self.git("init", "--bare", "-q", str(self.remote))
        self.git("-C", str(self.repo), "remote", "add", "origin", str(self.remote))
        self.git("-C", str(self.repo), "push", "-q", "origin", "refs/tags/%s" % FUTURE_TAG)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def git(self, *args: str) -> str:
        completed = subprocess.run(["git", *args], capture_output=True, text=True, check=True, env=self.env)
        return completed.stdout

    def git_raw(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=False, env=self.env)

    def rev(self, ref: str) -> str:
        return self.git("-C", str(self.repo), "rev-parse", ref).strip()

    def cat_tag(self, tag: str) -> str:
        return self.git("-C", str(self.repo), "cat-file", "tag", tag)

    def verify_signed(self, tag: str, *, expected: str | None = None, extra: list[str]) -> subprocess.CompletedProcess[str]:
        return run_signed_verifier(
            self.cat_tag(tag),
            tag=tag,
            expected=expected or self.commit,
            extra=extra,
            env=self.env,
        )

    def crypto_args(self, allowed: pathlib.Path | None = None) -> list[str]:
        return ["--allowed-signers", str(allowed or self.allowed), "--git-repo", str(self.repo)]

    def test_real_signed_tag_verifies_cryptographically_and_peels(self) -> None:
        self.assertIn("-----BEGIN SSH SIGNATURE-----", self.cat_tag(FUTURE_TAG))
        result = self.verify_signed(FUTURE_TAG, extra=self.crypto_args())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("signed-ssh tag verified", result.stdout)
        self.assertIn("cryptographic verification passed", result.stdout)
        # Every existing peel-based comparison handles the signed tag.
        self.assertEqual(self.rev("%s^{}" % FUTURE_TAG), self.commit)
        self.assertEqual(self.rev("%s^{commit}" % FUTURE_TAG), self.commit)
        self.assertEqual(self.git("-C", str(self.repo), "rev-list", "-n", "1", FUTURE_TAG).strip(), self.commit)
        # Several test tags share one commit, so describe may legitimately
        # name any of them; --points-at proves the signed tag names the commit.
        self.assertIn(FUTURE_TAG, self.git("-C", str(self.repo), "tag", "--points-at", "HEAD").splitlines())
        ls_remote = self.git(
            "-C", str(self.repo), "ls-remote", "origin",
            "refs/tags/%s" % FUTURE_TAG, "refs/tags/%s^{}" % FUTURE_TAG,
        )
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".txt", delete=False) as handle:
            handle.write(ls_remote)
            path = pathlib.Path(handle.name)
        try:
            remote_result = subprocess.run(
                [
                    sys.executable, "-B", str(REMOTE_VERIFIER),
                    "--tag", FUTURE_TAG,
                    "--expected-commit", self.commit,
                    "--ls-remote-file", str(path),
                ],
                capture_output=True,
                text=True,
                check=False,
                env=self.env,
            )
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(remote_result.returncode, 0, remote_result.stderr)
        self.assertIn("remote annotated tag verified", remote_result.stdout)

    def test_real_signed_tag_wrong_allowed_signers_fails_closed(self) -> None:
        wrong_key = self.home / ".ssh" / "id_other"
        completed = subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-f", str(wrong_key), "-N", "", "-C", EMAIL],
            capture_output=True,
            text=True,
            check=False,
            env=self.env,
        )
        self.assertEqual(completed.returncode, 0, "second throwaway ssh-keygen failed")
        other_material = pathlib.Path(str(wrong_key) + ".pub").read_text(encoding="utf-8").strip()
        wrong_allowed = self.root / "allowed_signers_wrong"
        wrong_allowed.write_text("%s %s\n" % (EMAIL, other_material), encoding="utf-8")
        result = self.verify_signed(FUTURE_TAG, extra=self.crypto_args(wrong_allowed))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cryptographic signature verification failed", result.stderr)

    def test_real_signed_tag_object_mismatch_fails_closed(self) -> None:
        # Tamper only the message (signature block untouched): classification
        # still sees a signed block, but the object no longer hashes to the
        # repository ref, so cryptographic verification must not proceed
        # against a different tag than the one that was parsed.
        tampered = self.cat_tag(FUTURE_TAG).replace("signed test tag", "tampered message")
        self.assertNotEqual(tampered, self.cat_tag(FUTURE_TAG))
        result = run_signed_verifier(tampered, tag=FUTURE_TAG, expected=self.commit, extra=self.crypto_args(), env=self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("tag object does not match repository tag ref", result.stderr)

    def test_real_signed_tag_verifies_without_repo_gpg_format_config(self) -> None:
        # A fresh clone carries no gpg.format setting; the verifier sets the
        # format explicitly from the signature kind.
        clone = self.root / "clone"
        completed = subprocess.run(
            ["git", "clone", "-q", str(self.repo), str(clone)],
            capture_output=True,
            text=True,
            check=False,
            env=self.env,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        config_result = self.git_raw("-C", str(clone), "config", "--get", "gpg.format")
        self.assertNotEqual(config_result.returncode, 0)
        object_text = self.git("-C", str(clone), "cat-file", "tag", FUTURE_TAG)
        result = run_signed_verifier(
            object_text,
            tag=FUTURE_TAG,
            expected=self.commit,
            extra=["--allowed-signers", str(self.allowed), "--git-repo", str(clone)],
            env=self.env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cryptographic verification passed", result.stdout)

    def test_real_signed_tag_missing_allowed_signers_fails_for_future(self) -> None:
        result = self.verify_signed(FUTURE_TAG, extra=self.crypto_args(self.root / "missing_signers"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("allowed signers file missing", result.stderr)

    def test_real_unsigned_future_fails_and_historical_exemption_passes(self) -> None:
        future = self.verify_signed("v0.1.0-mainnet.5", extra=self.crypto_args())
        self.assertNotEqual(future.returncode, 0)
        self.assertIn("signature required for non-historical tags", future.stderr)
        historical_args = [
            "--historical-unsigned-tag", "v0.1.0-mainnet.1",
            "--historical-unsigned-tag", "v0.1.0-mainnet.2",
            "--historical-unsigned-tag", HISTORICAL_TAG,
            "--allowed-signers", str(self.root / "missing_signers"),
            "--git-repo", str(self.repo),
        ]
        historical = self.verify_signed(HISTORICAL_TAG, extra=historical_args)
        self.assertEqual(historical.returncode, 0, historical.stderr)
        self.assertIn("historical-unsigned tag verified", historical.stdout)
        not_named = self.verify_signed(HISTORICAL_TAG, extra=self.crypto_args())
        self.assertNotEqual(not_named.returncode, 0)
        moved = self.verify_signed(HISTORICAL_TAG, expected=OTHER_COMMIT, extra=historical_args)
        self.assertNotEqual(moved.returncode, 0)
        self.assertIn("does not point to the expected commit", moved.stderr)

    def test_real_lightweight_tag_fails_closed(self) -> None:
        # This verifier classifies tag objects only: `git cat-file tag`
        # fails for a lightweight tag, and a commit object fed in as a tag
        # object is rejected. (The .4 workflow does not invoke it.)
        cat_result = self.git_raw("-C", str(self.repo), "cat-file", "tag", "v0.1.0-mainnet.6")
        self.assertNotEqual(cat_result.returncode, 0)
        verify_result = self.git_raw("-C", str(self.repo), "tag", "-v", "v0.1.0-mainnet.6")
        self.assertNotEqual(verify_result.returncode, 0)
        commit_object = self.git("-C", str(self.repo), "cat-file", "commit", "HEAD")
        result = run_signed_verifier(commit_object, tag="v0.1.0-mainnet.6", expected=self.commit, env=self.env)
        self.assertNotEqual(result.returncode, 0)


class SignedTagWorkflowWiringTests(unittest.TestCase):
    def test_mainnet4_workflow_does_not_require_a_signed_tag(self) -> None:
        # The verifier above remains exercised for historical/future
        # annotated tags, but the .4 release workflow must not invoke it:
        # .4 is a lightweight tag at a GitHub-verified commit.
        text = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(text.count("support/release/verify-signed-tag.py"), 0)
        self.assertNotIn("Classify release tag signature", text)
        self.assertNotIn("--allowed-signers support/release/allowed_signers", text)
        self.assertNotIn('git cat-file tag "$RELEASE_TAG"', text)
        for tag in ("v0.1.0-mainnet.1", "v0.1.0-mainnet.2", "v0.1.0-mainnet.3", "v0.1.0-mainnet.4"):
            self.assertNotIn("--historical-unsigned-tag %s" % tag, text)


if __name__ == "__main__":
    unittest.main()
