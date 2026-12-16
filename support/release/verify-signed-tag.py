#!/usr/bin/env python3
"""Fail-closed classification and (when configured) cryptographic verification
of a release tag object.

Retained for historical annotated tags and for any future release that
elects a signed annotated tag. The current ``v0.1.0-mainnet.5`` release
workflow and the preserved historical ``v0.1.0-mainnet.4`` workflow do not
invoke this verifier: both use lightweight tags pointing directly at the exact
GitHub-verified source commit (the ``v0.1.0-testnet.9`` model), so no signed
annotated tag is required for ``.5`` or ``.4``.

This verifier complements ``verify-remote-tag.py``; it does not replace it.
``git ls-remote`` output contains only object ids, so a signed annotated tag
and an unsigned annotated tag are indistinguishable there (direct ref = tag
object id, peeled ref = commit id). Signature enforcement therefore needs
the tag object itself, for example::

    git cat-file tag <tag> > tag-object.txt
    python3 -B support/release/verify-signed-tag.py \
        --tag v0.1.0-mainnet.5 --expected-commit <40-hex-sha> \
        --tag-object-file tag-object.txt \
        --allowed-signers support/release/allowed_signers --git-repo .

Rules (all fail closed):

* the input must be a single annotated tag object whose ``object`` header is
  exactly the expected commit and whose ``type`` header is ``commit``;
* the ``tag`` header must equal ``--tag``;
* a signature, when present, must be exactly one well-formed SSH or PGP
  signature block ending the tag message; multiple, mismatched, malformed,
  or trailing-content signatures are ambiguous and rejected;
* an unsigned annotated tag is accepted only when the tag is named
  explicitly with ``--historical-unsigned-tag`` (the known unsigned
  ``v0.1.0-mainnet.1``/``.2``/``.3`` historical tags); every other tag
  requires a signature;
* when ``--allowed-signers`` is given and the file exists in the checked-out
  tree, ``git tag -v`` must additionally verify the signature
  cryptographically against that file (fail closed on any error), with the
  Git signature format set explicitly from the detected signature kind,
  and the supplied tag object must hash to the repository's tag ref object
  id so the parsed object and the verified ref cannot differ; a
  missing allowed-signers file is fatal for non-historical tags and is
  reported as a skipped cryptographic check for historical tags.

The verifier prints only the classification, tag name, and commit. It never
prints the tag object, signature material, or allowed-signers contents, and
it never handles a private key.

Usage:
    python3 -B support/release/verify-signed-tag.py \\
        --tag v0.1.0-mainnet.3 --expected-commit <40-hex-sha> \\
        --tag-object-file <file-or-dash> \\
        [--historical-unsigned-tag <tag> ...] \\
        [--allowed-signers <file> --git-repo <path>]
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import re
import stat
import subprocess
import sys

SHA1 = re.compile(r"[0-9a-f]{40}\Z")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-(?:mainnet|testnet)\.[0-9]+\Z")
BEGIN_TO_KIND = {
    "-----BEGIN SSH SIGNATURE-----": "ssh",
    "-----BEGIN PGP SIGNATURE-----": "pgp",
}
KIND_TO_END = {
    "ssh": "-----END SSH SIGNATURE-----",
    "pgp": "-----END PGP SIGNATURE-----",
}
BASE64_LINE = re.compile(r"[A-Za-z0-9+/=]+\Z")
ARMOR_HEADER_LINE = re.compile(r"[A-Za-z0-9-]+: .+\Z")


class SignedTagError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SignedTagError(message)


def classify_signature(body: str) -> str | None:
    """Return ``ssh``/``pgp`` for one well-formed trailing block, else ``None``.

    Raises ``SignedTagError`` for ambiguous or malformed signature material.
    """

    lines = body.splitlines()
    blocks: list[tuple[int, int, str]] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        # Detect signature-like material that is not an exact BEGIN line so
        # it fails closed instead of looking like an unsigned message.
        require(
            "BEGIN SSH SIGNATURE" not in line or line in BEGIN_TO_KIND,
            "malformed signature block in tag message",
        )
        require(
            "BEGIN PGP SIGNATURE" not in line or line in BEGIN_TO_KIND,
            "malformed signature block in tag message",
        )
        require(
            "END SSH SIGNATURE" not in line or line in KIND_TO_END.values(),
            "malformed signature block in tag message",
        )
        require(
            "END PGP SIGNATURE" not in line or line in KIND_TO_END.values(),
            "malformed signature block in tag message",
        )
        # An exact END line outside any block is malformed signature
        # material, never an unsigned message.
        require(line not in KIND_TO_END.values(), "malformed signature block in tag message")
        if line not in BEGIN_TO_KIND:
            index += 1
            continue
        kind = BEGIN_TO_KIND[line]
        end_line = KIND_TO_END[kind]
        cursor = index + 1
        interior: list[str] = []
        while cursor < len(lines) and lines[cursor] != end_line:
            require(lines[cursor] not in BEGIN_TO_KIND, "nested signature block in tag message")
            require("SIGNATURE" not in lines[cursor], "malformed signature block in tag message")
            interior.append(lines[cursor])
            cursor += 1
        require(cursor < len(lines), "unterminated signature block in tag message")
        data_lines = [entry for entry in interior if entry]
        require(bool(data_lines), "empty signature block in tag message")
        for entry in data_lines:
            require(
                BASE64_LINE.fullmatch(entry) is not None or ARMOR_HEADER_LINE.fullmatch(entry) is not None,
                "malformed signature block in tag message",
            )
        require(any(BASE64_LINE.fullmatch(entry) is not None for entry in data_lines), "empty signature block in tag message")
        blocks.append((index, cursor, kind))
        index = cursor + 1

    require(len(blocks) <= 1, "ambiguous tag signature: multiple signature blocks")
    if not blocks:
        return None
    _begin, end, kind = blocks[0]
    trailing = [entry for entry in lines[end + 1:] if entry]
    require(not trailing, "unexpected content after signature block in tag message")
    return kind


def parse_tag_object(text: str, tag: str, expected_commit: str) -> str | None:
    """Return signature kind (``ssh``/``pgp``/``None``) or raise.

    The peeled commit (``object`` header) must equal ``expected_commit``.
    """

    header, separator, body = text.partition("\n\n")
    require(bool(separator), "malformed tag object: header separator missing")
    header_lines = header.splitlines()
    require(len(header_lines) == 4, "malformed tag object: expected object/type/tag/tagger headers")
    object_line, type_line, tag_line, tagger_line = header_lines
    require(object_line.startswith("object "), "malformed tag object: object header missing")
    object_id = object_line[len("object "):]
    require(SHA1.fullmatch(object_id) is not None, "malformed tag object: object id is not a lowercase 40-hex SHA-1")
    require(object_id == expected_commit, "tag object does not point to the expected commit (expected %s, got %s)" % (expected_commit, object_id))
    require(type_line == "type commit", "tag object does not point to a commit")
    require(tag_line == "tag %s" % tag, "tag object name mismatch")
    require(tagger_line.startswith("tagger ") and "<" in tagger_line and ">" in tagger_line and tagger_line.strip() != "tagger", "malformed tag object: tagger header missing")
    return classify_signature(body)


KIND_TO_GPG_FORMAT = {"ssh": "ssh", "pgp": "openpgp"}


def build_verify_command(repo: pathlib.Path, allowed_signers: pathlib.Path, tag: str, kind: str) -> list[str]:
    # Set the signature format explicitly from the detected block kind so
    # verification does not depend on repository or global gpg.format
    # configuration on the verifying machine.
    return [
        "git",
        "-C",
        str(repo),
        "-c",
        "gpg.format=%s" % KIND_TO_GPG_FORMAT[kind],
        "-c",
        "gpg.ssh.allowedSignersFile=%s" % allowed_signers,
        "tag",
        "-v",
        tag,
    ]


def verify_cryptographically(repo: pathlib.Path, allowed_signers: pathlib.Path, tag: str, kind: str) -> bool:
    command = build_verify_command(repo, allowed_signers, tag, kind)
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def tag_object_oid(data: bytes) -> str:
    """Git object id of a raw tag object (SHA-1 object format)."""

    header = b"tag %d\x00" % len(data)
    return hashlib.sha1(header + data).hexdigest()


def repository_tag_oid(repo: pathlib.Path, tag: str) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "refs/tags/%s" % tag],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    value = (completed.stdout or "").strip()
    if completed.returncode != 0 or SHA1.fullmatch(value) is None:
        return None
    return value


def read_input(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    try:
        return pathlib.Path(path).read_bytes()
    except OSError as error:
        raise SignedTagError("cannot read tag object input") from error


def decode_input(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise SignedTagError("tag object input is not valid UTF-8") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a release tag object signature classification against an exact commit.")
    parser.add_argument("--tag", required=True, help="exact release tag, for example v0.1.0-mainnet.3")
    parser.add_argument("--expected-commit", required=True, help="exact 40-hex commit the tag object must point to")
    parser.add_argument("--tag-object-file", required=True, help="file containing raw `git cat-file tag` output; '-' reads stdin")
    parser.add_argument(
        "--historical-unsigned-tag",
        action="append",
        default=[],
        metavar="TAG",
        help="known historical unsigned tag exempt from the signature requirement (repeatable); peeled equality still applies",
    )
    parser.add_argument("--allowed-signers", help="allowed_signers file for cryptographic verification with `git tag -v`")
    parser.add_argument("--git-repo", help="repository containing the tag ref, required for cryptographic verification")
    args = parser.parse_args(argv)
    try:
        require(TAG.fullmatch(args.tag) is not None, "tag does not match the required release pattern")
        require(SHA1.fullmatch(args.expected_commit) is not None, "expected commit must be a lowercase 40-hex SHA-1")
        historical = list(args.historical_unsigned_tag or [])
        for entry in historical:
            require(TAG.fullmatch(entry) is not None, "historical unsigned tag does not match the required release pattern")
        is_historical = args.tag in historical
        raw_object = read_input(args.tag_object_file)
        kind = parse_tag_object(decode_input(raw_object), args.tag, args.expected_commit)

        if kind is None:
            if is_historical:
                print("historical-unsigned tag verified at expected commit %s for %s (no signature; historical exemption)" % (args.expected_commit, args.tag))
                return 0
            raise SignedTagError("unsigned release tag: signature required for non-historical tags")

        if args.allowed_signers is None:
            print("signed-%s tag verified at expected commit %s for %s" % (kind, args.expected_commit, args.tag))
            return 0

        allowed_path = pathlib.Path(args.allowed_signers).expanduser()
        if not allowed_path.exists():
            if is_historical:
                print("signed-%s tag verified at expected commit %s for %s (signature present; historical exemption, cryptographic check skipped: allowed signers file missing)" % (kind, args.expected_commit, args.tag))
                return 0
            raise SignedTagError("allowed signers file missing: owner signing setup incomplete")
        status = allowed_path.lstat()
        require(stat.S_ISREG(status.st_mode) and not stat.S_ISLNK(status.st_mode), "allowed signers path must be a regular file")
        require(status.st_size > 0, "allowed signers file is empty")
        require(args.git_repo is not None, "git repository required for cryptographic signature verification")
        repo_path = pathlib.Path(args.git_repo).expanduser()
        require(repo_path.is_dir(), "git repository path is not a directory")
        allowed_absolute = allowed_path.resolve()
        # Bind the parsed object to the repository ref: the object supplied
        # for classification must be the exact object the ref points to,
        # otherwise `git tag -v` would verify a different tag than the one
        # whose headers and signature block were checked above.
        require(
            repository_tag_oid(repo_path, args.tag) == tag_object_oid(raw_object),
            "tag object does not match repository tag ref",
        )
        if not verify_cryptographically(repo_path, allowed_absolute, args.tag, kind):
            raise SignedTagError("cryptographic signature verification failed")
        print("signed-%s tag verified at expected commit %s for %s (cryptographic verification passed)" % (kind, args.expected_commit, args.tag))
        return 0
    except SignedTagError as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
