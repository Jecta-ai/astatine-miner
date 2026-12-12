#!/usr/bin/env python3
"""Fail-closed verification of GitHub's recorded tag/commit verification.

Complements the local cryptographic check in ``verify-signed-tag.py``: local
verification proves the signature against the committed allowed-signers file,
while this verifier requires GitHub itself to record the tag object and the
source commit as verified. Both layers must pass for a release tag.

Inputs are the raw JSON bodies of

* ``GET /repos/{owner}/{repo}/git/tags/{tag_object_sha}`` and
* ``GET /repos/{owner}/{repo}/commits/{commit_sha}``

written to files by the caller (the workflow fetches them with ``gh api``).
Rules (all fail closed):

* the tag object ``tag`` field equals the expected tag and its ``object``
  points at exactly the expected commit with type ``commit``;
* the tag object's ``verification`` has ``verified`` strictly ``true``,
  ``reason`` exactly ``valid``, and a non-empty string ``signature``;
* the commit object's ``sha`` equals the expected commit and its
  ``commit.verification`` meets the same requirements.

Malformed JSON, missing fields, wrong types, or unverified records are
rejected. Signature material is never printed.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

SHA1 = re.compile(r"[0-9a-f]{40}\Z")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-(?:mainnet|testnet)\.[0-9]+\Z")


class GitHubTagError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise GitHubTagError(message)


def load_json(path: str, label: str) -> dict:
    try:
        raw = sys.stdin.buffer.read() if path == "-" else pathlib.Path(path).read_bytes()
    except OSError as error:
        raise GitHubTagError(f"cannot read {label} JSON input") from error
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GitHubTagError(f"{label} input is not valid JSON") from error
    require(isinstance(value, dict), f"{label} input must be a JSON object")
    return value


def require_verified(verification: object, label: str) -> None:
    require(isinstance(verification, dict), f"{label} verification record missing")
    assert isinstance(verification, dict)
    require(verification.get("verified") is True, f"{label} is not recorded as verified by GitHub")
    require(verification.get("reason") == "valid", f"{label} verification reason is not valid")
    signature = verification.get("signature")
    require(isinstance(signature, str) and bool(signature.strip()), f"{label} verification signature missing")


def verify_tag_object(document: dict, tag: str, expected_commit: str) -> None:
    require(document.get("tag") == tag, "GitHub tag object name mismatch")
    target = document.get("object")
    require(isinstance(target, dict), "GitHub tag object target missing")
    assert isinstance(target, dict)
    require(target.get("type") == "commit", "GitHub tag object does not point to a commit")
    require(target.get("sha") == expected_commit, "GitHub tag object does not point to the expected commit")
    require_verified(document.get("verification"), "tag")


def verify_commit(document: dict, expected_commit: str) -> None:
    require(document.get("sha") == expected_commit, "GitHub commit object mismatch")
    commit = document.get("commit")
    require(isinstance(commit, dict), "GitHub commit record missing")
    assert isinstance(commit, dict)
    require_verified(commit.get("verification"), "commit")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Require GitHub-verified tag and source commit records for a release tag.")
    parser.add_argument("--tag", required=True, help="exact release tag, for example v0.1.0-mainnet.4")
    parser.add_argument("--expected-commit", required=True, help="exact 40-hex commit the tag must point to")
    parser.add_argument("--tag-object-json", required=True, help="Git Tags API object JSON file, or '-' for stdin")
    parser.add_argument("--commit-json", required=True, help="Commits API object JSON file, or '-' for stdin")
    args = parser.parse_args(argv)
    try:
        require(TAG.fullmatch(args.tag) is not None, "tag does not match the required release pattern")
        require(SHA1.fullmatch(args.expected_commit) is not None, "expected commit must be a lowercase 40-hex SHA-1")
        require(args.tag_object_json != "-" or args.commit_json != "-", "at most one input may come from stdin")
        verify_tag_object(load_json(args.tag_object_json, "tag object"), args.tag, args.expected_commit)
        verify_commit(load_json(args.commit_json, "commit"), args.expected_commit)
        print(f"GitHub tag and commit verification passed for {args.tag} at expected commit {args.expected_commit}")
        return 0
    except GitHubTagError as error:
        print(str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
