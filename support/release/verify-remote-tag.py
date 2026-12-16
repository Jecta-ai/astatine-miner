#!/usr/bin/env python3
"""Fail-closed verification of a remote release tag against an expected commit.

``git ls-remote origin refs/tags/<tag>`` returns only the tag object for an
annotated tag. The peeled commit is a separate ``refs/tags/<tag>^{}`` ref that a
single exact refspec omits, so a parser that falls back to the direct ref
compares a tag object id with a commit id and reports a false "remote tag
moved". The release workflow queries both refspecs explicitly and passes the
complete output here.

Parsing is strict and fails closed:

* every non-empty line must be exactly ``<sha> <ref>`` with a lowercase
  SHA-1 object id;
* only the direct tag ref and its peeled ref are accepted, each at most once;
* an annotated tag (direct object differs from the expected commit) requires
  the peeled ref, and the peeled commit must equal the expected commit;
* a lightweight tag (direct object equals the expected commit) must not also
  report a peeled ref;
* any ambiguity, absence, duplicate, or unknown ref is an error.

With ``--require-lightweight`` an annotated tag is rejected outright: only a
lightweight tag whose direct ref equals the expected commit passes. Without
that flag the peeled-commit mechanics above are unchanged, so historical
annotated tags (signed or unsigned) keep verifying exactly as before.

Signed and unsigned annotated tags are indistinguishable in this output:
``ls-remote`` reports only the tag object id and the peeled commit id, never
signature material. A signed annotated tag therefore verifies exactly like
an unsigned annotated tag here (peeled commit must equal the expected
commit). Signature presence and cryptographic validity are a separate,
optional layer in ``support/release/verify-signed-tag.py`` on the tag
object; this verifier must not be weakened to accept a signature in place
of peeling. The ``v0.1.0-mainnet.5`` workflow does not invoke that layer:
it requires a lightweight tag at the exact commit (the
``v0.1.0-testnet.9`` model) plus a GitHub-verified source commit.

The verifier never resolves or trusts a tag object as a commit and never
performs a network operation itself.

Usage:
    python3 -B support/release/verify-remote-tag.py \
        --tag v0.1.0-mainnet.5 --expected-commit <40-hex-sha> \
        --ls-remote-file <file-or-dash>
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

SHA1 = re.compile(r"[0-9a-f]{40}\Z")
TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-(?:mainnet|testnet)\.[0-9]+\Z")


class RemoteTagError(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RemoteTagError(message)


def parse_remote_tag(text: str, tag: str, expected_commit: str, *, require_lightweight: bool = False) -> tuple[str, str]:
    """Return ``(kind, commit)`` or raise ``RemoteTagError``.

    ``kind`` is ``annotated`` or ``lightweight``; ``commit`` is always the
    expected commit after a successful parse. When ``require_lightweight``
    is set, an annotated tag (a peeled ref is present) is rejected even if
    it peels to the expected commit.
    """

    wanted = f"refs/tags/{tag}"
    peeled_ref = wanted + "^{}"
    direct = None
    peeled = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        require(raw_line == raw_line.strip(), "ambiguous ls-remote line with surrounding whitespace")
        parts = line.split()
        require(len(parts) == 2, "ambiguous ls-remote line: %r" % raw_line)
        object_id, ref = parts
        require(SHA1.fullmatch(object_id) is not None, "malformed object id in ls-remote output: %r" % object_id)
        if ref == wanted:
            require(direct is None, "multiple tag refs")
            direct = object_id
        elif ref == peeled_ref:
            require(peeled is None, "multiple peeled refs")
            peeled = object_id
        else:
            raise RemoteTagError("unexpected ref in ls-remote: %s" % ref)

    require(direct is not None, "remote tag ref missing")
    if peeled is not None:
        require(
            not require_lightweight,
            "annotated tag rejected: a lightweight tag pointing directly at the expected commit is required",
        )
        require(direct != peeled, "ambiguous tag output: peeled ref equals the direct ref")
        require(
            peeled == expected_commit,
            "remote tag moved: expected %s got %s" % (expected_commit, peeled),
        )
        return "annotated", peeled
    require(
        direct == expected_commit,
        "annotated remote tag peeled ref missing; refusing tag-object fallback "
        "(expected commit %s, direct ref %s)" % (expected_commit, direct),
    )
    return "lightweight", direct


def read_input(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    return pathlib.Path(path).read_text(encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a remote release tag ref against an exact commit.")
    parser.add_argument("--tag", required=True, help="exact release tag, for example v0.1.0-mainnet.5")
    parser.add_argument("--expected-commit", required=True, help="exact 40-hex commit the tag must resolve to")
    parser.add_argument(
        "--ls-remote-file",
        required=True,
        help="file containing `git ls-remote` output for both refs/tags/<tag> and refs/tags/<tag>^{}; '-' reads stdin",
    )
    parser.add_argument(
        "--require-lightweight",
        action="store_true",
        help="reject annotated tags; only a lightweight tag whose direct ref equals the expected commit passes",
    )
    args = parser.parse_args(argv)
    try:
        require(TAG.fullmatch(args.tag) is not None, "tag does not match the required release pattern")
        require(SHA1.fullmatch(args.expected_commit) is not None, "expected commit must be a lowercase 40-hex SHA-1")
        text = read_input(args.ls_remote_file)
        kind, commit = parse_remote_tag(text, args.tag, args.expected_commit, require_lightweight=args.require_lightweight)
    except (RemoteTagError, OSError, UnicodeDecodeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print("remote %s tag verified at expected commit %s" % (kind, commit))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
