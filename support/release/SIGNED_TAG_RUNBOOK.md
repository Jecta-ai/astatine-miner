# Signed release tags: owner setup, verification, rotation, and recovery

> **Historical `v0.1.0-mainnet.4` and future-optional signed-tag record — not
> current `.5` instructions.** The preserved `.4` candidate and the current
> `v0.1.0-mainnet.5` candidate use lightweight tags pointing directly at the
> exact approved source commit, following the `v0.1.0-testnet.9` model; the
> release preflight requires GitHub to record that exact commit as verified
> (`verified` true, reason `valid`). No SSH signing-key registration, GPG
> setup, or `git tag -s` step is required or performed for `.4` or `.5`. The
> signed-annotated-tag procedure below is retained for historical annotated
> tags and for any future release that elects a signed annotated tag; it is
> not a `.4` or `.5` requirement. See `support/release/README.md` for current
> `.5` release instructions and exact-tag policy requirements.

Future Astatine releases that elect signed annotated tags use
cryptographically signed annotated tags.
Signing uses SSH by default (Git `gpg.format ssh`): GitHub recognizes
SSH-signed tags and commits as Verified when the public key is registered
on the signing account. The private key is created, held, and used only on
the repository owner's machine. It is never handled, printed, uploaded, or
committed by release automation, and it must never appear in this
repository, a pull request, an issue, a chat, or a terminal transcript
shared for review.

`support/release/allowed_signers` commits the repository owner's existing
public key (fingerprint
`SHA256:zzBNO3zG/9irOwZJuxcxZq4R3l4BV6KcDDhpK5erovE`, principal
`86115037+emyrinj@users.noreply.github.com`). For a future release that
elects a signed annotated tag, that public key must also be
registered on GitHub as a **Signing** key (Settings → SSH and GPG keys →
New SSH key, Key type = Signing key); registration as an authentication
key alone does not produce GitHub Verified records. No such registration
is required for `v0.1.0-mainnet.4` or the current `v0.1.0-mainnet.5`
lightweight-tag release. Historical tags
`v0.1.0-mainnet.1`, `v0.1.0-mainnet.2`, and `v0.1.0-mainnet.3` are unsigned
and stay unsigned; they are never modified, replaced, or re-created.

## Enforcement behavior

Signature checks are an additive layer on top of the existing
peeled-commit verification. They share the same peel shape: for an
annotated tag (signed or unsigned) the tag object differs from the commit,
and the commit is the peeled `refs/tags/<tag>^{}` value. Existing
verifiers are unchanged in what they accept:

| Tag shape | `verify-remote-tag.py` (ls-remote) | Preflight signature step |
| --- | --- | --- |
| Signed annotated, key in `allowed_signers` | Passes when peeled commit matches | Passes with cryptographic verification |
| Signed annotated, wrong key or principal | Passes when peeled commit matches (ls-remote carries no signature) | Fails closed |
| Signed annotated, no `allowed_signers` file in tagged tree | Passes when peeled commit matches | Fails closed for non-historical tags (owner setup incomplete); historical tags report signature presence only |
| Unsigned annotated, future tag | Passes when peeled commit matches | Fails closed |
| Unsigned annotated, `v0.1.0-mainnet.1`/`.2`/`.3` | Passes when peeled commit matches | Passes as `historical-unsigned`; peeled equality still required |
| Lightweight tag | Passes when direct ref equals the expected commit | Fails closed: a lightweight tag has no tag object to classify |

`verify-remote-tag.py` cannot see signatures, because `git ls-remote`
reports only object ids. Signature classification therefore runs on the
tag object (`git cat-file tag <tag>`) in
`support/release/verify-signed-tag.py` when a signed annotated tag is
elected. The historical `.4` release workflow and the current
`v0.1.0-mainnet.5` release workflow do not invoke that verifier: each requires
a lightweight tag at its exact commit (`--require-lightweight`), and
`support/release/verify-github-tag.py --require-lightweight` requires GitHub
itself to record the source commit as verified (`verified` true, reason
`valid`, signature present); an unverified, missing, or malformed commit
record fails closed there. In its default annotated mode the same GitHub
verifier also requires the tag object record. Tags are never created by
automation in this workflow; tag creation remains an owner step under the
existing protected tag rulesets, and the workflow still creates a draft only.
The table above describes verifier mechanics for annotated tags; for `.4` and
the current `.5` candidate, the applicable row is the lightweight row, with
the additional GitHub-verified-commit requirement.

## One-time owner setup (owner machine only)

Prerequisites: Git 2.34 or newer (for `gpg.ssh.allowedSignersFile`),
`ssh-keygen`, and a Git identity whose email is verified on the owner's
GitHub account. Use a dedicated signing key, separate from any SSH
authentication key, so rotation and revocation do not affect login access.

1. Generate the signing key. Enter a passphrase when prompted; load the
   key into `ssh-agent` or the OS keychain afterwards. The private key
   file created by this command stays in `~/.ssh/` on the owner machine.

   ```sh
   ssh-keygen -t ed25519 -f ~/.ssh/astatine-release-signing -C "<git-email>"
   ```

2. Configure Git signing. `user.signingkey` points at the public key file;
   `ssh-keygen` locates the matching private key (or the agent holding
   it). These values are paths, not secrets.

   ```sh
   git config --global gpg.format ssh
   git config --global user.signingkey ~/.ssh/astatine-release-signing.pub
   git config --global user.name "<git-name>"
   git config --global user.email "<git-email>"
   ```

3. Register the public half on GitHub. Print only the `.pub` file, then in
   GitHub: **Settings → SSH and GPG keys → New SSH key**, title
   `Astatine release signing`, key type **Signing** (or Both, only if the
   key is intended for authentication too), and paste the single public
   line. Never paste the private key file; a private key file starts with
   a `PRIVATE KEY` header line and must never be copied anywhere.
   GitHub shows a signed tag or commit as Verified only when the signature
   matches a key registered on the account and the signing email is
   associated with that account.

   ```sh
   cat ~/.ssh/astatine-release-signing.pub   # public line only
   ```

4. Publish the public line in this repository. Create
   `support/release/allowed_signers` containing exactly one line in
   `allowed_signers` format — principal (the exact tagger email from step
   2), a space, then the full public key line from the `.pub` file:

   ```text
   <git-email> ssh-ed25519 AAAA...<public-key-from-.pub-file> <optional-comment>
   ```

   The placeholder above is a format example, not a real key; commit the
   real public line only. Publish the file through a reviewed pull request
   against `main` before the first signed release tag is created: the
   release workflow reads the file from the tagged tree, so an
   allowed-signers change made after tagging does not affect that tag's
   preflight. Public key material is safe to commit; private key material
   is never committed.

5. Configure local verification against that file (absolute path, global
   or per-repository config):

   ```sh
   git config --global gpg.ssh.allowedSignersFile "$PWD/support/release/allowed_signers"
   ```

6. Rehearse in a disposable local repository outside this checkout.
   Signing rehearsals use throwaway local repositories only; never create
   test tags on the real remote, and never test-sign a real release tag
   name. In the rehearsal repository, sign a tag with `git tag -s`, then
   confirm all of the following succeed:

   ```sh
   git tag -v <test-tag>        # Good "git" signature for <git-email> ...
   git cat-file tag <test-tag> | grep -c "BEGIN SSH SIGNATURE"   # 1
   ```

   Also confirm `git tag -v` on an unsigned annotated rehearsal tag (for
   example an unsigned annotated historical tag such as
   `v0.1.0-mainnet.3`, fetched into the rehearsal repository) fails with
   `no signature found`, and that `verify-signed-tag.py` classifies the
   signed rehearsal tag as signed once the command in the next section is
   run with `--allowed-signers`. The lightweight `v0.1.0-mainnet.4` tag
   has no tag object and is not an input to this rehearsal.

## Creating a future signed release tag

Tag creation itself is unchanged and remains owner-only under the
existing protected rulesets. After the exact release commit has passed
exact-commit CI on `main` and the release branch is prepared:

1. Check out the exact release commit with a clean tree and the signing
   configuration from the setup section.
2. Create the annotated signed tag and verify it locally before pushing:

   ```sh
   git tag -s v0.1.0-mainnet.<N> -m "Astatine v0.1.0-mainnet.<N>"
   git tag -v v0.1.0-mainnet.<N>
   test "$(git rev-parse 'v0.1.0-mainnet.<N>^{commit}')" = "$(git rev-parse HEAD)"
   # Record the tag object id now and save the printed value with the
   # release record for this tag; the pre-publication recheck in step 5
   # compares the fetched ref against that saved value, so the check does
   # not depend on this shell still being open.
   tag_object_id="$(git rev-parse 'refs/tags/v0.1.0-mainnet.<N>')"
   printf 'tag_object_id=%s\n' "$tag_object_id"
   git cat-file tag v0.1.0-mainnet.<N> | python3 -B support/release/verify-signed-tag.py \
     --tag v0.1.0-mainnet.<N> --expected-commit "$(git rev-parse HEAD)" \
     --tag-object-file - \
     --allowed-signers support/release/allowed_signers --git-repo .
   ```

3. Push only the intended tag ref, with no force update, then confirm on
   GitHub that the tag shows **Verified**. If GitHub does not show
   Verified, stop: check key registration (step 3) and the tagger email
   (step 2) before dispatching the release workflow.
4. Dispatch the draft-only release workflow against the exact tag ref as
   usual. For a future workflow revision that elects signed annotated
   tags, preflight classification would run before any build; the `.4`
   workflow instead requires a lightweight tag at a GitHub-verified
   commit, as described at the top of this runbook.
5. Recheck immediately before manual publication (the draft remains
   mutable by repository writers until publication): fetch the tag,
   confirm `git rev-parse 'refs/tags/v0.1.0-mainnet.<N>'` still equals the
   saved `tag_object_id` from the release record, re-run `git tag -v` and the
   `verify-signed-tag.py` command above against the source commit
   recorded for the draft, and confirm the GitHub Verified state again.
   Stop on any mismatch instead of overwriting assets or moving the tag.

Never move, delete, replace, or re-create any historical tag, including
`v0.1.0-mainnet.1`, `v0.1.0-mainnet.2`, and `v0.1.0-mainnet.3`. A wrongly
signed or unsigned future tag is handled by
not dispatching the release for it and recording the failure; the tag
itself is immutable under the tag rulesets.

## Rotation

Rotate the signing key on a schedule set by the owner, and immediately
after any suspected exposure. Rotation is a public-key-only change:

1. Generate a new signing key and register it on GitHub as in the setup
   section (keep the old key registered during the transition).
2. Add the new public line to `support/release/allowed_signers` in a
   reviewed pull request (one line per key; the same principal may appear
   on multiple lines). Keep the old line during the transition so
   verification of tags signed with the old key continues to work.
3. Point `user.signingkey` at the new `.pub` file, rehearse signing
   locally, and verify that the next tag shows Verified on GitHub.
4. Revoke the old key: remove it from GitHub Settings → SSH and GPG keys,
   then remove its line from `allowed_signers` in a reviewed pull
   request. After removal, `git tag -v` correctly rejects signatures made
   with the old key. Record which historical tags were signed with the
   old key before removing its line; their peeled-commit identity is
   unaffected, and local cryptographic verification of those tags ends
   when the line is removed. GitHub's displayed status is different:
   GitHub stores a persistent verification record when a signature is
   verified, and previously verified items retain their status even if
   signing keys are later rotated or revoked (see
   [About commit signature verification](https://docs.github.com/en/authentication/managing-commit-signature-verification/about-commit-signature-verification)).
   A retained Verified display therefore does not by itself prove that a
   key is still trusted; `allowed_signers` is the trust list for local
   verification.

## Revocation after compromise

If a signing private key may be exposed: remove the public key from
GitHub immediately, remove its line from `allowed_signers` through a
reviewed change, and rotate as above. Treat every tag signed with the
compromised key as untrusted from that point. Do not move or delete those
tags — tag immutability rulesets still apply — and record the incident
and the affected tags in the release documentation. Because GitHub
retains persistent verification records, a compromised key's tags may
continue to display as Verified after revocation; publish an explicit
incident notice naming the affected tags instead of relying on the
badge. A private key that was ever pasted into a repository, pull
request, issue, or log is compromised permanently, even if the copy is
later deleted.

## Lost key or lost passphrase

A lost private key cannot sign new tags and cannot be recovered from the
public key. Generate a replacement key, register it, and update
`allowed_signers` as in the rotation section. Distinguish loss from
compromise: for a known loss without exposure, the old public line may be
retained in `allowed_signers` so historical signatures remain locally
verifiable with `git tag -v`. Removing the old public key from GitHub
does not retroactively remove GitHub's persistent verification record
for items already verified, so record the retention/removal decision and
the affected tags instead of inferring trust from the displayed badge.
Back up the private key only
in the owner's own secure storage (for example a password manager or an
encrypted offline backup), never in this repository or its issues.

## allowed_signers maintenance

- Format: `<principal>[,<principal>...] <public-key> [<comment>]`, one key
  per line. The principal checked by Git for signed tags is the tagger
  email, so it must match `user.email` used when tagging exactly.
- The file contains public keys only. Review every change to the file in
  the pull request diff: an added line must be a complete `.pub` line,
  and no private key block (`OPENSSH PRIVATE KEY` or `PGP PRIVATE KEY
  BLOCK`) may ever appear.
- Changes merge to `main` through review before a release is tagged from
  that commit. The tagged tree is what preflight reads.
- Removing a line revokes trust in that key for future verification; it
  does not change any tag. Adding a line grants trust only when paired
  with the same key registered on the owner's GitHub account.
