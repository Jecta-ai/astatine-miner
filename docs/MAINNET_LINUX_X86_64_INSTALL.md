# Mainnet Linux x86_64 manual installation

**Channel: Mainnet (Injective EVM chain 1776).** This guide installs
`v0.1.0-mainnet.6`. It is not Testnet guidance.

> **Do not use `LINUX_X86_64.md` for a Mainnet install.** That file is the
> historical Testnet.9 guide; its copy-paste block downloads
> Testnet assets. Use this guide instead.

> **Publishing this CLI release is not Genesis activation.** Genesis is
> inactive for this deployment. Installing or running the CLI does not activate
> Genesis, change the RevenueController phase, or authorize real-INJ spending.

## Release identity

| Item | Value |
| --- | --- |
| Release tag | `v0.1.0-mainnet.6` |
| Package version | `0.1.0-mainnet.6` |
| Archive | `astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz` |
| Archive root | `astatine-v0.1.0-mainnet.6-linux-x86_64/` |
| Binary | `astatine` |
| Repository | `Jecta-ai/astatine-miner` |
| Repository ID | `1454137135` |
| Signer workflow | `Jecta-ai/astatine-miner/.github/workflows/release.yml` |
| Source ref | `refs/tags/v0.1.0-mainnet.6` |

Install only after the release is published and immutable. The Linux binary
does not carry a vendor OS code-signing signature; verify the release checksum
and GitHub build-provenance attestation as described below.

## Download and verify

Run each command and stop on any failure.

```sh
set -euo pipefail
repo=Jecta-ai/astatine-miner
repo_id=1454137135
tag=v0.1.0-mainnet.6
asset=astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz

test "$(gh api "repos/$repo" --jq .id)" = "$repo_id"
gh api "repos/$repo/immutable-releases" --jq .enabled | grep -qx true
test "$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)" = false
test "$(gh release view "$tag" --repo "$repo" --json isImmutable --jq .isImmutable)" = true
gh release verify "$tag" --repo "$repo"
gh release view "$tag" --repo "$repo" --json isDraft,isImmutable,isPrerelease

tag_refs="$(git ls-remote "https://github.com/$repo.git" \
  "refs/tags/$tag" "refs/tags/$tag^{}")"
source_commit="$(printf '%s\n' "$tag_refs" | \
  awk -v ref="refs/tags/$tag" '$2 == ref { print $1 }')"
test -n "$source_commit"
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.type)" = commit
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha)" = "$source_commit"
printf 'verified source commit: %s\n' "$source_commit"

base="https://github.com/$repo/releases/download/$tag"
curl --fail --location --proto '=https' --tlsv1.2 --output "$asset" "$base/$asset"
curl --fail --location --proto '=https' --tlsv1.2 --output SHA256SUMS "$base/SHA256SUMS"
curl --fail --location --proto '=https' --tlsv1.2 --output release-provenance.json \
  "$base/release-provenance.json"

grep -F "  $asset" SHA256SUMS
grep -F "  $asset" SHA256SUMS | sha256sum -c -

gh attestation verify "./$asset" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-digest "$source_commit" --source-ref "refs/tags/$tag"
```

Compare the source commit, signer workflow, archive name, and SHA-256 digest with
the authenticated release record. Stop on any mismatch.

## Inspect and install

```sh
set -euo pipefail
tar -tzvf "$asset"
```

Require exactly one root directory
`astatine-v0.1.0-mainnet.6-linux-x86_64/` containing exactly five regular files:
`astatine` (0755), `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`,
and `INSTALL.md` (0644). Reject extra, hidden, absolute, traversal, duplicate,
linked, or special-file entries, or any unexpected mode.

```sh
set -euo pipefail
mkdir -m 700 "$HOME/astatine-v0.1.0-mainnet.6-linux-x86_64"
tar -xzf "$asset" -C "$HOME/astatine-v0.1.0-mainnet.6-linux-x86_64"
verified="$HOME/astatine-v0.1.0-mainnet.6-linux-x86_64/astatine-v0.1.0-mainnet.6-linux-x86_64"

mkdir -p "$HOME/.local/bin"
test ! -e "$HOME/.local/bin/astatine" && test ! -L "$HOME/.local/bin/astatine"
install -m 755 "$verified/astatine" "$HOME/.local/bin/astatine"
"$HOME/.local/bin/astatine" --version
"$HOME/.local/bin/astatine" --help
gh attestation verify "$verified/astatine" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-digest "$source_commit" --source-ref "refs/tags/$tag"
```

Require `astatine 0.1.0-mainnet.6`. Recheck the installed binary's SHA-256 and
keep the license notices. Do not use `sudo`.

## Platform limits and state

- Baseline: Ubuntu 24.04 x86_64 / glibc 2.39. Older distributions, musl-based
  systems, and untested hardware are not qualified.
- Paid mining requires an available, unlocked Secret Service (D-Bus secret
  collection). Headless systems and containers may not provide one; an
  encrypted keystore alone is insufficient. Do not delete or reset journals or
  credential-store entries to bypass an integrity or availability failure.
- CUDA/GPU acceleration is not qualified by this release; CPU mining is the
  qualified path.
- Linux state is under `${XDG_CONFIG_HOME:-$HOME/.config}/astatine`. Keep
  configuration, wallets, keystores, journals, and credentials in place. Replace
  only the verified executable.
- Mainnet is never selected implicitly: use `astatine init --network mainnet`
  (or interactively through `astatine init`). A Mainnet paid session requires a fresh `AUTHORIZE REAL INJ`
  approval after Genesis is active. See
  [`MAINNET_INSTALL_AND_UPGRADE.md`](MAINNET_INSTALL_AND_UPGRADE.md).
- Downgrade compatibility is not guaranteed. Keep a recoverable copy of the
  previous binary and a complete state backup.
