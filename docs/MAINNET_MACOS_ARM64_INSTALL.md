# Mainnet macOS ARM64 manual installation

**Channel: Mainnet (Injective EVM chain 1776).** This guide installs
`v0.1.0-mainnet.6`. It is not Testnet guidance.

> **Do not use `MACOS_ARM64.md` for a Mainnet install.** That file is the
> historical Testnet.9 guide; its copy-paste block downloads
> Testnet assets. Use this guide instead.

> **Publishing this CLI release is not Genesis activation.** Genesis is
> inactive for this deployment. Installing or running the CLI does not
> activate Genesis, change the RevenueController phase, or authorize real-INJ
> spending.

## Release identity

| Item | Value |
| --- | --- |
| Release tag | `v0.1.0-mainnet.6` |
| Package version | `0.1.0-mainnet.6` |
| Archive | `astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz` |
| Archive root | `astatine-v0.1.0-mainnet.6-macos-arm64/` |
| Binary | `astatine` |
| Repository | `Jecta-ai/astatine-miner` |
| Repository ID | `1454137135` |
| Signer workflow | `Jecta-ai/astatine-miner/.github/workflows/release.yml` |
| Source ref | `refs/tags/v0.1.0-mainnet.6` |

Install only after the release is published and immutable. The macOS binary is
ad-hoc/linker-signed only; it is **not Developer ID signed** and **not notarized**.

## Download and verify

Run each command and stop on any failure.

```sh
set -euo pipefail
repo=Jecta-ai/astatine-miner
repo_id=1454137135
tag=v0.1.0-mainnet.6
asset=astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz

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
grep -F "  $asset" SHA256SUMS | shasum -a 256 -c -

gh attestation verify "./$asset" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-digest "$source_commit" --source-ref "refs/tags/$tag"
```

Compare the source commit, signer workflow, archive name, and SHA-256 digest with
the authenticated release record. Stop on any mismatch. A checksum and archive
from the same unauthenticated source alone do not authenticate a publisher.

## Inspect and install

```sh
set -euo pipefail
tar -tzvf "$asset"
```

Require exactly one root directory
`astatine-v0.1.0-mainnet.6-macos-arm64/` containing exactly five regular files:
`astatine` (0755), `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`,
and `INSTALL.md` (0644). Reject extra, hidden, absolute, traversal, duplicate,
linked, or special-file entries, or any unexpected mode.

```sh
set -euo pipefail
mkdir -m 700 "$HOME/astatine-v0.1.0-mainnet.6-macos-arm64"
tar -xzf "$asset" -C "$HOME/astatine-v0.1.0-mainnet.6-macos-arm64"
verified="$HOME/astatine-v0.1.0-mainnet.6-macos-arm64/astatine-v0.1.0-mainnet.6-macos-arm64"
codesign --verify --strict --verbose=4 "$verified/astatine"
codesign -dv --verbose=4 "$verified/astatine" 2>&1 | grep -E 'flags|Signature|TeamIdentifier'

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
keep the license notices. Do not use `sudo`. For zsh, add only one reviewed
`export PATH="$HOME/.local/bin:$PATH"` line to `~/.zshrc` if needed.

## Gatekeeper and code-signing status

`codesign` reports `flags=0x20002(adhoc,linker-signed)` and
`Signature=adhoc`; `TeamIdentifier` is not set. This is not Developer ID signing
and not notarization. `spctl` rejects the binary, and a quarantined launch can
be denied.

A controlled test on macOS 26.5.2 observed the Gatekeeper prompt, a denial
breadcrumb, and process termination for a quarantined copy of this bare CLI. The
binary is not a bundle (`bundle_id: NOT_A_BUNDLE`). The only sanctioned
per-application exception is Apple's UI:

- after a blocked launch, use **System Settings → Privacy & Security → Open
  Anyway** if the operating system offers it; and/or
- **Control-click → Open** for an app-style launch.

Those actions require your separate, explicit decision. Do not disable Gatekeeper globally, do not strip the quarantine attribute, and do not alter system policy. On the tested host, the app-centric **Open Anyway** control was not confirmed to be offered for this non-bundle CLI. If it is not offered, use the source-build fallback below.

### Source-build fallback

```sh
set -euo pipefail
git clone https://github.com/Jecta-ai/astatine-miner.git
cd astatine-miner
git checkout v0.1.0-mainnet.6
test "$(git rev-parse HEAD)" = "$(git rev-parse 'v0.1.0-mainnet.6^{}')"
cargo build --locked --release
./target/release/astatine --version
./target/release/astatine --help
```

Require `astatine 0.1.0-mainnet.6`. A locally built binary is not a quarantined
download, but it is your own local build, not a substitute for the release
attestation.

## Platform limits and state

- Baseline: Apple Silicon (ARM64) on macOS 11.0 or newer. Older Intel Macs and
  untested macOS/GPU combinations are not qualified.
- No installer, privileged helper, or system modification is performed.
- macOS state is under `~/Library/Application Support/Astatine`; the journal
  authentication key and checkpoint use macOS Keychain.
- Keep configuration, wallets, keystores, journals, and Keychain entries in
  place. Replace only the verified executable.
- CUDA/GPU operation is not qualified by this release.
- Mainnet is never selected implicitly: use `astatine init --network mainnet`
  (or interactively through `astatine init`). A Mainnet paid session requires a fresh `AUTHORIZE REAL INJ`
  approval after Genesis is active. See
  [`MAINNET_INSTALL_AND_UPGRADE.md`](MAINNET_INSTALL_AND_UPGRADE.md).
- Downgrade compatibility is not guaranteed. Keep a recoverable copy of the
  previous binary and a complete state backup.
