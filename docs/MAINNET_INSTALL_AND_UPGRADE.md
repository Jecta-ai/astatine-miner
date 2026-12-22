# Mainnet installation, upgrade, and recovery

This guide is for the **Mainnet** release `v0.1.0-mainnet.6` on Injective EVM
chain `1776`. It covers the complete install path, explicit Mainnet selection,
the real-INJ authorization gate, journal migration and backup, downgrade limits,
and recovery.

> **Do not use the Testnet.9 platform guides for Mainnet.** The repository-root
> `MACOS_ARM64.md`, `LINUX_X86_64.md`, and `WINDOWS_X86_64.md` files are the
> historical `v0.1.0-testnet.9` Testnet guides. Their copy-paste blocks download
> Testnet tags and Testnet assets. Use this guide and the Mainnet platform
> guides:
> [`MAINNET_MACOS_ARM64_INSTALL.md`](MAINNET_MACOS_ARM64_INSTALL.md),
> [`MAINNET_LINUX_X86_64_INSTALL.md`](MAINNET_LINUX_X86_64_INSTALL.md), and
> [`MAINNET_WINDOWS_X86_64_INSTALL.md`](MAINNET_WINDOWS_X86_64_INSTALL.md).

> **Publishing the CLI is not Genesis activation.** Installing this release does
> not activate Genesis, does not change the RevenueController phase, and does
> not authorize real-INJ spending. Genesis is inactive for this deployment, so
> paid work remains blocked even after Mainnet is selected. The operator's
> separate `AUTHORIZE REAL INJ` decision is required for a paid Mainnet session
> after Genesis is active.

The earlier `v0.1.0-mainnet.1` tag remains at commit
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1` but is tagged-but-undrafted: no
draft, release, archive, or attestation exists for it, and it is not moved,
deleted, or supplemented. The `v0.1.0-mainnet.2` tag remains at commit
`ab2de599db49d4caaa275c724d91235ab84f04be`; its draft release (`479002708`) was
never published and is preserved as-is.

Do not use this guide as evidence that a release exists or is published. Verify
the release, its tag, and its immutable status independently before installing.

## 1. Release identity and assets

| Item | Value |
| --- | --- |
| Channel | Mainnet (Injective EVM) |
| Network / chain ID | Injective EVM Mainnet / `1776` |
| Release tag | `v0.1.0-mainnet.6` |
| Package version | `0.1.0-mainnet.6` |
| Repository | `Jecta-ai/astatine-miner` |
| Repository ID | `1454137135` |
| macOS ARM64 archive | `astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz` |
| Linux x86_64 archive | `astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz` |
| Windows x86_64 archive | `astatine-v0.1.0-mainnet.6-windows-x86_64.zip` |
| Checksums | `SHA256SUMS` |
| Provenance record | `release-provenance.json` |
| Signer workflow | `Jecta-ai/astatine-miner/.github/workflows/release.yml` |
| Attestation source ref | `refs/tags/v0.1.0-mainnet.6` |
| Attestation source digest | The lightweight tag's direct commit (verified below) |

Each archive contains exactly five files under one platform root directory:
`astatine` (or `astatine.exe` on Windows), `LICENSE-MIT`,
`THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`. The release also
provides the three archives plus `SHA256SUMS` and `release-provenance.json`.
There is no source archive and no debug archive in the release assets.

## 2. Verify the release identity and download

Installation is authorized only after the release is published and immutable.
Do not install from a draft, a fork, an arbitrary mirror, or an archive alone.

Run each command and stop on any failure or mismatch. The commands below are
for macOS or Linux (bash/zsh). Windows PowerShell equivalents are in
[`MAINNET_WINDOWS_X86_64_INSTALL.md`](MAINNET_WINDOWS_X86_64_INSTALL.md).

```sh
set -euo pipefail
repo=Jecta-ai/astatine-miner
repo_id=1454137135
tag=v0.1.0-mainnet.6
asset=astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz

# 1. Confirm the canonical repository and immutable release.
test "$(gh api "repos/$repo" --jq .id)" = "$repo_id"
gh api "repos/$repo/immutable-releases" --jq .enabled | grep -qx true
test "$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)" = false
test "$(gh release view "$tag" --repo "$repo" --json isImmutable --jq .isImmutable)" = true
gh release verify "$tag" --repo "$repo"
gh release view "$tag" --repo "$repo" --json isDraft,isImmutable,isPrerelease

# 2. Resolve the lightweight tag's direct commit. This is the source digest used
#    by the build-provenance attestation. Compare it with the authenticated
#    release record; an annotated tag object must not be trusted as a commit.
tag_refs="$(git ls-remote "https://github.com/$repo.git" \
  "refs/tags/$tag" "refs/tags/$tag^{}")"
source_commit="$(printf '%s\n' "$tag_refs" | \
  awk -v ref="refs/tags/$tag" '$2 == ref { print $1 }')"
test -n "$source_commit"
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.type)" = commit
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha)" = "$source_commit"
printf '%s\n' "$tag_refs"
printf 'verified source commit: %s\n' "$source_commit"

# 3. Download the exact Mainnet asset, checksums, and provenance record.
base="https://github.com/$repo/releases/download/$tag"
curl --fail --location --proto '=https' --tlsv1.2 --output "$asset" "$base/$asset"
curl --fail --location --proto '=https' --tlsv1.2 --output SHA256SUMS "$base/SHA256SUMS"
curl --fail --location --proto '=https' --tlsv1.2 --output release-provenance.json \
  "$base/release-provenance.json"

# 4. Verify SHA-256 against the release checksum row.
grep -F "  $asset" SHA256SUMS
grep -F "  $asset" SHA256SUMS | shasum -a 256 -c -   # Linux: sha256sum -c -

# 5. Verify the GitHub build-provenance attestation for the archive.
gh attestation verify "./$asset" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-digest "$source_commit" --source-ref "refs/tags/$tag"
```

If the release record supplies a signer workflow, source digest, or source ref
that differs from these values, stop and investigate before installing. The
signer workflow must be the repository's `release.yml` on the exact tag. A
checksum and archive from the same unauthenticated source alone do not
authenticate a publisher. Attestations and checksums do not independently prove
bit-for-bit reproducible compilation or remove administrator trust.

## 3. Inspect and install

### macOS ARM64

The macOS binary is ad-hoc/linker-signed only. It is **not Developer ID signed**
and **not notarized**. Ad-hoc signing is not equivalent to Developer ID signing
or notarization and does not authenticate the publisher. A controlled test on
macOS 26.5.2 observed Gatekeeper deny a quarantined launch of this bare CLI: the
prompt was shown, a denial breadcrumb was written, and the process was
terminated.

The only sanctioned per-application exception is Apple's own UI:

- after a blocked launch, use **System Settings → Privacy & Security → Open
  Anyway** if the operating system offers it; and/or
- **Control-click → Open** for an app-style launch.

Those actions require your separate, explicit decision. Do not disable
Gatekeeper globally, do not strip the quarantine attribute, and do not alter
system policy to force the archive to run. For this non-bundle command-line
executable, the app-centric **Open Anyway** control was not confirmed to be
offered on the tested host. If the supported UI is not offered, use the
source-build fallback in section 12.

Inspect before extracting:

```sh
set -euo pipefail
tar -tzvf "$asset"
```

Require exactly one root directory
`astatine-v0.1.0-mainnet.6-macos-arm64/` containing exactly five regular files:
`astatine` (mode 0755), `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`,
`BUILD-INFO.json`, and `INSTALL.md` (mode 0644). Reject extra, hidden, absolute,
traversal, duplicate, linked, or special-file entries, or any unexpected mode.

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

Require `astatine 0.1.0-mainnet.6` and recheck the installed binary's approved
hash. Keep both license files with your installation records. Inspect
`type -a astatine` and `command -v astatine` for aliases or older copies; use the
full verified path if resolution is ambiguous.

### Linux x86_64

The package baseline is Ubuntu 24.04 x86_64 / glibc 2.39. Other distributions
and musl-based systems are not qualified by this package. Paid mining requires
an available, unlocked Secret Service for the journal key and checkpoint.

```sh
set -euo pipefail
tar -tzvf "$asset"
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

Require `astatine 0.1.0-mainnet.6` and recheck the installed binary's approved
hash. Keep both license files. Do not use `sudo` for extraction or installation.

### Windows x86_64

The package baseline is Windows 11 / Server 2025 x86_64. Older Windows
environments are not qualified by this package. Paid mining requires the
Windows Credential Manager entry for the journal key and checkpoint.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = "Jecta-ai/astatine-miner"
$tag = "v0.1.0-mainnet.6"
$asset = "astatine-v0.1.0-mainnet.6-windows-x86_64.zip"
$root = "astatine-v0.1.0-mainnet.6-windows-x86_64"

$tagRefs = git ls-remote "https://github.com/$repo.git" "refs/tags/$tag" "refs/tags/$tag^{}"
$direct = $tagRefs | Select-String -Pattern "refs/tags/$([regex]::Escape($tag))$"
if (-not $direct) { throw "lightweight tag direct ref missing" }
$sourceCommit = ($direct.Line -split "\s+")[0]
if ($sourceCommit -notmatch "^[0-9a-f]{40}$") { throw "invalid source commit" }
$refType = gh api "repos/$repo/git/ref/tags/$tag" --jq .object.type
if ($refType -ne "commit") { throw "annotated tag rejected: a lightweight tag is required" }
$refSha = gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha
if ($refSha -ne $sourceCommit) { throw "tag ref sha does not match the direct commit" }

tar -tf $asset
$extractDir = "$env:USERPROFILE\astatine-v0.1.0-mainnet.6-windows-x86_64-extract"
if (Test-Path $extractDir) { throw "extraction directory already exists; choose a new empty directory" }
New-Item -ItemType Directory -Path $extractDir | Out-Null
Expand-Archive -Path $asset -DestinationPath $extractDir
$verified = Join-Path $extractDir $root

$destDir = "$env:USERPROFILE\.local\bin"
New-Item -ItemType Directory -Force -Path $destDir | Out-Null
if (Test-Path "$destDir\astatine.exe") { throw "destination already exists; do not overwrite" }
Copy-Item "$verified\astatine.exe" -Destination "$destDir\astatine.exe"
& "$destDir\astatine.exe" --version
& "$destDir\astatine.exe" --help
gh attestation verify "$verified\astatine.exe" --repo $repo `
  --signer-workflow "$repo/.github/workflows/release.yml" `
  --source-digest $sourceCommit --source-ref "refs/tags/$tag"
if ($LASTEXITCODE -ne 0) { throw "binary attestation verification failed" }
```

To use the bare `astatine` command in new terminals, add
`%USERPROFILE%\.local\bin` to the **user** `Path` variable through
System Properties -> Environment Variables and review the existing value first;
otherwise invoke the full installed path shown above.

Require `astatine 0.1.0-mainnet.6` and recheck the installed executable's
approved SHA-256. Keep both license files. These checks do not create or unlock
a wallet, start mining, or contact an RPC endpoint.

## 4. Network selection

Mainnet is never selected implicitly:

- `AppConfig::default()` selects Testnet. A fresh installation starts on
  Testnet.
- Select Mainnet explicitly with `astatine init --network mainnet` (or
  interactively through `astatine init`).
- A Testnet approval does not authorize Mainnet spending.
- A Mainnet approval does not survive a switch away and back; the authorization
  epoch advances and the saved approval is revoked.

Mainnet state is scoped to chain 1776:

| State | Path |
| --- | --- |
| Testnet journal (historical) | `<data-root>/transactions/journal.json` |
| Mainnet journal | `<data-root>/chain-1776/transactions/journal.json` |
| Mainnet archives and locks | under `<data-root>/chain-1776/` |

A Testnet journal, archive, approval, or session is never adopted by a Mainnet
configuration. A chain-1776 journal is never read by a Testnet configuration.

## 5. Verify the deployment before mining

With Mainnet selected and Genesis inactive:

```text
astatine nodes
```

Require all nine miner contracts to report a verified runtime and `WAIT GENESIS`.
A manifest entry without a verified runtime and ABI status blocks paid signing.
`astatine recover` and other read-only reconciliation paths remain available.

## 6. Real-INJ authorization

Paid Mainnet mining requires an explicit per-run authorization phrase:

```text
AUTHORIZE REAL INJ
```

The phrase is required even for a reduced-limit session. It binds the approval
to the selected network and authorization epoch. Genesis eligibility still
blocks paid work while inactive. Do not authorize real INJ before Genesis
activation is confirmed independently.

Automatic AST reward forwarding remains disabled. Verify rewards independently
before any manual transfer.

### Upgrading from v0.1.0-mainnet.5 to v0.1.0-mainnet.6

- Back up existing state and keep the previous binary before replacing it.
- The `.6` release keeps journal schema v10, wallet files, configuration format,
  and spending authorization state unchanged. Existing Mainnet journals and
  reserved exposure are retained without deletion, reset, or migration.
- `finalizeWindow()` uses a 500,000-gas floor with a 30% estimation margin;
  max exposure continues to be charged against the configured session cap.
- Temporary RPC failures (`header not found`, missing block-height results,
  ambiguous read-only JSON-RPC errors, HTTP 429/5xx, timeouts) are retried
  automatically per node with bounded backoff and jitter, and transient
  dashboard states restore automatically. Genuine safety/terminal conditions
  remain visible and require the documented operator action.
- Do not delete or edit the journal to clear a recovery state; `astatine
  recover` remains read-only and reserved exposure is never silently released.

## 7. Journal migration (Testnet v9 to v10)

- A Testnet journal written by a v9 binary is upgraded in place to v10 on first
  open.
- The step changes the schema version and preserves existing entries, counters,
  transaction hashes, and receipt evidence. The optional priority-fee quote is
  written only for new nonzero-tip entries; zero-tip entries omit the quote and
  reconstruct exactly.
- A prior binary that uses `deny_unknown_fields` will reject a v10 journal or
  archive entry containing the new field. Downgrade is therefore not guaranteed.
- Back up the v9 journal before the first open. There is no supported in-place
  rollback after the upgrade.
- A Mainnet installation has no legacy journal. A schema-8-and-earlier journal
  presented in a Mainnet scope is refused before migration or checkpoint
  creation, because no legitimate pre-v9 Mainnet journal exists and an
  unanchored approval could bypass the real-INJ phrase.
- A schema-9 journal in a Mainnet scope is accepted only after the
  credential-store checkpoint and HMAC authenticate, and no legitimate Mainnet
  v9 journal exists.

## 8. Downgrade limitations

- Downgrade compatibility is not guaranteed.
- A v10 journal may be unreadable by an earlier binary.
- Restoring an older binary does not restore an older journal, and restoring an
  older journal without its matching credential-store anchor fails closed.
- Keep both the previous binary and a complete state backup until the new
  version is verified in operation.

## 9. Recovery and reserved liabilities

`astatine recover` is read-only. It never signs or broadcasts, and it does not
clear a reserved liability without evidence.

- A confirmed on-chain receipt settles the original journal entry.
- A transaction dropped from the txpool remains reserved; the nonce and maximum
  exposure stay accounted.
- If no receipt ever exists, an operator-assisted wallet action at the reserved
  nonce can unblock the wallet, but the original entry and its reserved exposure
  remain. The CLI has no supported clearing command for that entry.
- A retained priority-fee quote is used to reconstruct a new nonzero-tip
  transaction deterministically. The reconstruction is replayed only when the
  re-signed hash matches the journaled transaction hash.
- Raw signed bytes are not stored. A journal or backup reader cannot broadcast
  a persisted ready-to-broadcast artifact.
- A legacy nonzero-tip entry without the quote remains fail-closed and requires
  manual recovery. This residual is accepted only for genuine legacy schema-v1
  transactions that cannot occur in a fresh Mainnet installation.

## 10. Incident notes

- A network change is transactional. A cancelled or failed `init` switch does
  not mutate the previous network's journal or its approval.
- An interrupted target-network transition is resolved before a new approval is
  requested.
- Network changes are blocked while an unresolved legacy liability exists.
- Preserve journals and credential-store entries for diagnosis. Do not delete or
  reset them.

## 11. State and upgrade behavior

- Back up existing state before running any new binary:
  - the Testnet journal (`<data-root>/transactions/journal.json`), its archives,
    and the matching OS credential-store entry;
  - any Mainnet state under `<data-root>/chain-1776/` if it already exists;
  - `config.toml` and the wallet/keystore material.
- Keep a recoverable copy of the previous binary.
- Stop the miner before replacing the executable.
- Replace only the binary. Do not overwrite, delete, reinitialize, or migrate
  state files to satisfy a new binary.
- The journal is authenticated but not encrypted. The HMAC key and checkpoint
  live in the OS credential store. Copying only `journal.json`, moving the data
  root, or changing `XDG_CONFIG_HOME` fails closed.

## 12. Source-build fallback (macOS Gatekeeper)

If Apple's per-application exception UI is not offered for this bare CLI, build
from the exact tag instead of forcing the quarantined download to run. Build
only on a host you trust, with the pinned toolchain from `rust-toolchain.toml`
(`1.94.1`):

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

Require `astatine 0.1.0-mainnet.6`. A locally built binary is not a
quarantined download, but source-build provenance is still your own local
build; it is not a substitute for the release attestation. Keep the source
checkout at the exact tag and record the build output hash. Do not disable
Gatekeeper or remove quarantine from the release archive.
