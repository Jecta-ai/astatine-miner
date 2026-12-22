# Mainnet Windows x86_64 manual installation

**Channel: Mainnet (Injective EVM chain 1776).** This guide installs
`v0.1.0-mainnet.6` on Windows x86_64. It is not Testnet guidance.

> **Do not use `WINDOWS_X86_64.md` for a Mainnet install.** That file is the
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
| Archive | `astatine-v0.1.0-mainnet.6-windows-x86_64.zip` |
| Archive root | `astatine-v0.1.0-mainnet.6-windows-x86_64/` |
| Binary | `astatine.exe` |
| Repository | `Jecta-ai/astatine-miner` |
| Repository ID | `1454137135` |
| Signer workflow | `Jecta-ai/astatine-miner/.github/workflows/release.yml` |
| Source ref | `refs/tags/v0.1.0-mainnet.6` |

Install only after the release is published and immutable. The Windows binary
does not carry a vendor OS code-signing signature; verify the release checksum
and GitHub build-provenance attestation as described below.

## Download and verify

Run each command and stop on any failure. Use PowerShell 7 or Windows
PowerShell 5.1 with `gh` and `git` installed.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = "Jecta-ai/astatine-miner"
$repoId = 1454137135
$tag = "v0.1.0-mainnet.6"
$asset = "astatine-v0.1.0-mainnet.6-windows-x86_64.zip"

if ((gh api "repos/$repo" --jq .id) -ne $repoId) { throw "repository id mismatch" }
if ((gh api "repos/$repo/immutable-releases" --jq .enabled) -ne "true") { throw "immutable releases are not enabled" }
if ((gh release view $tag --repo $repo --json isDraft --jq .isDraft) -ne "false") { throw "release is still a draft" }
if ((gh release view $tag --repo $repo --json isImmutable --jq .isImmutable) -ne "true") { throw "release is not immutable" }
gh release verify $tag --repo $repo
if ($LASTEXITCODE -ne 0) { throw "gh release verify failed" }
gh release view $tag --repo $repo --json isDraft,isImmutable,isPrerelease

# Resolve the lightweight tag's direct commit from git, not from a tag object.
$tagRefs = git ls-remote "https://github.com/$repo.git" "refs/tags/$tag" "refs/tags/$tag^{}"
$direct = $tagRefs | Select-String -Pattern "refs/tags/$([regex]::Escape($tag))$"
if (-not $direct) { throw "lightweight tag direct ref missing" }
$sourceCommit = ($direct.Line -split "\s+")[0]
if ($sourceCommit -notmatch "^[0-9a-f]{40}$") { throw "invalid source commit" }
$refType = gh api "repos/$repo/git/ref/tags/$tag" --jq .object.type
if ($refType -ne "commit") { throw "annotated tag rejected: a lightweight tag is required" }
$refSha = gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha
if ($refSha -ne $sourceCommit) { throw "tag ref sha does not match the direct commit" }
Write-Host "verified source commit: $sourceCommit"

$base = "https://github.com/$repo/releases/download/$tag"
curl.exe --fail --location --proto "=https" --tlsv1.2 --output $asset "$base/$asset"
curl.exe --fail --location --proto "=https" --tlsv1.2 --output SHA256SUMS "$base/SHA256SUMS"
curl.exe --fail --location --proto "=https" --tlsv1.2 --output release-provenance.json "$base/release-provenance.json"

$row = Select-String -Path SHA256SUMS -Pattern "  $asset" -SimpleMatch | Select-Object -First 1
if (-not $row) { throw "checksum row missing for $asset" }
$expected = ($row.Line -split "\s+")[0].ToLowerInvariant()
$actual = (Get-FileHash ".\$asset" -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $expected) { throw "SHA256 mismatch for $asset" }

gh attestation verify ".\$asset" --repo $repo `
  --signer-workflow "$repo/.github/workflows/release.yml" `
  --source-digest $sourceCommit --source-ref "refs/tags/$tag"
if ($LASTEXITCODE -ne 0) { throw "archive attestation verification failed" }
```

Compare the source commit, signer workflow, archive name, and SHA-256 digest with
the authenticated release record. Stop on any mismatch.

## Inspect and install

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$tag = "v0.1.0-mainnet.6"
$asset = "astatine-v0.1.0-mainnet.6-windows-x86_64.zip"
$root = "astatine-v0.1.0-mainnet.6-windows-x86_64"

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

Require `astatine 0.1.0-mainnet.6`. Recheck the installed executable's
SHA-256 and keep the license notices. Do not run with elevation.

The ZIP must contain exactly one root directory
`astatine-v0.1.0-mainnet.6-windows-x86_64/` with exactly five entries:
`astatine.exe`, `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and
`INSTALL.md`. The archive records Unix-style modes (`astatine.exe` 0755, the
other four 0644) as packaging metadata; Windows applies its own ACLs. Reject
extra, hidden, absolute, traversal, duplicate, linked, or special-file entries.

## Platform limits and state

- Baseline: Windows 11 / Server 2025 x86_64. Older Windows environments are not
  qualified by this package.
- Paid mining requires the Windows Credential Manager entry for the journal
  authentication key and checkpoint. An encrypted keystore alone is
  insufficient. Do not delete or reset journals or credential-store entries to
  bypass an integrity or availability failure.
- CUDA/GPU operation is not qualified by this release; CPU mining is the
  qualified path.
- Windows state is under `%APPDATA%\Astatine`. Keep configuration, wallets,
  keystores, journals, and credentials in place. Replace only the verified
  executable.
- Mainnet is never selected implicitly: use `astatine init --network mainnet`
  (or interactively through `astatine init`). A Mainnet paid session requires a fresh `AUTHORIZE REAL INJ`
  approval after Genesis is active. See
  [`MAINNET_INSTALL_AND_UPGRADE.md`](MAINNET_INSTALL_AND_UPGRADE.md).
- Downgrade compatibility is not guaranteed. Keep a recoverable copy of the
  previous binary and a complete state backup.
