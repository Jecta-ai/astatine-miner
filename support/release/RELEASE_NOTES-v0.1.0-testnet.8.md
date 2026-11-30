# Astatine Miner v0.1.0-testnet.8 — Testnet prerelease

Testnet prerelease candidate with native binaries for macOS ARM64, Linux x86_64, and Windows x86_64. The candidate is prepared for a verified draft release and has not been published.

## Highlights

- Pins the bundled Testnet manifest to the deployed contract revision: the AST token at `0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9` (9 decimals, 3,000,000,000,000,000 base units), nine ordered mining nodes, the genesis coordinator, runtime code hashes, deployment transactions and blocks, and a reference snapshot.
- Records Testnet mining economics of 1,380 AST initial reward per 180-second window with a 120-window retarget interval and a 0.003 INJ submission fee.
- At reference block 151039510, all nine `.8` mining windows were expired in a read-only observation; no transaction was signed or sent, and no finalization is performed or claimed.
- Advances the release identity to `0.1.0-testnet.8` and updates the protected draft workflow, archive allowlist, validators, and installation guides to the exact `v0.1.0-testnet.8` tag.
- Records the .8 release intent as draft-only: publication is not authorized, final release controls remain outstanding, and the .8 risk decision is reserved for a future human release gate.
- Retains the .7 release notes, source provenance, authorization record, and advisory disposition as immutable history; the .7 authorization and risk acceptance are not extended to .8.
- Retains per-target exact archive layouts with deterministic timestamps and file modes, including the single-slash Windows archive member handling.

## Security review status

- `RUSTSEC-2026-0387` remains under the existing guarded exception for the optional `crypto-bigint 0.5.5` lock entry. The active dependency graph uses `crypto-bigint 0.7.9`; an unignored `cargo audit` still reports the advisory. The owner accepted the documented residual risk for `v0.1.0-testnet.8` only, with the existing no-suppression and non-audit-clean limitations recorded; no new suppression is added by this candidate.
- `RUSTSEC-2026-0486` is disclosed for `rustix 1.1.5`, which is selected on Unix through `crossterm 0.29.0` and `tempfile 3.27.0`. The advisory covers the `rustix::fs` extended-attribute functions with a zero-length buffer; the patched release line is `>=1.1.6`. The same scoped `.8` acceptance covers the documented residual risk. This candidate does not suppress the advisory or change the dependency set, and no audit-clean status is claimed.

## Downloads

| Platform | Archive | Binary |
|---|---|---|
| macOS ARM64 | `astatine-v0.1.0-testnet.8-macos-arm64.tar.gz` | `astatine` |
| Linux x86_64 | `astatine-v0.1.0-testnet.8-linux-x86_64.tar.gz` | `astatine` |
| Windows x86_64 | `astatine-v0.1.0-testnet.8-windows-x86_64.zip` | `astatine.exe` |

Additional files:

- `SHA256SUMS`
- `release-provenance.json`
- `release-notes.md` (this file)

Each binary archive contains exactly five files: the binary, `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`.

Verify the exact asset inventory and digests against the authenticated release record. Binaries are format-validated per target (Mach-O ARM64, ELF x86_64, PE x86-64).

## Install

See the platform guides before downloading or running anything:

- macOS ARM64: `MACOS_ARM64.md`
- Linux x86_64: `LINUX_X86_64.md`
- Windows x86_64: `WINDOWS_X86_64.md`

Verify `SHA256SUMS`, the GitHub build-provenance attestations for the exact tag, and the release immutable status before installing. Never trust an archive alone.

## Release controls

The protected release workflow builds the platform archives and creates a verified draft only; it does not publish. Publication remains a separate manual step after the exact tag, exact-commit CI, protected-environment, attestation, and immutable-release checks. The protected environment uses the documented owner self-approval configuration; no independent review, separate approver, or legal clearance is claimed.

## Compatibility and safety

- Testnet only. Mainnet transaction signing is disabled.
- Proof submissions and finalization consume INJ fees and gas and do not guarantee rewards. The bundled Testnet submission fee is 0.003 INJ.
- macOS: ad-hoc signature only; not Developer ID signed or notarized.
- Linux: Ubuntu 24.04 / glibc baseline. Paid mining requires an available, unlocked Secret Service.
- Windows: install to a user-owned directory without elevation. The packaged executable is validated as an x86-64 PE binary. GPU operation on Windows is unqualified; CPU mining is the qualified path.
- No separate vendor or operating-system code-signing signature is claimed. Stop the miner before replacing the binary and preserve configuration, wallets, credentials, journals, and transaction archives.
