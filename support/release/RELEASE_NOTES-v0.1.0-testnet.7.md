# Astatine Miner v0.1.0-testnet.7 — Testnet prerelease

Testnet prerelease with native binaries for macOS ARM64, Linux x86_64, and Windows x86_64, targeting the final Injective Testnet deployment.

## Highlights

- Pins the bundled Testnet manifest to the deployed contract revision: the AST token at `0x8D1d98b79C45e59fF69b38E1162977B1329e7D86` (9 decimals, 3,000,000,000,000,000 base units), nine ordered mining nodes, the genesis coordinator, runtime code hashes, deployment transactions and blocks, and a reference snapshot.
- Records Testnet mining economics of 1,380 AST initial reward per 180-second window with a 5-window retarget interval and a 0.003 INJ submission fee.
- Updates the `url` crate to 2.5.9, with `form_urlencoded` 1.2.3, to remediate RUSTSEC-2026-0592.
- Retains per-target exact archive layouts with deterministic timestamps and file modes, including the single-slash Windows archive member handling introduced for the previous candidate.

## Downloads

| Platform | Archive | Binary |
|---|---|---|
| macOS ARM64 | `astatine-v0.1.0-testnet.7-macos-arm64.tar.gz` | `astatine` |
| Linux x86_64 | `astatine-v0.1.0-testnet.7-linux-x86_64.tar.gz` | `astatine` |
| Windows x86_64 | `astatine-v0.1.0-testnet.7-windows-x86_64.zip` | `astatine.exe` |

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

The protected release uses the documented owner self-approval policy: the owner account is the sole required reviewer, self-review prevention is intentionally disabled, and administrator bypass is disabled. This reduces separation of duties; no independent review, separate approver, legal clearance, or final release-control completion is claimed. Publication is manual and remains outside the draft workflow.

## Compatibility and safety

- Testnet only. Mainnet transaction signing is disabled.
- Proof submissions and finalization consume INJ fees and gas and do not guarantee rewards. The bundled Testnet submission fee is 0.003 INJ.
- macOS: ad-hoc signature only; not Developer ID signed or notarized.
- Linux: Ubuntu 24.04 / glibc baseline. Paid mining requires an available, unlocked Secret Service.
- Windows: install to a user-owned directory without elevation. The packaged executable is validated as an x86-64 PE binary. GPU operation on Windows is unqualified; CPU mining is the qualified path.
- No separate vendor or operating-system code-signing signature is claimed. Stop the miner before replacing the binary and preserve configuration, wallets, credentials, journals, and transaction archives.
