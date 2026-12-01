# Astatine Miner v0.1.0-testnet.9 — Testnet prerelease

Testnet prerelease candidate with native binaries for macOS ARM64, Linux x86_64, and Windows x86_64. The `.9` release intent is recorded as draft-only: publication is not authorized and final release controls remain outstanding. The protected workflow may create a draft; no published release is created by this record.

## Highlights

- Decouples finalization liveness from receipt observation, so an unobserved finalization receipt no longer stalls finalization of the next window.
- Bounds identical replay to the exact journaled signed bytes; a finalization whose journaled window has since advanced is refused automatically and reported as a manual-recovery liability instead of being broadcast against a different window.
- Surfaces head-of-line wallet blockage in the dashboard as `MANUAL WALLET RECOVERY` and `WALLET NONCE WAIT` instead of leaving it implicit.
- Adds two-miner and restart-recovery coverage for the finalization path, including crash-path and byte-for-byte restart reconstruction tests.
- Selects the patched `rustix 1.1.6` in the lockfile, which resolves `RUSTSEC-2026-0486` without adding a suppression.
- Retains the `.8` Testnet deployment identity unchanged; this candidate records no new deployment and performs no on-chain finalization.
- Records the `.9` release intent as draft-only and limits the `.9` advisory acceptance to `RUSTSEC-2026-0387`. The `.8` release records remain preserved as history and are not extended or reused.

## Deployment identity

The bundled Testnet manifest is unchanged from `v0.1.0-testnet.8`:

| Item | Value |
| --- | --- |
| Chain ID | 1439 |
| AST token | `0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9` |
| Token decimals | 9 |
| Mining nodes | nine ordered mining nodes, unchanged |
| Initial reward | 1,380 AST per 180-second window |
| Retarget interval | 120 windows |
| Submission fee | 0.003 INJ |

No new deployment, contract change, or on-chain finalization was performed for `.9`, and the `.8` manifest under `deployments/` is unchanged. The `.8` read-only chain observation and source-provenance evidence are reused by reference; no new chain observation was performed for `.9`. No PoW, contract, GPU, wallet, or Testnet economics behavior changes are included. See `SOURCE_PROVENANCE-v0.1.0-testnet.8.md` and `SOURCE_PROVENANCE-v0.1.0-testnet.9.md`.

## Release authorization and security status

The `v0.1.0-testnet.9` release intent was recorded on 2026-12-01 for `v0.1.0-testnet.9` only, under the documented owner self-approval policy. It is draft-only: publication is not authorized, final release controls remain outstanding, and no independent review, separate approver, or legal clearance is claimed.

For `v0.1.0-testnet.9` only, the recorded advisory acceptance covers `RUSTSEC-2026-0387` and no other advisory. Its limitations are:

- An unignored `cargo audit` still fails on `RUSTSEC-2026-0387` for the optional `crypto-bigint 0.5.5` lock entry.
- `crypto-bigint 0.5.5` is absent from the three intended release-target graphs (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `x86_64-pc-windows-msvc`), which select `crypto-bigint 0.7.9`, but graph absence is not binary absence and non-exploitability is not claimed.
- `RUSTSEC-2026-0486` is resolved by `rustix 1.1.6`, is not part of this acceptance, and has no suppression.
- The `.7` and `.8` acceptances remain scoped to their releases and are not extended or reused.
- This acceptance does not authorize publication or mainnet, and does not waive provenance, exact-commit CI, tag, environment, attestation, or human-approval controls.

Five unmaintained advisories are disclosed as informational warnings with no severity: `RUSTSEC-2026-0543` (`chrono`), `RUSTSEC-2024-0388` (`derivative`), `RUSTSEC-2026-0370` (`zvariant`), `RUSTSEC-2026-0372` (`zvariant_derive`), and `RUSTSEC-2026-0371` (`zbus_names`). They are not accepted advisories and do not change the audit exit status. No audit-clean status, binary absence, or non-exploitability is claimed for any advisory.

## Downloads

| Platform | Archive | Binary |
|---|---|---|
| macOS ARM64 | `astatine-v0.1.0-testnet.9-macos-arm64.tar.gz` | `astatine` |
| Linux x86_64 | `astatine-v0.1.0-testnet.9-linux-x86_64.tar.gz` | `astatine` |
| Windows x86_64 | `astatine-v0.1.0-testnet.9-windows-x86_64.zip` | `astatine.exe` |

Additional assets:

- `SHA256SUMS`
- `release-provenance.json`

The release body is this notes file.

Each binary archive contains exactly five files: the binary, `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`.

Verify the exact asset inventory and digests against the authenticated release record. Binaries are format-validated per target (Mach-O ARM64, ELF x86_64, PE x86-64).

## Install

See the platform guides before downloading or running anything:

- macOS ARM64: `MACOS_ARM64.md`
- Linux x86_64: `LINUX_X86_64.md`
- Windows x86_64: `WINDOWS_X86_64.md`

Verify `SHA256SUMS`, the GitHub build-provenance attestations for the exact tag, and the release immutable status before installing. Never trust an archive alone.

## Known limitations

- A finalization that is dropped from the txpool after its window advanced is refused replay. Its reserved exposure remains charged, it holds the wallet nonce, and resolution requires manual wallet recovery.
- Higher-nonce intents can be stranded behind such a blockage. No intent is cancelled, replaced, or re-signed with different parameters.
- Restart reconstruction assumes a zero historical priority fee because the journal does not retain the original quote. A journaled finalization signed with a nonzero historical tip fails the hash comparison and requires manual recovery rather than substituting different bytes.
- Inclusion remains subject to the txpool race; an accepted broadcast is not proof of inclusion.
- `.8` journals are not automatically repaired. Do not delete or reset journals; preserve them and follow the recovery guidance.

## Release controls

The protected release workflow builds the platform archives and creates a verified draft only; it does not publish. Publication remains a separate manual step after the exact tag, exact-commit CI, protected-environment, attestation, and immutable-release checks. The protected environment uses the documented owner self-approval configuration; no independent review, separate approver, or legal clearance is claimed. Final release controls remain outstanding and publication is not authorized by this record.

## Compatibility and safety

- Testnet only. Mainnet transaction signing is disabled.
- Proof submissions and finalization consume INJ fees and gas and do not guarantee rewards. The bundled Testnet submission fee is 0.003 INJ.
- macOS: ad-hoc signature only; not Developer ID signed or notarized.
- Linux: Ubuntu 24.04 / glibc baseline. Paid mining requires an available, unlocked Secret Service.
- Windows: install to a user-owned directory without elevation. The packaged executable is validated as an x86-64 PE binary. GPU operation on Windows is unqualified; CPU mining is the qualified path.
- No separate vendor or operating-system code-signing signature is claimed. Stop the miner before replacing the binary and preserve configuration, wallets, credentials, journals, and transaction archives.
