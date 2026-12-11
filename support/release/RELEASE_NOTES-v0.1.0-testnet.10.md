# Astatine Miner v0.1.0-testnet.10 — Testnet prerelease candidate (UNRELEASED)

> **Release-candidate prep only.** No `v0.1.0-testnet.10` tag exists, no
> release has been created or published, and no digests below are filled
> in. Every `TO-BE-RECORDED` marker must be completed at cut time, and
> the release blockers in this file must be cleared, before any draft may
> be created. Publication is not authorized by this record.

Testnet prerelease candidate with native binaries for macOS ARM64, Linux
x86_64, and Windows x86_64. Draft-only when created; publication requires
separate owner authorization plus all release controls.

## New in this candidate vs `v0.1.0-testnet.9`

- Managed bounded paid sessions: `mine --max-duration-secs 60..=86400`,
  `--max-spend-inj` (floored to cents, `<=` configured per-run ceiling,
  `approved=min(max-spend,ceiling)`), and `--output-json` (sessions-v1
  report path). Wall-clock bound enforced via `ShutdownRequest` +
  `race_with_shutdown` + `finalize`; financial exposure enforced via the
  miner's authoritative `RunSessionBudget` + `validate` +
  `authorize_exposure`. No second wallet/signer/engine; no PoW,
  contract, or tokenomics changes.
- `bounded_run` capability advertisement in `capabilities --json`
  (`operator_only`, spending + explicit-output-file + controlling-terminal
  unlock requirements). Published `.9` predates these flags and fails
  closed by absence, never by banner.
- Wallet-unlock-complete marker: after a successful interactive unlock in
  a bounded run the miner prints the fixed public line
  `ASTATINE_WALLET_UNLOCK_COMPLETE` to stderr (no secrets, amounts, or
  addresses). The Kit daemon watches the miner PTY for exactly this line.
- `sessions-v1` report: schema/version, base-unit integers, confirmed vs
  pending vs RPC-reported vs unavailable distinguished, authorized vs
  settled spend distinguished (`inj_spent_incl_gas_wei` is authorized
  exposure; settled spend stays null in this slice).

## Deployment identity

The Testnet deployment is unchanged from `.8`/`.9` (no new deployment,
no contract change, no on-chain finalization performed for this record):

| Item | Value |
| --- | --- |
| Chain ID | 1439 |
| AST token | `0x32F22e020C9d76B64e3019034283Ac6392Af5c4d9` |
| Token decimals | 9 |
| Mining nodes | nine ordered mining nodes, unchanged |
| Initial reward | 1,380 AST per 180-second window |
| Submission fee | 0.003 INJ |

No new chain observation was performed for `.10`; the `.8` evidence is
reused by reference exactly as in the `.9` record.

## Release authorization and security status

No owner authorization exists for `v0.1.0-testnet.10`. The `.9`
owner-authorized draft-only intent (2026-12-01) is historical and does
not extend to this candidate.

Release blockers (all must clear before any draft):

- `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5` via the inactive Alloy
  k256 0.13 graph) remains unfixed: no semver-compatible fix exists in
  the offline dependency set (the only newer k256 present, 0.14.0, has
  no released Alloy release built on it here). Upgrade path: a released
  Alloy update to k256 0.14, coupled exact-pin upgrades, and a full
  unignored `cargo audit` pass. Until then, unignored audit fails and no
  release may proceed. This is a blocker, not an acceptance.
- Tag `v0.1.0-testnet.10` on the exact cut commit: TO-BE-RECORDED.
- Immutable release (`isImmutable: true`), release id: TO-BE-RECORDED.
- Per-asset sizes/digests: TO-BE-RECORDED (recorded only from the
  published immutable release, never from local builds).
- Build provenance attestations binding every asset to the pinned
  release workflow: TO-BE-RECORDED.
- `SHA256SUMS` verified through attestation first, then `sha256sum -c`:
  TO-BE-RECORDED.

Five unmaintained advisories remain informational warnings with no
severity and are not accepted. No audit-clean, binary-absence, or
non-exploitability claim is made.

## Downloads

| Platform | Archive | Binary |
|---|---|---|
| macOS ARM64 | `astatine-v0.1.0-testnet.10-macos-arm64.tar.gz` | `astatine` |
| Linux x86_64 | `astatine-v0.1.0-testnet.10-linux-x86_64.tar.gz` | `astatine` |
| Windows x86_64 | `astatine-v0.1.0-testnet.10-windows-x86_64.zip` | `astatine.exe` |

Additional assets:

- `SHA256SUMS`
- `release-provenance.json`

The release body is this notes file.

Each binary archive contains exactly five files: the binary, `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`.

Digests and sizes: TO-BE-RECORDED from the immutable release only.
Verify the exact asset inventory and digests against the authenticated
release record. Binaries are format-validated per target (Mach-O ARM64,
ELF x86_64, PE x86-64).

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
- Journals are not automatically repaired or migrated across versions. Do not delete or reset journals; preserve them and follow the recovery guidance.
- Bounded runs require the `bounded_run` capability advertisement; a miner binary without it fails closed before any spend.

## Release controls

The protected release workflow builds the platform archives and creates a verified draft only; it does not publish. Publication remains a separate manual step after the exact tag, exact-commit CI, protected-environment, attestation, and immutable-release checks. The protected environment uses the documented owner self-approval configuration; no independent review, separate approver, or legal clearance is claimed. Final release controls remain outstanding and publication is not authorized by this record.

## Compatibility and safety

- Testnet only. Mainnet transaction signing is disabled.
- Proof submissions and finalization consume INJ fees and gas and do not guarantee rewards. The bundled Testnet submission fee is 0.003 INJ.
- macOS: ad-hoc signature only; not Developer ID signed or notarized.
- Linux: Ubuntu 24.04 / glibc baseline. Paid mining requires an available, unlocked Secret Service.
- Windows: install to a user-owned directory without elevation. The packaged executable is validated as an x86-64 PE binary. GPU operation on Windows is unqualified; CPU mining is the qualified path.
- No separate vendor or operating-system code-signing signature is claimed. Stop the miner before replacing the binary and preserve configuration, wallets, credentials, journals, and transaction archives.
