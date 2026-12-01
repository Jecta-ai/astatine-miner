# Astatine Miner v0.1.0-testnet.9 — Testnet prerelease

Testnet prerelease source candidate prepared for macOS ARM64, Linux x86_64, and Windows x86_64 builds. Protected release packaging remains gated: no `.9` tag, draft, or publication exists, and no `.9` release authorization is recorded.

## Highlights

- Decouples finalization liveness from receipt observation, so an unobserved finalization receipt no longer stalls finalization of the next window.
- Bounds identical replay to the exact journaled signed bytes; a finalization whose journaled window has since advanced is refused automatically and reported as a manual-recovery liability instead of being broadcast against a different window.
- Surfaces head-of-line wallet blockage in the dashboard as `MANUAL WALLET RECOVERY` and `WALLET NONCE WAIT` instead of leaving it implicit.
- Adds two-miner and restart-recovery coverage for the finalization path, including crash-path and byte-for-byte restart reconstruction tests.
- Selects the patched `rustix 1.1.6` in the lockfile, which resolves `RUSTSEC-2026-0486` without adding a suppression.
- Retains the `.8` Testnet deployment identity unchanged; this candidate records no new deployment and performs no on-chain finalization.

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

No new deployment, contract change, or on-chain finalization was performed for `.9`, and the `.8` manifest under `deployments/` is unchanged. No PoW, contract, GPU, wallet, or Testnet economics behavior changes are included. Deployment evidence remains the recorded `.8` evidence; see `SOURCE_PROVENANCE-v0.1.0-testnet.8.md` and `SOURCE_PROVENANCE-v0.1.0-testnet.9.md`.

## Release controls

- This is a prepared candidate only. No tag, draft release, or publication is created by this record, and nothing here claims that a release exists.
- `.9` release intent and `.9` advisory acceptance are not recorded. `support/release/distribution-inventory.json`, `tests/fixtures/PROVENANCE.json`, and `support/release/gate.py` intentionally remain the owner-authorized `.8` record. `support/release/build-release.py` also remains `.8`-bound, so a `.9` packaging run fails at both the gate and the packager until an owner-authorized `.9` update.
- A protected `.9` release run must therefore fail closed at the release gate until the owner records `.9` release intent and the `.9` advisory decision.

## Security review status

- A protected `.9` release would use the repository's documented owner self-approval configuration: the owner account (`emyrinj`, immutable numeric GitHub id `86115037`) may be both reviewer and deployment initiator, `prevent_self_review` is false, administrator bypass is disabled, and the environment deployment policy must name the exact `.9` tag. This removes independent review and separation of duties and leaves owner-account residual risk. The `.8` configuration and its recorded tradeoff apply to `.9` only if the owner records `.9` authorization; no `.9` authorization or waiver is recorded here.
- `RUSTSEC-2026-0387` remains under the existing guarded exception for the inactive `crypto-bigint 0.5.5` lock entry; the active graph uses `crypto-bigint 0.7.9`. No `.9` advisory acceptance is recorded. An unignored `cargo audit` still fails, and no audit-clean or binary-absence claim is made.
- `RUSTSEC-2026-0486` is resolved by selecting `rustix 1.1.6` in the lockfile. No suppression was added for it.

## Known limitations

- A finalization that is dropped from the txpool after its window advanced is refused replay. Its reserved exposure remains charged, it holds the wallet nonce, and resolution requires manual wallet recovery.
- Higher-nonce intents can be stranded behind such a blockage. No intent is cancelled, replaced, or re-signed with different parameters.
- Restart reconstruction assumes a zero historical priority fee because the journal does not retain the original quote. A journaled finalization signed with a nonzero historical tip fails the hash comparison and requires manual recovery rather than substituting different bytes.
- Inclusion remains subject to the txpool race; an accepted broadcast is not proof of inclusion.
- `.8` journals are not automatically repaired. Do not delete or reset journals; preserve them and follow the recovery guidance.

## Compatibility and safety

- Testnet only. Mainnet transaction signing is disabled.
- Proof submissions and finalization consume INJ fees and gas and do not guarantee rewards. The bundled Testnet submission fee is 0.003 INJ.
- macOS: ad-hoc signature only; not Developer ID signed or notarized.
- Linux: Ubuntu 24.04 / glibc baseline. Paid mining requires an available, unlocked Secret Service.
- Windows: install to a user-owned directory without elevation. The packaged executable is validated as an x86-64 PE binary. GPU operation on Windows is unqualified; CPU mining is the qualified path.
- No separate vendor or operating-system code-signing signature is claimed. Stop the miner before replacing the binary and preserve configuration, wallets, credentials, journals, and transaction archives.
