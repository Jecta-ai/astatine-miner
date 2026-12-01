# Astatine Miner v0.1.0-testnet.9 source provenance preparation

This record describes the source state prepared for the `v0.1.0-testnet.9` candidate. The `.9` release intent is owner-authorized as draft-only; publication is not authorized and final release controls remain outstanding. This is a source/provenance preparation record only: it is not a deployment attestation, not new deployment evidence, and not a publication authorization.

The `.9` candidate reuses the verified `.8` Testnet deployment manifest under `deployments/` and records no new deployment. The `.8` address, runtime-hash, transaction, block, and economics evidence is preserved by reference in `SOURCE_PROVENANCE-v0.1.0-testnet.8.md`; this file does not re-assert those values as new observations and does not replace them. No contract was redeployed, no chain observation was re-performed for `.9`, and no transaction was signed or sent.

## Deployment identity

The manifest is unchanged from `v0.1.0-testnet.8`:

| Item | Value |
| --- | --- |
| Chain ID | 1439 |
| AST token | `0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9` |
| Token decimals | 9 |
| Mining nodes | nine ordered mining nodes, unchanged |
| Initial reward | 1,380 AST per 180-second window |
| Retarget interval | 120 windows |
| Submission fee | 0.003 INJ |

Authoritative deployment values remain the ones recorded in `deployments/testnet.toml`, `SOURCE_PROVENANCE-v0.1.0-testnet.8.md`, and the `.8` distribution inventory. The `.9` release intent reuses that `.8` evidence by reference; it records no new chain observation or owner confirmation for those values and adds no deployment claim.

## Authorization and advisory status

The `v0.1.0-testnet.9` release intent was recorded on 2026-12-01 for `v0.1.0-testnet.9` only under the documented owner self-approval policy. It is draft-only: publication is not authorized, final release controls remain outstanding, and no independent review, separate approver, or legal clearance is claimed.

The `.9`-only advisory acceptance covers `RUSTSEC-2026-0387` and no other advisory. An unignored `cargo audit` still fails on `RUSTSEC-2026-0387` for the optional `crypto-bigint 0.5.5` lock entry. `crypto-bigint 0.5.5` is absent from the three intended release-target graphs (`aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `x86_64-pc-windows-msvc`), which select `crypto-bigint 0.7.9`, but graph absence is not binary absence and non-exploitability is not claimed. `RUSTSEC-2026-0486` is resolved by `rustix 1.1.6`, is not part of this acceptance, and has no suppression. The `.7` and `.8` acceptances remain scoped to their releases and are not extended or reused. Five unmaintained advisories are disclosed as informational warnings with no severity and are not accepted. This acceptance does not authorize publication or mainnet, and does not waive provenance, exact-commit CI, tag, environment, attestation, or human-approval controls. No audit-clean status is claimed.

The `.8` release notes, source provenance, release-intent authorization, advisory acceptance, and deployment identity remain preserved as history and are not rewritten by the `.9` record.

## Source changes prepared for `.9`

- Finalization liveness: finalization is decoupled from receipt observation, and identical finalization replay is bounded to the exact journaled signed bytes. A journaled window that has since advanced is refused automatically and reported as a manual-recovery liability. The migration merged as `d318eb2` (PR #11, from the `fix/testnet9-finalization-liveness` branch).
- Dependency lockfile: `rustix` is updated from `1.1.5` to `1.1.6` in `Cargo.lock` only, resolving `RUSTSEC-2026-0486`. The change is recorded in `8acc78f`; `Cargo.toml`, `deny.toml`, `about.toml`, and the dependency feature set are unchanged.
- Restart-recovery regression: the Linux-native Anvil zero-tip finalization Prepared -> SIGKILL -> fresh-process replay -> settlement -> resume case and the nonzero-tip fail-closed case are added in `28c794f4bcf0c5f7bdf0d20155370d287370e418` on the release-prep branch. The regression is test-only and does not change journal schema or production behavior.
- Version identity: `[package] version` in `Cargo.toml` and the matching root-package entry in `Cargo.lock` advance to `0.1.0-testnet.9`. No other dependency changes.
- No PoW, contract, GPU, wallet, or Testnet economics behavior changes are prepared. The deployment manifest under `deployments/` is unchanged.

## Evidence limits

- The historical deployment checkout remains unknown; the `.8` evidence limitation applies unchanged to `.9`.
- The `.9` release intent and `.9` advisory acceptance are recorded as draft-only; publication is not authorized and no release is established.
- No chain read, rebuild, attestation, tag, or release run was performed for this record.
- The `.9` distribution inventory and release gate record the `.9` draft-only release intent; a protected `.9` build still requires the exact tag, exact-commit CI, protected environment, attestations, immutable-release verification, and human-controlled manual publication.
- This preparation is not a publication authorization and does not establish that any release exists.
