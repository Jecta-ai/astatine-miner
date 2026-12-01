# Astatine Miner v0.1.0-testnet.9 source provenance preparation

This record describes the source state prepared for the `v0.1.0-testnet.9` candidate. It is a source/provenance preparation record only: it is not a deployment attestation, not new deployment evidence, and not release authorization.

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

Authoritative deployment values remain the ones recorded in `deployments/testnet.toml`, `SOURCE_PROVENANCE-v0.1.0-testnet.8.md`, and the `.8` distribution inventory. This record adds no deployment claim and no new evidence for those values.

## Source changes prepared for `.9`

- Finalization liveness: finalization is decoupled from receipt observation, and identical finalization replay is bounded to the exact journaled signed bytes. A journaled window that has since advanced is refused automatically and reported as a manual-recovery liability. The migration merged as `d318eb2` (PR #11, from the `fix/testnet9-finalization-liveness` branch).
- Dependency lockfile: `rustix` is updated from `1.1.5` to `1.1.6` in `Cargo.lock` only, resolving `RUSTSEC-2026-0486`. The change is recorded in `8acc78f`; `Cargo.toml`, `deny.toml`, `about.toml`, and the dependency feature set are unchanged.
- Restart-recovery regression: the Linux-native Anvil zero-tip finalization Prepared -> SIGKILL -> fresh-process replay -> settlement -> resume case and the nonzero-tip fail-closed case are added in `28c794f4bcf0c5f7bdf0d20155370d287370e418` on the release-prep branch. The regression is test-only and does not change journal schema or production behavior.
- Version identity: `[package] version` in `Cargo.toml` and the matching root-package entry in `Cargo.lock` advance to `0.1.0-testnet.9`. No other dependency changes.
- No PoW, contract, GPU, wallet, or Testnet economics behavior changes are prepared. The deployment manifest under `deployments/` is unchanged.

## Evidence limits

- The historical deployment checkout remains unknown; the `.8` evidence limitation applies unchanged to `.9`.
- No chain read, rebuild, attestation, tag, or release run was performed for this record.
- The `.9` release intent, `.9` advisory acceptance, and `.9` distribution inventory are not recorded. `support/release/gate.py`, `support/release/distribution-inventory.json`, and `tests/fixtures/PROVENANCE.json` remain the owner-authorized `.8` record, so a protected `.9` build fails closed at the release gate until the owner records `.9` authorization.
- This preparation is not a publication authorization and does not establish that any release exists.
