# Astatine Miner v0.1.0-testnet.10 source provenance preparation record

> **Release-candidate prep only.** No tag, no release, no publication.
> Source state below describes the feature branch at RC-prep time; the
> cut commit is TO-BE-RECORDED at tag time. This is a source/provenance
> preparation record only: it is not a deployment attestation, not new
> deployment evidence, and not a publication authorization.

This record describes the source state prepared for the `v0.1.0-testnet.10`
candidate. The `.10` release intent is not authorized; final release
controls remain outstanding.

The `.10` candidate reuses the verified `.8` Testnet deployment manifest
under `deployments/` and records no new deployment. The `.8` address,
runtime-hash, transaction, block, and economics evidence is preserved by
reference in `SOURCE_PROVENANCE-v0.1.0-testnet.8.md`; this file does not
re-assert those values as new observations and does not replace them. No
contract was redeployed, no chain observation was re-performed for `.10`,
and no transaction was signed or sent. The `.9` records remain preserved
as history and are not rewritten by this record.

## Deployment identity

The manifest is unchanged from `.8`/`.9` (see `SOURCE_PROVENANCE-v0.1.0-testnet.8.md`).

Authoritative deployment values remain the ones recorded in
`deployments/testnet.toml`, `SOURCE_PROVENANCE-v0.1.0-testnet.8.md`, and
the `.8` distribution inventory. This record adds no deployment claim.

## Candidate source scope (branch interfaces new since `.9`)

- Bounded paid runs (`src/bounded.rs`, `src/mining.rs`): `--max-duration-secs`,
  `--max-spend-inj`, `--output-json`; `RunSessionBudget` enforcement;
  sessions-v1 reporting; `ASTATINE_WALLET_UNLOCK_COMPLETE` marker.
- `bounded_run` capability advertisement (`src/capabilities.rs`):
  `operator_only`, spending + explicit-output-file + controlling-terminal
  unlock requirements.
- No PoW, contract, GPU, wallet, or Testnet economics behavior changes
  beyond the bounded-run slice; no second wallet/signer/engine.

## Authorization and advisory status

No owner authorization exists for `v0.1.0-testnet.10`. The `.9`
owner-authorized draft-only intent (2026-12-01) is historical and does
not extend to this candidate. This record authorizes nothing.

`RUSTSEC-2026-0387` remains unfixed and is a release blocker for `.10`
(not an acceptance): the optional `crypto-bigint 0.5.5` lock entry
persists; the active target graphs select `crypto-bigint 0.7.9`, but
graph absence is not binary absence and non-exploitability is not
claimed. Upgrade path: a released Alloy update to k256 0.14, coupled
exact-pin upgrades, and a full unignored `cargo audit` pass.

An unignored `cargo audit` still fails. No audit-clean status, binary
absence, or non-exploitability is claimed. The `.7`, `.8`, and `.9`
acceptances remain scoped to their releases and are not extended or
reused.

## Cut checklist (all TO-BE-RECORDED before any draft)

- Exact cut commit (full 40-hex SHA).
- `git status --porcelain` clean at tag time.
- Locked offline build + full test suites green on the cut commit.
- Release id, `isImmutable: true` read-back.
- Per-asset sizes + SHA-256 digests from the immutable release.
- Build-provenance attestation bindings per asset.
- `SHA256SUMS` verified through attestation first, then `sha256sum -c`.
