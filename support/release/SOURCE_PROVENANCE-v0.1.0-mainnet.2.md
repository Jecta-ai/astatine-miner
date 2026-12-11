# Astatine Miner v0.1.0-mainnet.2 source provenance preparation

This record describes the source and deployment state prepared for the
`v0.1.0-mainnet.2` candidate. It is a source/provenance preparation record, not
a deployment attestation, not a tag or publication authorization, and not a new
on-chain observation.

The candidate starts from the `v0.1.0-mainnet.1` release-preparation merge commit
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1` and adds the annotated-tag release
workflow fix and the `.2` metadata records. The exact release commit is whatever
the `v0.1.0-mainnet.2` tag resolves to; the release workflow verifies that the tag
resolves to the checked-out commit, that the commit is an ancestor of `main`,
and that the exact-commit hosted checks passed.

No contract was redeployed for this candidate. No Mainnet transaction was
signed, broadcast, or included. Genesis remains inactive.

## Deployment identity (chain 1776)

Authoritative values are `deployments/mainnet.toml` and
`docs/MAINNET_DEPLOYMENT_AUDIT.md`.

| Item | Value |
| --- | --- |
| Chain ID | `1776` |
| AST token | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| Token name / symbol / decimals | `Astatine` / `AST` / `9` |
| Total supply | `3000000000000000` base units |
| Bank denom | `factory/inj19w9el92e4xtrx9dg8fzqpk5xsf6tufkqwum47n/AST` |
| TokenFactory admin | `inj19w9el92e4xtrx9dg8fzqpk5xsf6tufkqwum47n` |
| Token runtime hash | `0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d` |
| Miner contracts | nine ordered contracts, audited order |
| Miner runtime hash | `0x51a63097f5b1079159ab4c20327cd2019c8af7a07f803f9abdb8d9f33d45e956` |
| Genesis Coordinator | `0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b` |
| Coordinator runtime hash | `0x34e8ff57a6ca855cb84f7769368aef3ec202bb1d68b3d6d0f511769df451e32d` |
| RevenueController (`revenueRecipient`) | `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C` |
| RevenueController runtime hash | `0xcd5a9523346bf320ef54daf79e365ae33a5a15ce5a0d35ac0d1ab30aaa1e82f6` |
| Initial reward | `1000000000` base units (1 AST) per 180-second window |
| Submission fee | `3000000000000000` wei (0.003 INJ) |
| Retarget interval / clamp | `120` windows; `3/2` |
| Phase 1 liquidity target | `350000000000000000000` wei (350 INJ), immutable |
| Reference snapshot | block `195474422`, `0xabb9a6d4e012f92691361dcc8947d8e894c50bd427d8d8d51698102bd2b4d66f` |
| Genesis state | inactive |
| Phase 2 | not started |

The token and Coordinator addresses and the nine node addresses are recorded in
`deployments/mainnet.toml` and are code-pinned in `src/deployment.rs`, so a
coherently substituted manifest fails closed.

## Source and compiler identity

| Contract | Source commit | Source tree | Standard-JSON input SHA-256 |
| --- | --- | --- | --- |
| Miner (all nine) | `2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8` | `aa840fcd93c580fb81b90cb09fac7d8d4faf80bf` | `a5d3b7d912a91bbb42c83352aa849f0c1143d4de7228de42e34395b178796227` |
| Genesis Coordinator | `c710b4d7add5f10de326487d0ff851eb926499c6` | `f2a2220e3f5ff9d751b82ff655e2e5e436a50891` | `568a625fae501d09886ffb19ebe487c22b74bf245ab226e2ecb35810449a5fb9` |

- Compiler: `0.8.28+commit.7893614a`, binary SHA-256
  `81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea`.
- EVM version `shanghai`, optimizer runs `200`, `bytecode_hash = none`.
- Miner dependencies: `forge-std` `77041d2ce690e692d6e03cc812b57d1ddaa4d505`;
  `openzeppelin-contracts` `dbb6104ce834628e473d2173bbc9d47f81a9eec3`.
  The Coordinator records no dependency commit.
- Work codec SHA-256:
  `355f4e6c109ea3ee6afdb52091bbec593762a7b202f1c431a8198d2978b9ef77`.

## Runtime-versus-source method and limits

- The miner and Coordinator were rebuilt from the pinned revisions with the
  pinned compiler. The compiler binary SHA-256 matches the pin.
- Zeroing the compiler-reported immutable ranges yields
  `0x811b0529314bcdc6cad859c58cc2758d4869325a11138df0bd99ddee946ac2b0`
  for the 23,022-byte miner runtime and
  `0x7cbecb772583a726ba9283f290b6841406de965458d29cbd20e05516383dd8c2`
  for the 4,522-byte Coordinator runtime, matching both sides.
- Creation-code Keccak: miner
  `0x41a351098250091636b0ef653b89ee53b9b4b6e9ca4945b1dc3b15d72c73fa4b`,
  Coordinator
  `0xd2f83980804219f3d0195e08784a5597482a462cdac92e2e785fb3cd24e184de`.
- Limitation: the recompiled artifact-JSON SHA-256 is not identical to the
  artifact hash in the local deployment campaign record, because artifact JSON
  includes build-environment details. No bytecode-equality claim is made beyond
  the runtime-template and immutable-value comparison.
- The historical deployment checkout is recorded as `unknown`. The security
  relevant identities above are the evidence; a checkout-equality claim is not
  made.
- The deployed RevenueController source commit is
  `8673a3a79812ebe9805bfc0c12a3ed5df8c34edc`; its campaign artifact SHA-256 is
  `3bf7d4669d213032fb65d60eb27c1ec2048a5548ed01322e0a823beceb8a2dfa`.
  Its live runtime hash differs from the template
  `0xa6fb551c9d1389936159634f3649cbec2ceb4e64c887b73dd0accb3729b9457f`
  only by filled constructor immutables.

## Release-scoped security records

The Mainnet decisions are recorded in `docs/MAINNET_SECURITY_DECISIONS.md`:

- deployed 350 INJ Phase 1 target intentional and approved;
- Mainnet-only `RUSTSEC-2026-0387` acceptance bounded to `2027-01-10` or an
  earlier lockfile/dependency-graph change, without an advisory-clean claim;
- quote-based replay design approved for the retained priority-fee inputs;
- legacy schema-v1 availability residual accepted only in its documented narrow
  scope.

The Mainnet separation-of-duties decision selects owner self-approval as a
separate, explicit, time-bounded risk decision. It is not inherited from the
Testnet `.9` policy. The recorded time bound is: expires at first publication of
`v0.1.0-mainnet.2`, whichever comes first. The recorded scope is:
`v0.1.0-mainnet.2` only; owner self-approval with no independent second
approver; no authorization of Genesis activation, RevenueController Phase 2, or
real-INJ spending beyond the miner operator's own approved cap; not inherited
from or extending the Testnet `.9` self-approval; publication remains a separate
manual owner action.

## Release status and workflow correction

`v0.1.0-mainnet.1` remains an annotated tag at
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1`. Its release run failed before draft
creation because the workflow's single exact `git ls-remote` refspec returned
only the annotated tag object; the parser compared that tag object with the
commit and reported a false moved tag. No checksum, archive, attestation, or
provenance mismatch occurred, and no draft, release, archive, or attestation was
created for `.1`. The `.1` tag and its release record are not moved, deleted, or
supplemented.

The `.2` workflow queries both `refs/tags/<tag>` and `refs/tags/<tag>^{}` and
requires the peeled commit to equal the checked-out commit. A strict verifier
rejects tag-object fallback and covers lightweight tags with a regression test.
The `.1` release notes and this `.2` record are preserved and validated
separately; the `.2` security decisions are recorded for this candidate and are
not inherited from `.1`.

## Evidence limits

- No Mainnet transaction was signed, broadcast, or included during
  qualification. Paid work remains blocked while Genesis is inactive.
- No tag, draft, release, archive attestation, or publication is created by
  this preparation record itself.
- The three platform archives and their SHA-256 digests are produced from the
  exact tag by the release workflow; this record does not contain those
  digests.
- The historical Testnet release notes, source provenance, inventories, and
  archives are preserved byte-for-byte and are not reused as Mainnet evidence.
