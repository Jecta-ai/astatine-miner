# Astatine Miner v0.1.0-mainnet.4 source provenance preparation

This record describes the source and deployment state prepared for the
`v0.1.0-mainnet.4` candidate. It is a source/provenance preparation record, not
a deployment attestation, not a tag or publication authorization, and not a new
on-chain observation.

The candidate starts from the `v0.1.0-mainnet.3` release-preparation merge commit
`b4132b8bbd68bce3d2a44d3c11196ea675b473c9` and adds the `.4` metadata records
and the lightweight-tag release gate (a lightweight tag at the exact commit
plus GitHub-recorded source-commit verification; the signed-tag verifier is
retained for historical annotated tags). The coding surface is
unchanged from `.3`; contract, mining, fee, journal, wallet, and GPU code is
not modified by this candidate. No contract was redeployed. No Mainnet
transaction was signed, broadcast, or included. Genesis remains inactive.

The exact release commit is whatever the `v0.1.0-mainnet.4` tag points
directly at; the release workflow verifies that the lightweight tag's direct
ref is the checked-out commit, that the commit is an ancestor of `main`,
that GitHub records that exact commit as verified, and that the
exact-commit hosted checks passed.

## Remediation in this candidate

The `.3` candidate is preserved as released (`479723903`); its tag object
`73e6f8d7cae5f974486218db6dbd257e30ed3a46` peels to
`b4132b8bbd68bce3d2a44d3c11196ea675b473c9`, and it is not modified by this
record. The `.4` candidate corrects the release-tag trust defect in the
preparation line:

1. Historical Mainnet tags `.1`, `.2`, and `.3` are annotated tags and are
   preserved as-is; their peeled-commit verification mechanics are retained
   in `verify-remote-tag.py`, and `verify-signed-tag.py` remains available
   for historical or future optional annotated tags. `.4` uses a lightweight
   tag pointing directly at the exact approved source commit (the Testnet.9
   model): an annotated `.4` tag is rejected fail-closed, and no signed
   annotated tag, SSH signing-key registration, or GPG setup is required
   for `.4`.
2. A source commit that GitHub does not record as verified fails closed.
   The release preflight requires GitHub's Commits API record for the exact
   source commit (`verified` true, reason `valid`, signature present). A
   lightweight tag has no tag-object record, and none is required.
3. The coding surface, deployment identity, and macOS ad-hoc signing and
   Gatekeeper disclosure are carried forward from `.3` unchanged in
   substance. The macOS binary remains ad-hoc/linker-signed only; it is not
   Developer ID signed and not notarized.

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

The contract source pins are unchanged from `.3`; no contract was rebuilt or
redeployed for `.4`.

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
- a Mainnet-only `RUSTSEC-2026-0387` acceptance recorded for `.4` and
  revalidated on `2026-12-12` (the lockfile change for this candidate
  triggers the `.3` acceptance expiry condition); without an
  advisory-clean claim;
- quote-based replay design approved for the retained priority-fee inputs;
- legacy schema-v1 availability residual accepted only in its documented narrow
  scope.

The Mainnet separation-of-duties decision selects owner self-approval as a
separate, explicit, time-bounded risk decision newly recorded for this
candidate. It is not inherited from the Testnet `.9` policy, the Mainnet
`.1`, `.2`, or `.3` records. The recorded time bound is: expires at first
publication of v0.1.0-mainnet.4, whichever comes first. The recorded scope is:
v0.1.0-mainnet.4 only; owner self-approval with no independent second
approver; does NOT authorize Genesis activation, RevenueController Phase 2,
or real-INJ spending beyond the miner operator's own approved cap; not
inherited from or extending the Testnet.9, Mainnet.1, Mainnet.2, or Mainnet.3
self-approvals; publication itself remains a separate manual owner action.

## Release status and preserved records

`v0.1.0-mainnet.1` remains an annotated tag at
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1`. Its release run failed before draft
creation; no checksum, archive, attestation, or draft was created for it. The
tag and its notes/provenance records are not moved, deleted, or supplemented.

`v0.1.0-mainnet.2` remains an annotated tag at
`ab2de599db49d4caaa275c724d91235ab84f04be`. Its draft release (`479002708`) is
unpublished. The `.2` notes, provenance, and draft assets are preserved and are
not rewritten, moved, or supplemented by `.4`.

`v0.1.0-mainnet.3` remains an annotated tag at
`73e6f8d7cae5f974486218db6dbd257e30ed3a46`, peeling to
`b4132b8bbd68bce3d2a44d3c11196ea675b473c9`. Release `479723903` and the `.3`
notes and provenance are preserved and are not rewritten, moved, or
supplemented by `.4`.

`v0.1.0-mainnet.4` is the current candidate. Its release workflow is draft-only;
the lightweight tag at the exact commit, GitHub-recorded commit verification,
protected environment, exact-commit hosted checks, build provenance
attestations, and immutable-release controls remain required before any
publication. Manual publication is a separate owner action.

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
- The `.1`, `.2`, and `.3` Mainnet release notes and provenance records are
  preserved byte-for-byte and are validated by the Mainnet gate.
