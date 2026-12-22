# Mainnet security decisions

This record holds the Mainnet-specific security decisions for the
`v0.1.0-mainnet.4` release preparation. The `v0.1.0-mainnet.1` tag remains at
commit `8bb12f3f02a3c3753f9ffd4a48b5342817f858c1` but is tagged-but-undrafted:
no draft, release, archive, or attestation exists for it. It is not moved,
deleted, or supplemented. The `v0.1.0-mainnet.2` tag remains at commit
`ab2de599db49d4caaa275c724d91235ab84f04be`; its draft release (`479002708`) was
never published and its notes, provenance, and draft assets are preserved
as-is. The `v0.1.0-mainnet.3` tag object
`73e6f8d7cae5f974486218db6dbd257e30ed3a46` peels to
`b4132b8bbd68bce3d2a44d3c11196ea675b473c9`; release `479723903` and its notes
and provenance are preserved as-is. The deployment is the chain-1776
deployment described in `docs/MAINNET_DEPLOYMENT_AUDIT.md` and
`deployments/mainnet.toml`.

> **Additive Mainnet.5 clarification (2026-12-16).** The `.4` decisions below
> are preserved as historical decisions and are not modified by this note.
> Section 6 records separate `.5`-specific decisions. Current ownership in
> `deployments/mainnet.toml`, the `.5` inventory, and the `.5` source
> provenance is the intentionally renounced zero owner for the exact audited
> AST token, retaining the original owner as a historical record;
> `docs/MAINNET_DEPLOYMENT_AUDIT.md` remains a preserved pre-renunciation
> deployment audit snapshot.

The decisions below are recorded exactly as decided and are not extended by
this record. They do not authorize publication, merge of the release-preparation
pull request, tag creation, draft creation, Genesis activation, a controller
phase change, a protection change, or any real-INJ transaction.

## 1. Recorded decisions

### 1.1 Phase 1 liquidity target

The deployed immutable 350 INJ Phase 1 target
(`350000000000000000000` wei on the deployed controller) is intentional and
explicitly approved. The 750 INJ value in the controller deployment-script
README is an unexecuted intended-configuration example, not the deployed value.
The deployed value cannot be changed in place; changing it requires deploying a
different controller and rewiring `revenueRecipient`.

This decision is limited to the deployed 350 INJ target. It does not authorize a
replacement controller deployment, a routing change, or Phase 2 activation.

### 1.2 Time-bounded advisory acceptance

Mainnet-only time-bounded acceptance of `RUSTSEC-2026-0387` is recorded with
expiry `2027-01-10` or on any lockfile or dependency-graph change, whichever is
earlier. The `.3` acceptance was revalidated on `2026-12-12` for the `.3`
candidate. The `.4` candidate changes the lockfile (the crate's own version
line), which triggers the `.3` acceptance expiry condition; the `.3`
acceptance therefore does not carry forward to `.4`. The dependency graph
other than that version line is unchanged on reassessment on `2026-12-12`:
the affected `crypto-bigint 0.5.5` entry remains a guarded, inactive
lockfile entry.

A `.4` acceptance is recorded with the same bounds (expiry `2027-01-10`, or
first publication of `v0.1.0-mainnet.4`, or any further lockfile or
dependency-graph change, whichever is earliest), revalidated on
`2026-12-12`. It is a new Mainnet-specific record for `.4` only and is not
inherited from or an extension of the `.1`, `.2`, or `.3` acceptances.

The acceptance is not an advisory-clean claim. An unignored `cargo audit` still
fails on `RUSTSEC-2026-0387`, and no binary-absence or non-exploitability claim is
made. The Testnet `.9`, Mainnet `.1`, Mainnet `.2`, and Mainnet `.3` acceptances are not
inherited or extended.

### 1.3 Quote-based replay design

The quote-based replay-durability design is approved: retain the EIP-1559
signing inputs including a nonzero priority fee, deterministically re-sign them,
replay only when the result hashes to the journaled transaction hash, and do not
persist raw signed bytes.

The decision was informed that plaintext raw-byte persistence was rejected
because the authenticated-but-unencrypted journal would make the bytes a
broadcast bearer token, and a persisted `finalizeWindow()` payload could
finalize a different window outside the miner's stale-window guard.

The approval is limited to this design. It is not approval of any excluded
raw-byte, encrypted-raw, or sidecar design.

### 1.4 Legacy schema-v1 availability residual

The legacy schema-v1 availability residual is accepted only for genuine legacy
schema-v1 transactions that cannot occur in a fresh Mainnet installation. The
acceptance does not extend to newly created Mainnet transactions with nonzero
priority fees, which retain the priority-fee quote and reconstruct exactly.

`astatine recover` remains read-only: it never signs or broadcasts, and it does
not clear a reserved liability without evidence.

## 2. Owner acknowledgements

Recorded on 2026-12-11 for the chain-1776 deployment. The two acknowledged
statements are:

> Mainnet revenueRecipient is the deployed AstatineRevenueController 0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C, not the Testnet fee recipient.

> Buyback disposal transfers AST to a dead address and does not reduce ERC-20 totalSupply; it is not a burn.

The Mainnet `revenueRecipient` on all nine miners is therefore the deployed
controller, not the Testnet fee recipient. Buyback disposal is dead-address
disposal, not a `totalSupply` reduction and not a burn.

These acknowledgements concern the deployed role and the accounting meaning of
buyback disposal. They do not authorize fees, buybacks, Phase 2, or any transfer.

## 3. Mainnet separation of duties

The Mainnet release selects **OWNER SELF-APPROVAL** as its own, separate
decision newly recorded for this candidate. It is not inherited from the
Testnet `.9` policy or from the Mainnet `.1`, `.2`, or `.3` records, and the
Testnet `.9` scope, review posture, and advisory acceptance do not apply to
Mainnet. The `.3` authorization expired at first publication of
`v0.1.0-mainnet.3` and does not extend to `.4`.

The selected model is a time-bounded Mainnet risk decision recorded on
`2026-12-12`:

**Time bound (recorded verbatim):** expires at first publication of v0.1.0-mainnet.4, whichever comes first

**Scope (recorded verbatim):** v0.1.0-mainnet.4 only; owner self-approval with no independent second approver; does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ spending beyond the miner operator's own approved cap; not inherited from or extending the Testnet.9, Mainnet.1, Mainnet.2, or Mainnet.3 self-approvals; publication itself remains a separate manual owner action.

The time bound and scope above are the complete Mainnet-specific decision for
`.4`. They are newly recorded for this candidate; they do not inherit or
extend the `.1`, `.2`, or `.3` decisions. No other scope, date, or authority
is implied.

- Approver: the repository owner account (immutable numeric GitHub user id
  `86115037`), as the sole required reviewer for the protected `release`
  environment.
- `prevent_self_review`: `false`, so the same owner account may approve a
  deployment it initiated and may perform manual publication.
- Independent review, separation of duties, and a separate release approver are
  not claimed.
- Residual risk: a compromised, malicious, or mistaken owner account can approve
  and publish without a second human check.

Compensating controls recorded for this decision: the exact Mainnet tag
environment policy, administrator bypass disabled, both broad `refs/tags/v*`
rulesets retained, immutable releases required, exact-commit green CI,
build-provenance attestations bound to the tag and source digest, draft-only
automation, remote-tag verification that requires the exact tag commit and
rejects tag-object fallback, a lightweight `v0.1.0-mainnet.4` tag pointing
directly at the exact approved source commit (the Testnet.9
model; no signed annotated tag is required for `.4`), GitHub-recorded
verification of the source commit (`verified` true, reason `valid`), and
owner post-publication verification. The peeled-commit and signed-tag
verifiers are retained unchanged for historical annotated tags.

Tag creation, workflow dispatch, and draft creation are separate owner
actions outside this preparation record. The authorized release-intent path
is: lightweight tag push at the exact approved source commit, then dispatch
of the draft-only release workflow against that exact tag with
protected-environment approval. The workflow creates a draft only;
publication remains a separate manual owner action and is not authorized
by this record.

No acknowledgement remains outstanding in this document.

## 4. Not authorized by this record

- Merging the release-preparation pull request.
- Creating the `v0.1.0-mainnet.4` tag, draft, or release.
- Moving, deleting, or supplementing the `v0.1.0-mainnet.1` tag or any of its
  records.
- Modifying, publishing, or deleting the `v0.1.0-mainnet.2` tag, draft
  (`479002708`), or its assets.
- Modifying, moving, deleting, or supplementing the `v0.1.0-mainnet.3` tag,
  release (`479723903`), or its records.
- Publishing any release or archive.
- Switching the protected `release` environment deployment policy.
- Activating Genesis or starting RevenueController Phase 2.
- Any paid Mainnet mining or real-INJ transaction.

## 4.1 Preserved prior Mainnet records

The prior Mainnet tags and release records are preserved:

- `v0.1.0-mainnet.1` remains at
  `8bb12f3f02a3c3753f9ffd4a48b5342817f858c1`, tagged-but-undrafted; no draft,
  release, archive, or attestation exists for it.
- `v0.1.0-mainnet.2` remains at
  `ab2de599db49d4caaa275c724d91235ab84f04be`; its draft release (`479002708`)
  was never published. Its notes, provenance, and draft assets are preserved and
  are not rewritten by `.4`.
- `v0.1.0-mainnet.3` remains at tag object
  `73e6f8d7cae5f974486218db6dbd257e30ed3a46`, peeling to
  `b4132b8bbd68bce3d2a44d3c11196ea675b473c9`; release `479723903` is preserved
  as-is. Its notes and provenance are preserved and are not rewritten by `.4`.

The `.1`, `.2`, and `.3` release notes and source-provenance files are hashed in the
Mainnet inventory and validated by the Mainnet gate. They are not moved,
deleted, or supplemented.

## 5. Related records

- `docs/MAINNET_DEPLOYMENT_AUDIT.md` — deployment identity, roles, fee path, and
  qualification evidence.
- `docs/MAINNET_JOURNAL_AND_RECOVERY.md` — journal schema, migration, backup,
  downgrade, and recovery behavior.
- `docs/MAINNET_INSTALL_AND_UPGRADE.md` — installation, upgrade, and explicit
  Mainnet selection.
- `docs/MAINNET_MACOS_ARM64_INSTALL.md` — Mainnet macOS ARM64 install and
  Gatekeeper disclosure.
- `docs/MAINNET_LINUX_X86_64_INSTALL.md` — Mainnet Linux x86_64 install.
- `docs/MAINNET_WINDOWS_X86_64_INSTALL.md` — Mainnet Windows x86_64 install.
- `support/release/mainnet-distribution-inventory.json` — release-intent and
  distribution inventory.
- `support/dependency-policy.md` — advisory policy and the Mainnet disposition.

## 6. Additive Mainnet.5-specific decisions (2026-12-16)

This section is additive and Mainnet.5-specific. The `.4` decisions above are
preserved intact and are not extended to `.5`.

On `2026-12-16`, the project owner authorized both of the following for
`v0.1.0-mainnet.5` only. These additive Mainnet.5 decisions were recorded on
`2026-12-16` and do not alter the preserved `.4` decisions above:

### 6.1 Owner self-approval model for Mainnet.5

The owner authorized the existing owner self-approval model for `.5` only,
with no independent human release approver, and acknowledged that a
compromised or mistaken owner account could approve the draft. This does not
assert independent human review or separation of duties.

**Time bound (recorded verbatim):** expires at first publication of v0.1.0-mainnet.5, whichever comes first

**Scope (recorded verbatim):** v0.1.0-mainnet.5 only; owner self-approval with no independent second approver; does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ spending beyond the miner operator's own approved cap; not inherited from or extending the Testnet.9, Mainnet.1, Mainnet.2, Mainnet.3, or Mainnet.4 self-approvals; publication itself remains a separate manual owner action.

### 6.2 Conditional RUSTSEC-2026-0387 acceptance for Mainnet.5

For `v0.1.0-mainnet.5` only, the owner accepted the documented residual risk of
`RUSTSEC-2026-0387` under the existing guarded exception, revalidated on
`2026-12-16` conditional on the affected `crypto-bigint 0.5.5` entry remaining
outside the active build graph and retaining the existing guarded audit
exception in CI.
The acceptance expires at the earliest of `2027-01-10`, first publication of
`v0.1.0-mainnet.5`, or any further lockfile or dependency-graph change. It is
not an advisory-clean claim, does not add a suppression, and does not extend
or inherit the Testnet.9 or Mainnet.1, Mainnet.2, Mainnet.3, or Mainnet.4
acceptances. It does not authorize publication, Genesis activation,
RevenueController Phase 2, or real-INJ spending.

Revalidation for this record on `2026-12-16` confirmed that
`support/check_dependency_policy.py --require-inactive` passes, the
`crypto-bigint 0.5.5` lock entry is absent from the active build graph (the
active graph uses `crypto-bigint 0.7.9`), and the existing guarded
`cargo audit --ignore RUSTSEC-2026-0387` exception remains in CI.

## 7. Additive Mainnet.6-specific decisions (2026-12-23)

This section is additive and Mainnet.6-specific. The `.4` and `.5` decisions
above are preserved intact and are not extended to `.6`. The `.5`-only owner
self-approval and `RUSTSEC-2026-0387` acceptance expired at first publication of
`v0.1.0-mainnet.5`; they do not carry forward.

On `2026-12-23`, the project owner authorized both of the following for
`v0.1.0-mainnet.6` only. These additive Mainnet.6 decisions were recorded on
`2026-12-23` and do not alter the preserved `.4` or `.5` decisions above:

### 7.1 Owner self-approval model for Mainnet.6

The owner authorized the existing owner self-approval model for `.6` only,
with no independent human release approver, and acknowledged that a
compromised or mistaken owner account could approve the draft. This does not
assert independent human review or separation of duties.

**Time bound (recorded verbatim):** expires at first publication of v0.1.0-mainnet.6, whichever comes first

**Scope (recorded verbatim):** v0.1.0-mainnet.6 only; owner self-approval with no independent second approver; does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ spending beyond the miner operator's own approved cap; not inherited from or extending the Testnet.9, Mainnet.1, Mainnet.2, Mainnet.3, Mainnet.4, or Mainnet.5 self-approvals; publication itself remains a separate manual owner action.

- Approver: the repository owner account (immutable numeric GitHub user id
  `86115037`), as the sole required reviewer for the protected `release`
  environment.
- `prevent_self_review`: `false`, so the same owner account may approve a
  deployment it initiated and may perform manual publication.
- Independent review, separation of duties, and a separate release approver are
  not claimed.
- Residual risk: a compromised, malicious, or mistaken owner account can approve
  and publish without a second human check.

Compensating controls recorded for this decision: the exact Mainnet `.6` tag
environment policy, administrator bypass disabled, both broad `refs/tags/v*`
rulesets retained, immutable releases required, exact-commit green CI,
build-provenance attestations bound to the tag and source digest, draft-only
automation, remote-tag verification that requires the exact tag commit and
rejects tag-object fallback, a lightweight `v0.1.0-mainnet.6` tag pointing
directly at the exact approved source commit (the Testnet.9 model; no signed
annotated tag is required for `.6`), GitHub-recorded verification of the source
commit (`verified` true, reason `valid`), and owner post-publication
verification. The peeled-commit and signed-tag verifiers are retained unchanged
for historical annotated tags.

Tag creation, workflow dispatch, and draft creation are separate owner actions
outside this preparation record. The authorized release-intent path is:
lightweight tag push at the exact approved source commit, then dispatch of the
draft-only release workflow against that exact tag with protected-environment
approval. The workflow creates a draft only; publication remains a separate
manual owner action and is not authorized by this record.

### 7.2 Conditional RUSTSEC-2026-0387 acceptance for Mainnet.6

For `v0.1.0-mainnet.6` only, the owner accepted the documented residual risk of
`RUSTSEC-2026-0387` under the existing guarded exception, revalidated on
`2026-12-23` conditional on the affected `crypto-bigint 0.5.5` entry remaining
outside the active build graph and retaining the existing guarded audit
exception in CI. The acceptance expires at the earliest of `2027-01-10`, first
publication of `v0.1.0-mainnet.6`, or any further lockfile or dependency-graph
change. It is not an advisory-clean claim, does not add a suppression, and does
not extend or inherit the Testnet.9 or Mainnet.1, Mainnet.2, Mainnet.3,
Mainnet.4, or Mainnet.5 acceptances. It does not authorize publication,
Genesis activation, RevenueController Phase 2, or real-INJ spending.

Revalidation for this record on `2026-12-23` confirmed that
`support/check_dependency_policy.py --require-inactive` passes, the
`crypto-bigint 0.5.5` lock entry is absent from the active build graph (the
active graph uses `crypto-bigint 0.7.9`), and the existing guarded
`cargo audit --ignore RUSTSEC-2026-0387` exception remains in CI. The `.6`
lockfile change is the crate's own version line only; the dependency graph is
otherwise unchanged.
