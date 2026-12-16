# Mainnet release preparation requirements

> **Historical `v0.1.0-mainnet.4` planning record — not current `.5` instructions.**
> This document is preserved for the `.4` candidate and its `.4`-specific
> environment and tag policy. For the current `v0.1.0-mainnet.5` candidate, use
> `support/release/README.md`, `support/release/RELEASE_NOTES-v0.1.0-mainnet.5.md`,
> and `support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.5.md`. The protected
> `release` environment deployment policy must be updated separately by the
> owner to exactly `v0.1.0-mainnet.5` before dispatch or publication; the live
> environment is not changed or verified by repository records, and both
> `refs/tags/v*` rulesets, immutable releases, exact-commit CI, attestations,
> and the draft-only workflow remain required.

This document describes the separate changes required to prepare a
`v0.1.0-mainnet.4` release from the Mainnet candidate branch. It is a planning
and audit record. It does not create a tag, release intent, archive, draft, or
publication authorization, and it does not change repository protections.

`v0.1.0-mainnet.1` remains an annotated tag at
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1` but is tagged-but-undrafted: its
release run stopped before draft creation and no draft, release, archive, or
attestation exists. The `.1` tag and its records are not moved, deleted, or
supplemented.

The current branch reports `0.1.0-mainnet.4` and is being qualified as a
Mainnet candidate. The Testnet `.9` records, the Mainnet `.1` records, the
Mainnet `.2` records, and the Mainnet `.3` records are preserved byte-for-byte
and are not reused as `.4` evidence. `v0.1.0-mainnet.3` remains at tag object
`73e6f8d7cae5f974486218db6dbd257e30ed3a46` peeling to
`b4132b8bbd68bce3d2a44d3c11196ea675b473c9`, with release `479723903` preserved
as-is.

## 0. Implementation status

| Checklist item | Status | Location |
| --- | --- | --- |
| Crate and lockfile version | implemented | `Cargo.toml`, `Cargo.lock` |
| Mainnet gate and release identity | implemented | `support/release/mainnet_gate.py` |
| Mainnet inventory and distribution metadata | implemented | `support/release/mainnet-distribution-inventory.json` |
| Mainnet release notes | implemented | `support/release/RELEASE_NOTES-v0.1.0-mainnet.4.md` |
| Mainnet source and deployment provenance | implemented | `support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.4.md` |
| Preserved Mainnet `.1` records | implemented | `RELEASE_NOTES-v0.1.0-mainnet.1.md`, `SOURCE_PROVENANCE-v0.1.0-mainnet.1.md` |
| Preserved Mainnet `.2` records | implemented | `RELEASE_NOTES-v0.1.0-mainnet.2.md`, `SOURCE_PROVENANCE-v0.1.0-mainnet.2.md`, unpublished draft `479002708` |
| Preserved Mainnet `.3` records | implemented | `RELEASE_NOTES-v0.1.0-mainnet.3.md`, `SOURCE_PROVENANCE-v0.1.0-mainnet.3.md`, release `479723903` preserved as-is |
| Lightweight tag at the exact commit and GitHub-recorded commit verification | implemented | `support/release/verify-remote-tag.py` (`--require-lightweight`), `support/release/verify-github-tag.py` (`--require-lightweight`); `support/release/verify-signed-tag.py` retained for historical/future optional annotated tags |
| Mainnet security records and acknowledgements | implemented | `docs/MAINNET_SECURITY_DECISIONS.md` |
| Install, upgrade, migration, recovery | implemented | `docs/MAINNET_INSTALL_AND_UPGRADE.md` |
| Mainnet platform install guides | implemented | `docs/MAINNET_MACOS_ARM64_INSTALL.md`, `docs/MAINNET_LINUX_X86_64_INSTALL.md`, `docs/MAINNET_WINDOWS_X86_64_INSTALL.md` |
| Packager Mainnet channel | implemented | `support/release/build-release.py --channel mainnet` |
| Exact-tag release workflow | implemented | `.github/workflows/release.yml` |
| CI release-branch guard | implemented | `.github/workflows/ci.yml` |
| Environment and tag-ruleset verifiers | implemented | `support/release/verify-protected-environment.py`, `support/release/verify-tag-ruleset.py` |
| Runtime and release-version tests | implemented | `src/mainnet_tests.rs`, `support/tests/test_mainnet_release.py` |
| Platform installation pointers | implemented | `docs/MAINNET_*_INSTALL.md`; the repository-root platform files remain the historical Testnet.9 guides |
| Protected environment switch | owner-only, not performed | section 4 |
| Distributed platform acceptance | outstanding | section 9 |
| Publication | owner-only, not performed | section 9 |

## 1. Version and channel metadata

Required release-blocking edits for `v0.1.0-mainnet.4`:

| Area | Location | Change |
| --- | --- | --- |
| Crate version | `Cargo.toml` `[package].version` | `0.1.0-mainnet.4` |
| Lockfile root | `Cargo.lock` root package entry | Regenerate with Cargo; do not hand-edit |
| Release gate | `support/release/mainnet_gate.py` | Separate additive Mainnet gate; the Testnet `gate.py` and its records remain unchanged |
| Packager | `support/release/build-release.py` | Mainnet version, release-notes tag, archive and root names |
| Fixture provenance | `support/release/mainnet-distribution-inventory.json` | Mainnet source and deployment provenance; the Testnet verifier and records remain unchanged |
| Protected environment verifier | `support/release/verify-protected-environment.py` | Exact Mainnet tag and tag-format rule |
| Tag ruleset verifier | `support/release/verify-tag-ruleset.py` | Mainnet examples and tag expectations |
| Release workflow | `.github/workflows/release.yml` | Exact Mainnet tag, version, notes path, archive allowlist, provenance checks |
| CI branch guard | `.github/workflows/ci.yml` | Mainnet release branch guard and fixture tag where applicable |
| Notices | `THIRD_PARTY_LICENSES.md` | Regenerate with the pinned `cargo-about`; expect version-label changes only |
| Release records | `support/release/`, `tests/fixtures/`, `support/release/distribution-inventory.json` | Add new Mainnet files; preserve every historical Testnet file byte-for-byte |
| Platform guides | `docs/MAINNET_*_INSTALL.md` | Add clearly labelled Mainnet guides; leave the historical Testnet.9 files byte-for-byte and never publish them as Mainnet guidance |

The binary version string is derived from `CARGO_PKG_VERSION`; tests and smoke
checks that assert the current release identity use `0.1.0-mainnet.4`. The
preserved Testnet regressions intentionally retarget their synthetic fixture
trees to `0.1.0-testnet.9` so the unchanged Testnet gate remains covered; that
retargeting is confined to temporary test trees and does not rewrite any
release record.

## 2. Mainnet channel and explicit network selection

The binary already contains two runtime network selections:

- `testnet`: chain ID `1439`, `deployments/testnet.toml`;
- `mainnet`: chain ID `1776`, `deployments/mainnet.toml`.

`AppConfig::default()` selects Testnet. A Mainnet release must either preserve
that first-run default or record an explicit, reviewed decision to change it; a
new install must not silently start on Mainnet. The Mainnet channel is not a
compile-time feature. A release must document and test:

- the default network and first-run selection, so a new install does not
  silently start on Mainnet;
- explicit `--network mainnet` and `astatine init` selection behavior;
- `astatine nodes` verification of all nine Mainnet pins while Genesis is
  inactive;
- that a Testnet approval cannot survive a switch to Mainnet, and a Mainnet
  approval cannot survive a switch away and back;
- that a Mainnet paid session requires a fresh `AUTHORIZE REAL INJ` phrase;
- that unresolved liabilities are checked on every network change;
- that `chain-1776` state is never read by a Testnet configuration and the
  historical Testnet data-root journal is never read by a Mainnet
  configuration. Testnet keeps `<data-root>/transactions/journal.json`; Mainnet
  uses `<data-root>/chain-1776/transactions/journal.json`.

The Mainnet release test suite should include the existing
`src/mainnet_tests.rs`, `src/rpc_mainnet_tests.rs`, deployment-pin tests, and the
chain-1776 Anvil lifecycle tests, plus a release-version assertion for
`0.1.0-mainnet.4`.

## 3. Deployment provenance and inventory

A Mainnet release inventory must record at least:

- chain ID `1776`, the AST token address, name, symbol, decimals, total supply,
  owner, bank denom, and TokenFactory admin;
- the nine miner addresses, shared runtime hash, deployment transactions and
  blocks;
- the Genesis Coordinator address, runtime hash, owner, configured node order,
  deployment and configuration transactions;
- compiler version and SHA-256, EVM version, optimizer runs, and
  `bytecode_hash = none`;
- the reviewed miner and Coordinator source commits and trees, dependency
  commits, and the standard-JSON input hashes;
- the reference block number and hash;
- AST allocation, initial reward (`1000000000` base units = 1 AST), submission
  fee (`3000000000000000` wei = 0.003 INJ), window and retarget parameters, and
  the immutable Phase 1 target (`350000000000000000000` wei = 350 INJ);
- the runtime-versus-source comparison method, including the artifact-JSON
  limitation and the immutable-range template comparison;
- the controller runtime hash, roles, fee path, 30/40/30 split state, and the
  fact that Phase 2 is not active;
- the live read-only evidence date, block, and hashes used for the release
  record.

The existing `deployments/mainnet.toml` and
`docs/MAINNET_DEPLOYMENT_AUDIT.md` are the source evidence. The release
inventory must not reuse the Testnet `.8` economics confirmation or the `.9`
release-intent record as if it were Mainnet evidence.

## 4. Protected environment and tag policy

The repository currently verifies two split tag rulesets over `refs/tags/v*`
and a protected `release` environment whose single deployment policy is the
exact `.2` tag (policy id `67258872`). A Mainnet release requires project-owner
action outside this branch:

1. Keep both tag rulesets broad (`refs/tags/v*`), active, and unchanged. Do not
   narrow either ruleset to a single Mainnet tag.
2. Move the `release` environment's deployment policy from
   `v0.1.0-mainnet.2` to exactly `v0.1.0-mainnet.4`. Keep one exact-tag entry,
   the reviewer identity, `prevent_self_review`, and administrator-bypass
   settings unchanged unless a separate policy decision records a change.
3. Recheck the environment, branch policies, rulesets, and immutable-release
   setting with an owner/admin-visible credential before dispatch and
   immediately before publication.
4. Keep the existing rule that the default workflow token may not see
   `bypass_actors`; an absent field is not a pass. The authoritative bypass
   check remains a manual owner-side check.
5. Do not change protections from this branch, and do not reuse the `.9`,
   `.1`, or `.2` environment policy for the `.3` tag.
6. Record a Mainnet-specific separation-of-duties decision. The `.9`
   environment allows the reviewer and deployment initiator to be the same
   owner account and sets `prevent_self_review` to false. A Mainnet release must
   not silently inherit that posture: either require an independent
   reviewer/approver, or record a time-bounded risk acceptance that states the
   scope, compensating controls, and residual owner-account risk. This branch
   does not change the environment policy.

## 5. Three-platform build, archives, checksums, and attestations

A Mainnet release must produce and verify, from the exact tag commit:

- `astatine-v0.1.0-mainnet.4-macos-arm64.tar.gz`;
- `astatine-v0.1.0-mainnet.4-linux-x86_64.tar.gz`;
- `astatine-v0.1.0-mainnet.4-windows-x86_64.zip`;
- `SHA256SUMS`;
- `release-provenance.json`;
- the Mainnet release notes file.

Each archive must contain exactly the binary, `LICENSE-MIT`,
`THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`. The packaging
step must not execute the candidate binary. Build provenance attestations must
be created for the raw binaries and for the archives; the archive and draft
must be bound to the verified build-output hashes. The Windows archive smoke
must run natively and validate the expected five-member archive.

Before publication, verify each archive digest, the binary format (Mach-O
ARM64, ELF x86-64, PE x86-64), the attestation subject and source ref, the
draft asset inventory and sizes, and the immutable-release setting. The release
workflow creates a draft only; publication remains a separate manual step.

## 6. Wallet and journal migration disclosures

The Mainnet release notes and install guide must disclose:

- the v9 to v10 in-place journal upgrade on first open, and that a prior binary
  using `deny_unknown_fields` will reject a journal or archive entry containing
  the new priority-fee field;
- exact journal paths: Testnet keeps
  `<data-root>/transactions/journal.json`; Mainnet uses
  `<data-root>/chain-1776/transactions/journal.json`;
- the requirement to back up the Testnet journal, archives, configuration, and
  matching credential-store entry before running the new binary;
- that Mainnet state is isolated under `chain-1776/` and no Testnet journal,
  archive, approval, or session is adopted;
- that a Testnet approval does not authorize Mainnet spending, and a fresh
  `AUTHORIZE REAL INJ` approval is required;
- that the journal is authenticated but not encrypted, and the HMAC key and
  checkpoint live in the OS credential store;
- that restoring only `journal.json`, moving the data root, or changing
  `XDG_CONFIG_HOME` fails closed;
- that downgrade compatibility is not guaranteed;
- that `astatine recover` is read-only, never signs or broadcasts, and does not
  clear a reserved liability without evidence;
- that the journal retains the EIP-1559 priority-fee quote for new nonzero-tip
  entries; zero-tip entries omit it and reconstruct exactly, preserving prior-v10
  readability;
- that the exact signed bytes are not persisted: the authenticated-but-
  unencrypted journal would make them a ready-to-broadcast artifact, and a
  `finalizeWindow()` payload could act on a later finalizable window outside the
  miner's stale-window guard;
- that legacy nonzero-tip entries without the quote remain fail-closed, and that
  the accepted legacy availability residual is limited to genuine legacy
  schema-v1 transactions that cannot occur in a fresh Mainnet installation;
- the operator-assisted nonce-consumption procedure and its residual
  availability risk;
- that automatic AST reward forwarding remains disabled and that rewards must
  be verified independently before any manual transfer.

## 7. Mainnet-specific security decisions

Recorded on 2026-12-11:

- the deployed immutable 350 INJ Phase 1 target is intentional and explicitly
  approved; the 750 INJ script example is not the deployed value;
- Mainnet-only time-bounded acceptance of `RUSTSEC-2026-0387` is recorded with
  expiry 2027-01-10 or on a lockfile/graph change, whichever is earlier;
- the legacy schema-v1 availability residual is accepted only for genuine
  legacy schema-v1 transactions that cannot occur in a fresh Mainnet
  installation; this acceptance does not extend to newly created Mainnet
  transactions with nonzero priority fees, which retain the priority-fee quote
  and reconstruct exactly;
- the quote-based replay-durability design is accepted: retain the EIP-1559
  signing inputs including a nonzero priority fee, deterministically re-sign
  them, replay only when the result hashes to the journaled transaction hash,
  and do not persist raw signed bytes. The acceptance was informed that
  plaintext raw-byte persistence was rejected because the authenticated-but-
  unencrypted journal would make the bytes a broadcast bearer token, and a
  persisted `finalizeWindow()` payload could finalize a different window
  outside the stale-window guard. This acceptance is limited to the quote-based
  design and is not approval of publication, merge, tag, Genesis activation,
  controller phase change, protection change, real-INJ spending, or any
  excluded raw-byte, encrypted-raw, or sidecar design.

Recorded on 2026-12-11:

- the Mainnet `revenueRecipient` is the deployed `AstatineRevenueController`
  `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C`, not the Testnet fee recipient;
- buyback disposal transfers AST to a dead address and does not reduce ERC-20
  `totalSupply`; it is not a burn;
- Mainnet separation of duties selects owner self-approval as a separate,
  explicit, time-bounded decision newly recorded for this candidate that is not
  inherited from Testnet `.9` or from the Mainnet `.1`, `.2`, or `.3` records.
  Its recorded time bound is: expires at first publication of
  `v0.1.0-mainnet.4`, whichever comes first. Its recorded scope is
  `v0.1.0-mainnet.4` only; owner self-approval with no independent second
  approver; no authorization of Genesis activation, RevenueController
  Phase 2, or real-INJ spending beyond the miner operator's own approved cap;
  not inherited from or extending the Testnet `.9`, Mainnet `.1`, Mainnet
  `.2`, or Mainnet `.3` self-approvals; publication remains a separate manual
  owner action.

Still owner-only and not performed by this branch:

- switch the protected `release` environment deployment policy to the exact
  `v0.1.0-mainnet.4` tag while keeping both `refs/tags/v*` rulesets and
  immutable-release controls;
- complete distributed macOS ARM64 and Windows x86_64 acceptance for the
  release archives;
- confirm Genesis remains inactive and that no real-INJ transaction is part of
  the release qualification.

## 8. Historical Testnet records

The following are historical and must remain immutable:

- `support/release/HISTORICAL-v0.1.0-testnet.*.md`;
- `support/release/RELEASE_NOTES-v0.1.0-testnet.1` through `.9`;
- `support/release/SOURCE_PROVENANCE-v0.1.0-testnet.7`, `.8`, and `.9`;
- `support/release/RELEASE_AUDIT-v0.1.0-testnet.4.md`;
- `support/release/RELEASE_NOTES-v0.1.0-mainnet.1.md` and
  `support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.1.md`;
- the historical blocks in `support/release/distribution-inventory.json` and
  `tests/fixtures/PROVENANCE.json`;
- published Testnet tags, releases, archives, checksums, and attestations.

A Mainnet release adds new records; it does not rewrite, move, or delete the
Testnet record.

## 8.1 Preserved Local qualification evidence for `.1` (2026-12-11, macOS ARM64)

This evidence applies to the `.1` candidate and is not reused as `.2`
qualification. The `.2` qualification evidence is recorded in section 8.2.

- `cargo test --locked --bin astatine`: 431 passed, 0 failed, 35 ignored.
- `cargo clippy --locked --all-targets -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean.
- Mainnet chain-1776 Anvil: four tests passed (nine-node single reward,
  five-window nine-node two-wallet campaign, 120-window retarget boundary,
  external Genesis activation without restart) in 54.93 s.
- Two-miner qualifications: 3/3 passed in 20.14 s.
- Replay and isolation: exact nonzero-tip replay, legacy nonzero fail-closed,
  SIGKILL-preserved quote with restart replay, independent chain journals,
  copy-resistance authentication, network-epoch approval binding, and
  unanchored legacy Mainnet rejection passed by exact test name.
- `cargo deny check`: advisories, bans, licenses, and sources pass.
- `python3 support/check_dependency_policy.py --require-inactive`: passes.
- `cargo audit --ignore RUSTSEC-2026-0387`: exits 0. Unignored `cargo audit`
  fails solely on `RUSTSEC-2026-0387`; that is the recorded narrow acceptance,
  not advisory clearance.
- `cargo build --locked --release` on macOS ARM64; `astatine --version` reports
  `0.1.0-mainnet.1`; `--help` and `mine --help` exit 0.
- Python release and policy suite: 771 tests pass, including 20 Mainnet
  release-preparation tests.
- Not performed locally: Linux native qualification, Windows x86_64 native
  acceptance, distributed macOS ARM64 acceptance, and any Mainnet transaction.
  The hosted branch run is required separately and is not a substitute for
  distributed acceptance.

## 8.2 Local qualification evidence for `.2` (2026-12-12, macOS ARM64)

The `.2` candidate repeats the full qualification sequence; no `.1` result is
presented as `.2` evidence.

- `cargo test --locked --bin astatine`: 431 passed, 0 failed, 35 ignored in
  133.66 s.
- `cargo clippy --locked --all-targets -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean.
- Mainnet chain-1776 Anvil: 4/4 passed in 54.34 s (nine-node single reward,
  five-window nine-node two-wallet campaign, 120-window retarget boundary,
  external Genesis activation without restart).
- Two-miner qualifications: 3/3 passed in 18.33 s.
- Nonzero-tip replay and journal isolation: 4/4 passed, including exact byte
  reconstruction, legacy nonzero-tip fail-closed, and SIGKILL-preserved quote
  with restart replay; the Mainnet non-ignored filter passed 26 tests with 4
  ignored.
- `cargo deny check`: advisories, bans, licenses, and sources pass.
- `python3 support/check_dependency_policy.py --require-inactive`: passes.
- `cargo audit --ignore RUSTSEC-2026-0387`: exits 0 with allowed unmaintained
  warnings. Unignored `cargo audit` fails solely on `RUSTSEC-2026-0387`, which
  remains the recorded narrow acceptance, not advisory clearance.
- `cargo build --locked --release` on macOS ARM64; `astatine --version` reports
  `0.1.0-mainnet.2`; `--help` and `mine --help` exit 0; `codesign --verify`
  passes.
- Python release and policy suite: 795 tests pass, including the annotated-tag
  remote-verification regression and the `.1` preservation checks.
- Not performed locally: Linux native qualification, Windows x86_64 native
  acceptance, distributed macOS ARM64 acceptance, and any Mainnet transaction.
  Exact-head hosted CI for the PR head is required and is not a substitute for
  distributed acceptance.

## 8.3 Local qualification evidence for `.3` (2026-12-12, macOS ARM64)

The `.3` candidate repeats the full qualification sequence; no `.1` or `.2`
result is presented as `.3` evidence.

- `cargo test --locked --bin astatine`: 431 passed, 0 failed, 35 ignored in
  137.13 s.
- `cargo clippy --locked --all-targets -- -D warnings`: clean.
- `cargo fmt --all -- --check`: clean.
- Mainnet chain-1776 Anvil: 4/4 passed in 56.45 s (nine-node single reward,
  five-window nine-node two-wallet campaign, 120-window retarget boundary,
  external Genesis activation without restart).
- Two-miner qualifications: 3/3 passed in 19.05 s.
- Nonzero-tip replay and journal isolation: 4/4 passed, including exact byte
  reconstruction, legacy nonzero-tip fail-closed, and SIGKILL-preserved quote
  with restart replay. The Mainnet non-ignored filter passed 26 tests with 4
  ignored.
- `cargo deny check`: advisories, bans, licenses, and sources pass.
- `python3 support/check_dependency_policy.py --require-inactive`: passes.
- `cargo audit --ignore RUSTSEC-2026-0387`: exits 0 with allowed yanked-crate
  warnings. Unignored `cargo audit` exits 1 and fails solely on
  `RUSTSEC-2026-0387`, which remains the recorded narrow acceptance, not
  advisory clearance.
- `cargo build --locked --release` on macOS ARM64; `astatine --version` reports
  `0.1.0-mainnet.4`; `--help` and `mine --help` exit 0; `codesign --verify`
  passes. `codesign -dv` reports `flags=0x20002(adhoc,linker-signed)` and
  `Signature=adhoc`; `TeamIdentifier` is not set.
- Python release and policy suite: 800 tests pass, including the install-guide,
  release-notes safety, macOS disclosure, `.1`/`.2` preservation, packager,
  provenance, and workflow-policy checks.
- macOS Gatekeeper investigation: a quarantined copy of the ad-hoc-signed
  `target/release/astatine` was launched on macOS 26.5.2. `syspolicyd` recorded
  `GK evaluateScanResult: 0`, `Prompt shown`, `bundle_id: NOT_A_BUNDLE`, then a
  Gatekeeper denial breadcrumb; the process exited with SIGKILL (137). No OS
  exception was clicked. `spctl` rejects the binary, and no Developer ID
  identity is present on the host. The app-centric "Open Anyway" control was
  not confirmed to be offered for this non-bundle CLI; the guide documents the
  supported UI and the source-build fallback.
- Not performed locally: Linux native qualification, Windows x86_64 native
  acceptance, distributed macOS ARM64 acceptance, real `.3` archive generation
  (requires the release workflow), and any Mainnet transaction. Exact-head
  hosted CI for the PR head is required and is not a substitute for
  distributed acceptance.

## 9. Remaining gates

The Mainnet release is not ready while any of the following is unresolved:

- exact-head hosted CI for the `v0.1.0-mainnet.4` tag commit (the preparation PR
  runs the same workflows on the branch head);
- Linux native qualification, macOS ARM64 acceptance, and Windows x86_64
  native smoke for the release commit; the hosted branch run is not a
  substitute for distributed acceptance;
- independent adversarial review of Mainnet loss-of-funds, unauthorized
  spending, and wallet-lockout paths for the release commit;
- independent adversarial review of install-guidance accuracy and release-body
  safety, including that the release body names only Mainnet.4 assets and no
  Testnet tag/asset;
- review of the macOS Gatekeeper disclosure and the per-application exception
  wording against the observed host behavior;
- confirmation that the `.1` and `.2` records and the `.2` draft (`479002708`)
  remain byte-for-byte unchanged and unpublished, and that the `.3` tag,
  release (`479723903`), and records remain unchanged;
- replay-durability verification for new Mainnet transactions, including
  priority-fee quote persistence and deterministic SIGKILL/restart
  reconstruction tests;
- the remaining owner-only actions in section 7;
- the protected-environment and tag-policy actions in section 4, including
  changing policy id `67258872` to the exact `v0.1.0-mainnet.4` tag;
- the three-platform archives, checksums, attestations, and draft verification;
- the recorded time-bounded Mainnet advisory acceptance and its expiry/change
  trigger; no Testnet `.9` acceptance is inherited.
