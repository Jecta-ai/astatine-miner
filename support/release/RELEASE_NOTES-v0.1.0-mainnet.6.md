# Astatine Miner v0.1.0-mainnet.6 — Mainnet prerelease

Native binaries for the Injective EVM Mainnet (chain 1776) on macOS ARM64,
Linux x86_64, and Windows x86_64. This candidate keeps the reviewed chain-1776
deployment, whose runtime and source identity are recorded, and the
Mainnet/Testnet state isolation introduced in the `.2` candidate. It adds
production RPC resilience and automatic per-node finalization recovery for
temporary Injective EVM RPC inconsistencies while preserving every existing
transaction, journal, spending-cap, and deployment-pin safeguard. It uses a
lightweight release tag pointing directly at the exact approved source
commit (the Testnet.9 model): GitHub must record that exact commit
as verified before the draft-only release workflow can run, and no signed
annotated tag is required. Real-INJ spending still requires an explicit
Mainnet network selection and a separate per-run authorization.

**Publishing this CLI release does not activate Genesis, does not change the
RevenueController phase, and does not authorize real-INJ spending.** Genesis is
inactive for this deployment, so paid work remains blocked even after Mainnet is
selected. This record does not perform a Mainnet transaction.

## Highlights

- Raises the `finalizeWindow()` gas floor to `500,000` and uses
  `max(500,000, ceil(estimated_gas * 1.30))` with checked arithmetic and the
  existing `10,000,000` upper bound. Proof submissions keep the existing 1.20
  multiplier and gain no floor or simulation fallback.
- Pins `eth_estimateGas` and finalization simulations to an explicit verified
  canonical block number and reads the EIP-1559 base fee from the verified
  snapshot instead of `latest`, avoiding intermittent latest-block and
  header-resolution failures.
- Classifies Injective read-only RPC infrastructure failures precisely
  (`header not found`, `could not find results for height`, ambiguous read-only
  `-32000`/`-32603`, HTTP 429/5xx, timeouts, truncated bodies) while preserving
  deterministic contract-revert decoding, terminal execution failures,
  provider-message redaction, and conservative write-path handling.
- Recovers fee preparation safely when priority-fee or gas-price RPCs are
  temporarily unavailable by deriving a bounded nonzero EIP-1559 priority fee
  from the verified base fee; malformed, overflowing, or unreasonable quotes
  are rejected and transaction type remains EIP-1559.
- Retries transient gas estimation with bounded backoff and jitter against
  refreshed verified snapshots. If finalization estimation remains unavailable,
  a `500,000`-gas `eth_call` simulation against fresh verified state is
  required before signing; genuine reverts are never bypassed and proofs never
  use the fallback.
- Eliminates permanent `Finalization blocked` states for temporary RPC
  failures, including ambiguous `-32000` errors on `eth_getBalance`,
  `eth_getTransactionCount`, `eth_estimateGas`, block/receipt/transaction
  lookups, and `eth_call`. Unavailable balance is treated as unknown balance,
  never as confirmed insufficient balance.
- Runs independent per-node recovery with `1s → 2s → 5s → 10s → 15s → 30s`
  capped backoff and bounded jitter, continuously probing at the 30-second cap,
  resetting after recovery, clearing obsolete window state, and preserving
  terminal safety blocks (spending caps, unresolved/ambiguous transactions,
  duplicates, deterministic reverts, identity/journal failures).
- Keeps transient observer/node failures as concise dashboard recovery states
  (`Synchronizing network...`, `Recovering RPC connection...`,
  `Finalization pending...`, `Retrying...`) with detailed sanitized reasons in
  the bounded diagnostics buffer, automatically restoring normal status after
  recovery while keeping terminal financial/safety warnings visible.
- Read-only Mainnet validation reproduced the `328,099` gas estimate and
  `300,000`-gas revert / `500,000`-gas success across all nine deployed
  contracts at block `197173462` and verified all runtime hashes; no Mainnet
  transaction was signed, broadcast, or included.
- Accepts the zero owner only for the exact audited Mainnet AST token whose
  ownership the owner intentionally renounced; unexpected nonzero owners are
  rejected. Historical snapshots and original-owner records are preserved.
- Bundles the chain-1776 deployment whose runtime and source identity are
  recorded: the AST token, nine ordered miner contracts, the Genesis
  Coordinator, and the deployed RevenueController.
- Requires an explicit network selection. A new installation still starts on
  Testnet and does not silently move to Mainnet.
- Requires a fresh `AUTHORIZE REAL INJ` phrase for a Mainnet paid session. A
  Testnet approval cannot be reused on Mainnet, and a Mainnet approval cannot
  survive a switch away and back.
- Scopes journals, archives, locks, and OS checkpoint entries per chain. Testnet
  keeps `<data-root>/transactions/journal.json`; Mainnet uses
  `<data-root>/chain-1776/transactions/journal.json`.
- Retains the EIP-1559 priority-fee quote for new nonzero-tip journal entries so
  a signed intent can be reconstructed deterministically after a restart. Raw
  signed bytes are deliberately not stored.
- Refuses unanchored schema-8-and-earlier journals in a Mainnet scope. A Mainnet
  installation has no legitimate legacy journal to migrate.
- Keeps automatic AST reward forwarding disabled. Rewards must be verified
  independently before any manual transfer.
- Makes the Mainnet install path self-contained: exact tag and asset names,
  checksum verification, GitHub attestation verification, extraction, and a
  user-owned install location are documented for all three platforms.
- Discloses the macOS code-signing and Gatekeeper status plainly instead of
  implying Developer ID signing or notarization.
- Requires a lightweight tag pointing directly at the exact approved
  source commit. Verification is fail-closed: an annotated tag is rejected,
  and GitHub must record the exact source commit as verified (`verified`
  true, reason `valid`).

## Deployment identity

| Item | Value |
| --- | --- |
| Network | Injective EVM Mainnet |
| Chain ID | `1776` |
| AST token | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| AST token owner | zero address (`0x0000000000000000000000000000000000000000`); ownership intentionally renounced |
| Original audited owner (historical) | `0x2B8b9f9559a9963315A83A4400Da868274Be26C0` |
| Token name / symbol / decimals | `Astatine` / `AST` / `9` |
| Mining nodes | nine ordered contracts, audited order |
| Genesis Coordinator | `0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b` |
| Revenue recipient | `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C` (`AstatineRevenueController`) |
| Initial reward | `1` AST per 180-second window |
| Submission fee | `0.003` INJ |
| Retarget interval | `120` windows |
| Phase 1 liquidity target | `350` INJ (deployed, immutable) |
| Genesis state | inactive |

No contract was redeployed for this candidate. The complete address list,
runtime hashes, deployment transactions, compiler identity, and source pins are
in `docs/MAINNET_DEPLOYMENT_AUDIT.md`, `deployments/mainnet.toml`, and
`support/release/mainnet-distribution-inventory.json`.

## Revenue routing

The Mainnet `revenueRecipient` on all nine miners is the deployed
`AstatineRevenueController` at `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C`,
not the Testnet fee recipient. Submission fees accrue to the controller and are
collected through its runner-only path.

Buyback disposal transfers AST to a dead address and does **not** reduce ERC-20
`totalSupply`. It is not a burn. Automatic AST reward forwarding remains disabled.

The RevenueController's 30/40/30 split (treasury/staking/buyback) is implemented
but not active, and Phase 2 has not started.

## Downloads

| Platform | Archive | Binary |
|---|---|---|
| macOS ARM64 | `astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz` | `astatine` |
| Linux x86_64 | `astatine-v0.1.0-mainnet.6-linux-x86_64.tar.gz` | `astatine` |
| Windows x86_64 | `astatine-v0.1.0-mainnet.6-windows-x86_64.zip` | `astatine.exe` |

Additional assets:

- `SHA256SUMS`
- `release-provenance.json`

The release body is this notes file. Each binary archive contains exactly five
files under one platform root directory: the binary, `LICENSE-MIT`,
`THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`.

Use only the `v0.1.0-mainnet.6` assets above for Mainnet. Do not use the Testnet.9 platform guides at the repository root for a Mainnet installation: their copy-paste blocks download historical Testnet assets. The Mainnet platform guides are:

- macOS ARM64: [docs/MAINNET_MACOS_ARM64_INSTALL.md](https://github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/docs/MAINNET_MACOS_ARM64_INSTALL.md)
- Linux x86_64: [docs/MAINNET_LINUX_X86_64_INSTALL.md](https://github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/docs/MAINNET_LINUX_X86_64_INSTALL.md)
- Windows x86_64: [docs/MAINNET_WINDOWS_X86_64_INSTALL.md](https://github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/docs/MAINNET_WINDOWS_X86_64_INSTALL.md)
- Cross-platform install, upgrade, journal, and recovery:
  [docs/MAINNET_INSTALL_AND_UPGRADE.md](https://github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/docs/MAINNET_INSTALL_AND_UPGRADE.md)

### Verify before installing

Installation is authorized only after this release is published as an immutable
release. Do not install from a draft or from an arbitrary mirror. Run each
command and stop on any failure.

```sh
set -euo pipefail
repo=Jecta-ai/astatine-miner
repo_id=1454137135
tag=v0.1.0-mainnet.6
asset=astatine-v0.1.0-mainnet.6-macos-arm64.tar.gz   # or the Linux archive
test "$(gh api "repos/$repo" --jq .id)" = "$repo_id"
test "$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft)" = false
test "$(gh release view "$tag" --repo "$repo" --json isImmutable --jq .isImmutable)" = true
gh release verify "$tag" --repo "$repo"

# Resolve the lightweight tag's direct commit. This is the source digest used by
# the build-provenance attestation; compare it with the authenticated release
# record.
tag_refs="$(git ls-remote "https://github.com/$repo.git" \
  "refs/tags/$tag" "refs/tags/$tag^{}")"
source_commit="$(printf '%s\n' "$tag_refs" | \
  awk -v ref="refs/tags/$tag" '$2 == ref { print $1 }')"
test -n "$source_commit"
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.type)" = commit
test "$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha)" = "$source_commit"

base="https://github.com/$repo/releases/download/$tag"
curl --fail --location --proto '=https' --tlsv1.2 --output "$asset" "$base/$asset"
curl --fail --location --proto '=https' --tlsv1.2 --output SHA256SUMS "$base/SHA256SUMS"
curl --fail --location --proto '=https' --tlsv1.2 --output release-provenance.json "$base/release-provenance.json"

grep -F "  $asset" SHA256SUMS
grep -F "  $asset" SHA256SUMS | shasum -a 256 -c -   # Linux: sha256sum -c -
gh attestation verify "./$asset" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-digest "$source_commit" --source-ref "refs/tags/$tag"
```

Windows users run the PowerShell equivalent in
`docs/MAINNET_WINDOWS_X86_64_INSTALL.md`; do not skip the checksum or attestation
step. SHA-256 digests in `SHA256SUMS` are the release-record digests. A checksum
and archive from the same unauthenticated source alone do not authenticate a
publisher. Format validation and attestations do not prove bit-for-bit
reproducible compilation.

## macOS Gatekeeper and code-signing status

The macOS ARM64 binary is **ad-hoc/linker-signed only**. It is **not Developer ID signed** and **not notarized**. Ad-hoc signing is not equivalent to Developer ID signing or notarization and does not authenticate the publisher.

On a quarantined download, Gatekeeper can deny launch. A controlled test on
macOS 26.5.2 observed the Gatekeeper prompt, a denial breadcrumb, and process
termination for a quarantined copy of this bare CLI. The only sanctioned
per-application exception is Apple's own UI: after a blocked launch, use
**System Settings → Privacy & Security → Open Anyway** if the operating system
offers it, and/or **Control-click → Open** for an app-style launch. Those actions
require the operator's separate, explicit decision. This release does not
disable Gatekeeper globally, does not strip the quarantine attribute, and does
not click an OS exception on the operator's behalf.

For this non-bundle command-line executable, the app-centric **Open Anyway**
control was not confirmed to be offered on the tested host. If the supported UI
is not offered, use the source-build fallback: build from the exact tag with the
pinned Rust toolchain, verify the build output locally, and install that
locally built binary. Do not disable Gatekeeper, alter system policy, or remove
quarantine to force the release archive to run. See
`docs/MAINNET_MACOS_ARM64_INSTALL.md` for the exact commands and disclosure.

## Install and select Mainnet

Installation, upgrade, and verification steps are in the
[Mainnet installation and upgrade guide](https://github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/docs/MAINNET_INSTALL_AND_UPGRADE.md).
Selecting Mainnet is explicit:

1. Keep the default Testnet selection unless Mainnet is intended.
2. Select Mainnet with `astatine init --network mainnet` (or interactively
   through `astatine init`).
3. Run `astatine nodes` and confirm all nine contracts report a verified runtime
   and `WAIT GENESIS`.
4. Do not authorize real INJ while Genesis is inactive.

A Mainnet paid session requires the separate `AUTHORIZE REAL INJ` phrase. The
authorization is bound to the network and the authorization epoch; changing the
network invalidates it.

## Upgrade, backup, and downgrade

Upgrading from `v0.1.0-mainnet.5` to `v0.1.0-mainnet.6` keeps journal schema v10, transaction intent binding, wallet files, configuration format, and spending authorization state unchanged. Existing Mainnet journals and reserved exposure are retained; no journal is deleted, reset, or silently migrated, and the operator backup/recovery rules below remain in force.

- Back up the Testnet journal, archives, configuration, and the matching
  credential-store entry before running this binary for the first time.
- A Testnet journal written by v9 is upgraded in place to v10 on first open. A
  prior binary that rejects unknown fields will refuse a v10 journal or archive
  entry that contains the priority-fee field.
- Mainnet state is isolated under `<data-root>/chain-1776/`. No Testnet journal,
  archive, approval, or session is adopted on Mainnet.
- A Mainnet installation has no legacy journal. A schema-8-and-earlier journal
  presented in a Mainnet scope is refused before migration or checkpoint
  creation. A schema-9 journal is accepted only after the credential-store
  checkpoint and HMAC authenticate, and no legitimate Mainnet v9 journal exists.
- Restoring only `journal.json`, moving the data root, or changing
  `XDG_CONFIG_HOME` fails closed because the HMAC key and checkpoint live in the
  OS credential store.
- Downgrade compatibility is not guaranteed. Keep a recoverable copy of the
  previous binary and state before upgrading.
- `astatine recover` is read-only. It never signs or broadcasts, and it does not
  clear a reserved liability without evidence.
- If an operator-assisted wallet action consumes a reserved nonce, the original
  journal entry and its reserved exposure remain; the CLI has no supported
  clearing command.

## Release authorization and security status

This record prepares a draft-only Mainnet candidate. It does not authorize
publication, tag creation, Genesis activation, a controller phase change, or
real-INJ spending.

The prior Mainnet records remain preserved and are not moved, deleted, or
supplemented:

- `v0.1.0-mainnet.1` remains an annotated tag at
  `8bb12f3f02a3c3753f9ffd4a48b5342817f858c1`, tagged-but-undrafted; no draft,
  release, archive, or attestation exists for it.
- `v0.1.0-mainnet.2` remains an annotated tag at
  `ab2de599db49d4caaa275c724d91235ab84f04be`. Its draft release
  (`479002708`) was never published; its notes, provenance, and draft assets are
  preserved and are not rewritten by `.6`.
- `v0.1.0-mainnet.3` remains an annotated tag at
  `73e6f8d7cae5f974486218db6dbd257e30ed3a46`, peeling to
  `b4132b8bbd68bce3d2a44d3c11196ea675b473c9`. Its release (`479723903`),
  notes, and provenance are preserved and are not rewritten by `.6`.
- `v0.1.0-mainnet.4` remains a lightweight tag at
  `be31a37ad6642834ebea1c6272ba3bf5800cc7dc`; its notes and provenance are
  preserved byte-for-byte and are not rewritten by `.6`.
- `v0.1.0-mainnet.5` remains a lightweight tag at
  `c341cf8c11bddaad89678fe782b8ddf4d9204bbd`; its immutable prerelease and its
  notes and provenance are preserved byte-for-byte and are not rewritten by
  `.6`. The `.5`-only owner self-approval and advisory acceptance expired on
  first publication of `v0.1.0-mainnet.5` and are not inherited.

The Mainnet release selects owner self-approval as its own separate,
time-bounded risk decision recorded for `.6` in
`docs/MAINNET_SECURITY_DECISIONS.md`. It does not inherit the Testnet `.9`
policy or the Mainnet `.1`, `.2`, `.3`, `.4`, or `.5` records, and it does not
extend any earlier self-approval. No independent human release approver is
asserted; a compromised or mistaken owner account could approve the draft.

The recorded time bound is: expires at first publication of v0.1.0-mainnet.6, whichever comes first.

The recorded scope is: v0.1.0-mainnet.6 only; owner self-approval with no independent second approver; does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ spending beyond the miner operator's own approved cap; not inherited from or extending the Testnet.9, Mainnet.1, Mainnet.2, Mainnet.3, Mainnet.4, or Mainnet.5 self-approvals; publication itself remains a separate manual owner action.

For Mainnet only, a `RUSTSEC-2026-0387` acceptance is recorded for `.6`,
revalidated on `2026-12-23` and conditional on `crypto-bigint 0.5.5`
remaining outside the active build graph and the existing guarded audit
exception being retained. The acceptance expires at the earliest of
`2027-01-10`, first publication of `v0.1.0-mainnet.6`, or any further
lockfile/dependency-graph change. This is not an advisory-clean claim: an
unignored `cargo audit` still fails, and no binary-absence or
non-exploitability claim is made. The Testnet `.9` and Mainnet `.1`, `.2`,
`.3`, `.4`, and `.5` acceptances are not inherited.

Tag creation, workflow dispatch, and draft creation are separate owner
actions: the lightweight tag is pushed by the owner, and the draft-only
release workflow creates the draft only after dispatch and
protected-environment approval. Publication remains a separate manual owner
action.

The legacy schema-v1 availability residual is accepted only for genuine legacy
schema-v1 transactions that cannot occur in a fresh Mainnet installation. It
does not extend to newly created Mainnet transactions with nonzero priority
fees, which retain the quote and reconstruct exactly.

## Known limitations

- Live state, broadcast, nonce, receipt, and balance reads remain bound to the
  selected primary RPC. The bundled archival endpoint is used only for
  read-only fee/simulation fallback when no custom primary is configured and
  the archival endpoint proves the exact expected block hash; broadcast and
  transaction-bearing requests never fall back.
- Transient errors are retried with bounded backoff forever at a 30-second cap;
  terminal safety conditions (spending-cap exhaustion, duplicate or stale
  transactions, genuine deterministic reverts, unresolved signed transactions,
  identity or journal failures) still require the documented operator action.
- Unavailable balance is never treated as sufficient or insufficient; signing
  waits for exact fresh balance reads, while the existing spending cap and
  maximum-exposure accounting remain authoritative.
- A nonce consumed outside the miner settles the on-chain nonce but does not
  clear the reserved journal liability; manual reconciliation is required.
- A journal persistence failure immediately after signing can leave an
  unbroadcast intent in memory until a later successful persist makes it a
  prepared liability.
- Inclusion remains subject to the txpool race; an accepted broadcast is not
  proof of inclusion.
- No paid Mainnet transaction was used for qualification. Read-only Mainnet
  validation at explicit blocks and deterministic mocked-RPC regression tests
  do not replace a paid dry-run or Genesis activation; those remain separate
  pre-publication gates.
- The deployment audit is a runtime/source-identity record, not a third-party
  security audit.
- The macOS binary is ad-hoc signed with no Developer ID identity and is not
  notarized, as disclosed above; Linux and Windows binaries do not carry a
  vendor OS code-signing signature either.
- Windows and CUDA/GPU operation remain unqualified for this release.

## Corresponding source and licensing

The first-party source is MIT-licensed (`LICENSE-MIT`). Third-party notices are
in `THIRD_PARTY_LICENSES.md`, generated from `Cargo.lock` with the pinned
`cargo-about`. The corresponding source for the exact tag is the repository
source at that tag; it is not included inside the binary archives. Obtain it
with the exact-tag source archive or a clone checked out at the tag, and verify
the tag and commit against
[`support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.6.md`](https://github.com/Jecta-ai/astatine-miner/blob/v0.1.0-mainnet.6/support/release/SOURCE_PROVENANCE-v0.1.0-mainnet.6.md).
