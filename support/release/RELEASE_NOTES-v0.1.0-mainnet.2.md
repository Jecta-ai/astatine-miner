# Astatine Miner v0.1.0-mainnet.2 — Mainnet prerelease

Native binaries for the Injective EVM Mainnet (chain 1776) on macOS ARM64,
Linux x86_64, and Windows x86_64. This candidate pins the audited chain-1776
deployment and keeps Mainnet state isolated from Testnet state. Real-INJ
spending requires an explicit Mainnet network selection and a separate per-run
authorization.

Genesis is inactive for this deployment, so paid work remains blocked even after
Mainnet is selected. This record does not activate Genesis, change the
RevenueController phase, or perform a Mainnet transaction.

## Highlights

- Bundles the audited chain-1776 deployment: the AST token, nine ordered miner
  contracts, the Genesis Coordinator, and the deployed RevenueController.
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

## Deployment identity

| Item | Value |
| --- | --- |
| Network | Injective EVM Mainnet |
| Chain ID | `1776` |
| AST token | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| Token name / symbol / decimals | `Astatine` / `AST` / `9` |
| Mining nodes | nine ordered contracts, audited order |
| Genesis Coordinator | `0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b` |
| Revenue recipient | `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C` (`AstatineRevenueController`) |
| Initial reward | `1` AST per 180-second window |
| Submission fee | `0.003` INJ |
| Retarget interval | `120` windows |
| Phase 1 liquidity target | `350` INJ (deployed, immutable) |
| Genesis state | inactive |

The complete address list, runtime hashes, deployment transactions, compiler
identity, and source pins are in `docs/MAINNET_DEPLOYMENT_AUDIT.md` and
`deployments/mainnet.toml`.

## Revenue routing

The Mainnet `revenueRecipient` on all nine miners is the deployed
`AstatineRevenueController` at `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C`,
not the Testnet fee recipient. Submission fees accrue to the controller and are
collected through its runner-only path.

Buyback disposal transfers AST to a dead address and does **not** reduce ERC-20
`totalSupply`. It is not a burn. Automatic AST forwarding remains disabled.

The RevenueController's 30/40/30 split (treasury/staking/buyback) is implemented but not active, and
Phase 2 has not started. Automatic AST reward forwarding remains disabled.

## Downloads

| Platform | Archive | Binary |
|---|---|---|
| macOS ARM64 | `astatine-v0.1.0-mainnet.2-macos-arm64.tar.gz` | `astatine` |
| Linux x86_64 | `astatine-v0.1.0-mainnet.2-linux-x86_64.tar.gz` | `astatine` |
| Windows x86_64 | `astatine-v0.1.0-mainnet.2-windows-x86_64.zip` | `astatine.exe` |

Additional assets:

- `SHA256SUMS`
- `release-provenance.json`

The release body is this notes file. Each binary archive contains exactly five
files: the binary, `LICENSE-MIT`, `THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`,
and `INSTALL.md`.

Verify the exact asset inventory and digests against the authenticated release
record, and verify the GitHub build-provenance attestations for the exact tag
before installing. Never trust an archive alone. Binaries are format-validated
per target (Mach-O ARM64, ELF x86-64, PE x86-64); format validation does not
prove source-to-binary linkage.

## Install and select Mainnet

Installation, upgrade, and verification steps are in
`docs/MAINNET_INSTALL_AND_UPGRADE.md`. Platform guides:

- macOS ARM64: `MACOS_ARM64.md`
- Linux x86_64: `LINUX_X86_64.md`
- Windows x86_64: `WINDOWS_X86_64.md`

Selecting Mainnet is explicit:

1. Keep the default Testnet selection unless Mainnet is intended.
2. Select Mainnet with `--network mainnet` or through `astatine init`.
3. Run `astatine nodes` and confirm all nine contracts report a verified runtime
   and `WAIT GENESIS`.
4. Do not authorize real INJ while Genesis is inactive.

A Mainnet paid session requires the separate `AUTHORIZE REAL INJ` phrase. The
authorization is bound to the network and the authorization epoch; changing the
network invalidates it.

## Upgrade, backup, and downgrade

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
real-INJ spending. The earlier `v0.1.0-mainnet.1` tag remains at commit
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1` but has no draft, release, archive,
or attestation; it is not moved, deleted, or supplemented.

The Mainnet release selects owner self-approval as its own separate,
time-bounded risk decision recorded in `docs/MAINNET_SECURITY_DECISIONS.md`. It
does not inherit the Testnet `.9` policy or scope, and it does not extend the
Testnet `.9` self-approval.

The recorded time bound is: expires at first publication of v0.1.0-mainnet.2, whichever comes first.

The recorded scope is: v0.1.0-mainnet.2 only; owner self-approval with no independent second approver; does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ spending beyond the miner operator's own approved cap; not inherited from or extending the Testnet.9 self-approval; publication itself remains a separate manual owner action.

For Mainnet only, `RUSTSEC-2026-0387` has a time-bounded acceptance that was
revalidated on `2026-12-12` and expires on `2027-01-10` or on any lockfile or
dependency-graph change, whichever is earlier. The `.2` acceptance is recorded
for this candidate and is not inherited from the `.1` record. The affected `crypto-bigint 0.5.5` entry is a guarded, inactive
lockfile entry. This is not an advisory-clean claim: an unignored `cargo audit`
still fails, and no binary-absence or non-exploitability claim is made. The
Testnet `.9` and Mainnet `.1` acceptances are not inherited.

The legacy schema-v1 availability residual is accepted only for genuine legacy
schema-v1 transactions that cannot occur in a fresh Mainnet installation. It
does not extend to newly created Mainnet transactions with nonzero priority
fees, which retain the quote and reconstruct exactly.

## Known limitations

- Single-RPC trust for live reads; the all-node runtime gate runs at startup.
- A nonce consumed outside the miner settles the on-chain nonce but does not
  clear the reserved journal liability; manual reconciliation is required.
- A journal persistence failure immediately after signing can leave an
  unbroadcast intent in memory until a later successful persist makes it a
  prepared liability.
- Inclusion remains subject to the txpool race; an accepted broadcast is not
  proof of inclusion.
- No paid Mainnet transaction was used for qualification. Genesis activation and
  operator dry-run evidence are separate pre-publication gates.

## Corresponding source and licensing

The first-party source is MIT-licensed (`LICENSE-MIT`). Third-party notices are
in `THIRD_PARTY_LICENSES.md`, generated from `Cargo.lock` with the pinned
`cargo-about`. The corresponding source for the exact tag is the repository
source at that tag; it is not included inside the binary archives. Obtain it
with the exact-tag source archive or a clone checked out at the tag, and verify
the tag and commit against `SOURCE_PROVENANCE-v0.1.0-mainnet.2.md`.
