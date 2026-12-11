# Mainnet installation, upgrade, and recovery

This guide covers the `v0.1.0-mainnet.2` release: installation, explicit
Mainnet selection, the real-INJ authorization gate, journal migration and
backup, downgrade limits, and recovery. It applies to the chain-1776 deployment
only. Testnet guidance remains in the platform guides and the Testnet release
notes.

The earlier `v0.1.0-mainnet.1` tag remains at commit
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1` but is tagged-but-undrafted: no
draft, release, archive, or attestation exists for it, and it is not moved,
deleted, or supplemented.

Do not use this guide as evidence that a release exists or is published. Verify
the release, its tag, and its immutable status independently before installing.

## 1. Before installing

1. Verify the archive against `SHA256SUMS` and the GitHub build-provenance
   attestations for the exact tag.
2. Confirm the release is immutable and that the tag resolves to the expected
   commit.
3. Back up existing state before running any new binary:
   - the Testnet journal (`<data-root>/transactions/journal.json`), its archives,
     and the matching OS credential-store entry;
   - any Mainnet state under `<data-root>/chain-1776/` if it already exists;
   - `config.toml` and the wallet/keystore material.
4. Keep a recoverable copy of the previous binary.

The journal is authenticated but not encrypted. The HMAC key and checkpoint live
in the OS credential store. Copying only `journal.json`, moving the data root, or
changing `XDG_CONFIG_HOME` fails closed.

## 2. Install

Each archive contains exactly five files: the binary, `LICENSE-MIT`,
`THIRD_PARTY_LICENSES.md`, `BUILD-INFO.json`, and `INSTALL.md`. Extract into a
new empty directory, then place the binary on a user-owned path. Do not use
elevation. Do not overwrite an unexpected existing binary or symlink.

Confirm the binary version:

```text
astatine --version
```

Expect `astatine 0.1.0-mainnet.2`.

## 3. Network selection

Mainnet is never selected implicitly:

- `AppConfig::default()` selects Testnet. A fresh installation starts on
  Testnet.
- Select Mainnet explicitly with `--network mainnet` or through `astatine init`.
- A Testnet approval does not authorize Mainnet spending.
- A Mainnet approval does not survive a switch away and back; the authorization
  epoch advances and the saved approval is revoked.

Mainnet state is scoped to chain 1776:

| State | Path |
| --- | --- |
| Testnet journal (historical) | `<data-root>/transactions/journal.json` |
| Mainnet journal | `<data-root>/chain-1776/transactions/journal.json` |
| Mainnet archives and locks | under `<data-root>/chain-1776/` |

A Testnet journal, archive, approval, or session is never adopted by a Mainnet
configuration. A chain-1776 journal is never read by a Testnet configuration.

## 4. Verify the deployment before mining

With Mainnet selected and Genesis inactive:

```text
astatine nodes
```

Require all nine miner contracts to report a verified runtime and `WAIT GENESIS`.
A manifest entry without a verified runtime and ABI status blocks paid signing.
`astatine recover` and other read-only reconciliation paths remain available.

## 5. Real-INJ authorization

Paid Mainnet mining requires an explicit per-run authorization phrase:

```text
AUTHORIZE REAL INJ
```

The phrase is required even for a reduced-limit session. It binds the approval
to the selected network and authorization epoch. Genesis eligibility still blocks
paid work while inactive. Do not authorize real INJ before Genesis activation is
confirmed independently.

Automatic AST reward forwarding remains disabled. Verify rewards independently
before any manual transfer.

## 6. Journal migration (Testnet v9 to v10)

- A Testnet journal written by a v9 binary is upgraded in place to v10 on first
  open.
- The step changes the schema version and preserves existing entries, counters,
  transaction hashes, and receipt evidence. The optional priority-fee quote is
  written only for new nonzero-tip entries; zero-tip entries omit the quote and
  reconstruct exactly.
- A prior binary that uses `deny_unknown_fields` will reject a v10 journal or
  archive entry containing the new field. Downgrade is therefore not guaranteed.
- Back up the v9 journal before the first open. There is no supported in-place
  rollback after the upgrade.
- A Mainnet installation has no legacy journal. A schema-8-and-earlier journal
  presented in a Mainnet scope is refused before migration or checkpoint
  creation, because no legitimate pre-v9 Mainnet journal exists and an
  unanchored approval could bypass the real-INJ phrase.
- A schema-9 journal in a Mainnet scope is accepted only after the
  credential-store checkpoint and HMAC authenticate, and no legitimate Mainnet
  v9 journal exists.

## 7. Downgrade limitations

- Downgrade compatibility is not guaranteed.
- A v10 journal may be unreadable by an earlier binary.
- Restoring an older binary does not restore an older journal, and restoring an
  older journal without its matching credential-store anchor fails closed.
- Keep both the previous binary and a complete state backup until the new
  version is verified in operation.

## 8. Recovery and reserved liabilities

`astatine recover` is read-only. It never signs or broadcasts, and it does not
clear a reserved liability without evidence.

- A confirmed on-chain receipt settles the original journal entry.
- A transaction dropped from the txpool remains reserved; the nonce and maximum
  exposure stay accounted.
- If no receipt ever exists, an operator-assisted wallet action at the reserved
  nonce can unblock the wallet, but the original entry and its reserved exposure
  remain. The CLI has no supported clearing command for that entry.
- A retained priority-fee quote is used to reconstruct a new nonzero-tip
  transaction deterministically. The reconstruction is replayed only when the
  re-signed hash matches the journaled transaction hash.
- Raw signed bytes are not stored. A journal or backup reader cannot broadcast
  a persisted ready-to-broadcast artifact.
- A legacy nonzero-tip entry without the quote remains fail-closed and requires
  manual recovery. This residual is accepted only for genuine legacy schema-v1
  transactions that cannot occur in a fresh Mainnet installation.

## 9. Incident notes

- A network change is transactional. A cancelled or failed `init` switch does not
  mutate the previous network's journal or its approval.
- An interrupted target-network transition is resolved before a new approval is
  requested.
- Network changes are blocked while an unresolved legacy liability exists.
- Preserve journals and credential-store entries for diagnosis. Do not delete or
  reset them.
