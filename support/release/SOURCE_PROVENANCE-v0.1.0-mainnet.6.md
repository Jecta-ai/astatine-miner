# Astatine Miner v0.1.0-mainnet.6 source provenance preparation

This record describes the source and deployment state prepared for the
`v0.1.0-mainnet.6` candidate. It is a source/provenance preparation record, not
a deployment attestation, not a tag or publication authorization. It records
read-only verification observations made at explicit Mainnet blocks without any
transaction, signature, or broadcast.

The candidate starts from the `v0.1.0-mainnet.5` merge commit
`c341cf8c11bddaad89678fe782b8ddf4d9204bbd` and adds the `.6` production RPC
resilience, gas-policy, and automatic finalization-recovery changes together
with the `.6` metadata records. The `.5` release is published and immutable
(2026-12-16); its release notes, source provenance, and all earlier Mainnet and
Testnet records are preserved byte-for-byte and are not modified by this
record. No contract was redeployed. No Mainnet transaction was signed,
broadcast, or included. Genesis remains inactive.

The exact release commit is whatever the `v0.1.0-mainnet.6` lightweight tag
points directly at; the release workflow verifies that the lightweight tag's
direct ref is the checked-out commit, that the commit is an ancestor of `main`,
that GitHub records that exact commit as verified, and that the exact-commit
hosted checks passed.

## Changes in this candidate

The `.5` candidate at `c341cf8c11bddaad89678fe782b8ddf4d9204bbd` and its
release records are preserved byte-for-byte and are not modified by this
record. The `.6` candidate applies the production resilience hardening:

1. **Finalization gas policy.** `finalizeWindow()` uses
   `max(500_000, ceil(estimated_gas * 1.30))` with checked arithmetic and the
   existing `10,000,000` upper bound; zero and overflowing estimates are
   rejected. `submitSolution()` and other actions keep the existing 1.20
   multiplier with no floor and no simulation fallback. The 500,000 gas floor
   is charged through the existing maximum-exposure/session-cap accounting; no
   spending cap is raised automatically.
2. **Explicit block pinning and verified fee market.** `eth_estimateGas` and
   finalization `eth_call` simulations pass an explicit verified canonical
   block number, never `latest`. The EIP-1559 base fee is read from the
   verified `BlockSnapshot`, which now parses optional `baseFeePerGas` from the
   same block response used to verify the snapshot hash. Priority-fee
   resolution tries `eth_maxPriorityFeePerGas`, then `eth_gasPrice`, then a
   bounded nonzero priority derived from the verified base fee; malformed,
   overflowing, zero-max-fee, and unreasonable fee quotes are rejected; the
   transaction type remains EIP-1559.
3. **Precise RPC error classification.** Read-only Injective RPC failures
   including `header not found`, `could not find results for height`, ambiguous
   `-32000`/`-32603`, HTTP 429/5xx, timeouts, truncated bodies, and stale
   snapshot views are classified as bounded-recovery transient failures. Data-
   bearing responses with non-empty revert data, code `3`, explicit
   deterministic execution messages, malformed responses, and conservative
   `eth_sendRawTransaction` handling remain non-transient. Provider messages
   are withheld; only safe internal class labels (`block-sync`, `rate-limited`,
   `provider-internal`, `contract-revert`, `execution-failure`, `terminal`) are
   shown. `WindowExpired`/`WindowNotExpired` revert decoding is preserved.
4. **Resilient estimation and conservative fallback.** Transient fee-quote
   failures retry with bounded backoff and jitter, refreshing the verified
   snapshot and revalidating transaction intent between attempts. Finalization
   estimation exhaustion may use a 500,000-gas `eth_call` simulation only after
   it succeeds against fresh verified state; genuine reverts are never retried
   or simulated over, and proofs never use the fallback.
5. **Read-only archival fallback.** When the bundled primary RPC (never a custom
   primary) fails transiently on fee estimation or finalization simulation,
   the bundled archival endpoint may serve that read-only request only after
   proving the exact expected block number and hash before and after the call.
   Broadcast, receipts, nonces, balances, and snapshots never fall back.
6. **Automatic finalization and node recovery.** Pre-sign read-only failures,
   including ambiguous `eth_getBalance` errors, are recoverable per-node
   retries rather than permanent `Finalization blocked` states. Unavailable
   balances are unknown balances, never confirmed insufficient balances.
   Recovery uses bounded exponential backoff with jitter
   (`1s → 2s → 5s → 10s → 15s → 30s` maximum), continues periodic probes at
   the cap, resets after recovery, clears obsolete window state, and preserves
   terminal safety blocks (spending-cap exhaustion, duplicate/stale attempts,
   genuine deterministic reverts, unresolved transactions, identity/journal
   failures). Transaction jar entries, exposure, and the journal schema remain
   unchanged (v10).
7. **Journal monitor and UX.** Transient canonical-check, transaction-details,
   and reward-evidence failures preserve journal state instead of marking
   settled entries uncertain or clearing evidence. Transient observer/node
   failures show concise amber recovery status (`Synchronizing network...`,
   `Recovering RPC connection...`, `Finalization pending...`, `Retrying...`),
   restore normal status after recovery, keep detailed sanitized reasons in the
   bounded 64-entry diagnostics buffer, and keep terminal safety states visible
   ahead of recovery indicators.

## Deployment identity (chain 1776)

Current deployment values are authoritative in `deployments/mainnet.toml` and
the `.6` release inventory. `docs/MAINNET_DEPLOYMENT_AUDIT.md` is preserved as a
pre-renunciation historical snapshot; the TOML manifest and `.6` inventory
record the current intentionally renounced zero owner and retain the original
owner as a historical field.

| Item | Value |
| --- | --- |
| Chain ID | `1776` |
| AST token | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| AST token owner (current) | `0x0000000000000000000000000000000000000000` (intentionally renounced) |
| AST token original owner (historical record) | `0x2B8b9f9559a9963315A83A4400Da868274Be26C0` |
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

The contract source pins are unchanged from `.5`; no contract was rebuilt or
redeployed for `.6`.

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

- deployed 350 INJ Phase 1 target intentional and approved (`.4` record,
  preserved);
- a Mainnet `.6`-only `RUSTSEC-2026-0387` acceptance recorded for `.6` and
  revalidated on `2026-12-23`, conditional on `crypto-bigint 0.5.5` remaining
  outside the active build graph and the existing guarded audit exception
  being retained; it expires at the earliest of `2027-01-10`, first publication
  of `v0.1.0-mainnet.6`, or a further lockfile/dependency-graph change, and is
  not an advisory-clean claim and does not inherit the `.5` or earlier
  acceptances;
- quote-based replay design approved for the retained priority-fee inputs
  (preserved `.4` record);
- legacy schema-v1 availability residual accepted only in its documented narrow
  scope (preserved `.4` record).

The Mainnet separation-of-duties decision selects the existing owner
self-approval model as a separate, explicit, time-bounded `.6`-only risk
decision. It is not inherited from the Testnet `.9` policy or the Mainnet
`.1`, `.2`, `.3`, `.4`, or `.5` records, and it does not assert an independent
human release approver. The recorded time bound is: expires at first publication of v0.1.0-mainnet.6, whichever comes first. The recorded scope is: v0.1.0-mainnet.6 only; owner self-approval with no independent second approver; does NOT authorize Genesis activation, RevenueController Phase 2, or real-INJ spending beyond the miner operator's own approved cap; not inherited from or extending the Testnet.9, Mainnet.1, Mainnet.2, Mainnet.3, Mainnet.4, or Mainnet.5 self-approvals; publication itself remains a separate manual owner action.

## Release status and preserved records

`v0.1.0-mainnet.1` remains an annotated tag at
`8bb12f3f02a3c3753f9ffd4a48b5342817f858c1`. Its release run failed before draft
creation; no checksum, archive, attestation, or draft was created for it. The
tag and its notes/provenance records are not moved, deleted, or supplemented.

`v0.1.0-mainnet.2` remains an annotated tag at
`ab2de599db49d4caaa275c724d91235ab84f04be`. Its draft release (`479002708`) is
unpublished. The `.2` notes, provenance, and draft assets are preserved and are
not rewritten, moved, or supplemented by `.6`.

`v0.1.0-mainnet.3` remains an annotated tag at
`73e6f8d7cae5f974486218db6dbd257e30ed3a46`, peeling to
`b4132b8bbd68bce3d2a44d3c11196ea675b473c9`. Release `479723903` and the `.3`
notes and provenance are preserved and are not rewritten, moved, or
supplemented by `.6`.

`v0.1.0-mainnet.4` remains a lightweight tag at
`be31a37ad6642834ebea1c6272ba3bf5800cc7dc`; its notes and provenance are
preserved byte-for-byte and are not rewritten, moved, or supplemented by `.6`.

`v0.1.0-mainnet.5` remains a lightweight tag at
`c341cf8c11bddaad89678fe782b8ddf4d9204bbd` and is a published immutable
prerelease (2026-12-16). Its notes and provenance are preserved byte-for-byte
and are not rewritten, moved, or supplemented by `.6`; the `.5`-only owner
self-approval and advisory acceptance expired on first publication and are not
inherited.

`v0.1.0-mainnet.6` is the current candidate. Its release workflow is draft-only;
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
- The `.1`, `.2`, `.3`, `.4`, and `.5` Mainnet release notes and provenance
  records are preserved byte-for-byte and are validated by the Mainnet gate.
- Deterministic regression tests use isolated mocked/scripted RPC servers; the
  opt-in Anvil/paid-lifecycle tests were not executed in this preparation.

## Read-only live verification at explicit blocks

On `2026-12-23` (`2026-12-22T21:38:47Z`), both repository-trusted Mainnet RPC
endpoints independently returned chain ID `1776` and the same canonical block
`197176000` (`0xbc0aac0`) with hash
`0x64d482da0c8e5f8f4ba450ec18a37d26ea5d67d533fa1dc5d8fabadba1f8763b` and
`baseFeePerGas` `160000000` wei:

- `https://sentry.evm-rpc.injective.network/`
- `https://evm.archival.chain.virtual.json-rpc.injective.network/`

At that block, read-only calls observed:

- AST token `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e`: `owner()` = zero
  address, `name()` = `Astatine`, `symbol()` = `AST`, `decimals()` = `9`,
  `totalSupply()` = `3000000000000000`, runtime code 3,837 bytes with Keccak
  `0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d`.
- Genesis Coordinator `0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b`: runtime
  4,522 bytes with Keccak
  `0x34e8ff57a6ca855cb84f7769368aef3ec202bb1d68b3d6d0f511769df451e32d`.
- All nine miner contracts: runtime 23,022 bytes each with Keccak
  `0x51a63097f5b1079159ab4c20327cd2019c8af7a07f803f9abdb8d9f33d45e956`,
  matching the manifest pins.

Incident reproduction at explicit block `197173462` (`0xbc0a0d6`), block hash
`0x4415270a807189d8ce7ba05c0885b4d52167c309bf4c646f56aca86712eefa13`,
`baseFeePerGas` `160000000` wei:

- Every one of the nine miner contracts returned `eth_estimateGas` =
  `328099` (`0x501a3`) for `finalizeWindow()` (`0x8600e5cb`), reverted at
  `300,000` gas, and succeeded at `500,000` and `800,000` gas in `eth_call`.
- Transaction
  `0xc7a3120e5f0e3f2e7a5a392f25190818a74c924bb9523c17f38c88fa25cc5d5d`
  from `0xf4540f2269aef3a607f6eba95ec4ff3372cf00b1` to node 03 used gas limit
  `300000`, nonce `2579`, type `2`, `maxFeePerGas` `320000000` wei,
  `maxPriorityFeePerGas` `0` and reverted (`status 0`, trace gas `299899`).
  Its `debug_traceTransaction` shows the AST `transfer` consuming `153381` gas
  (including the `0x64` precompile transfer at `150300`) and the final
  `balanceOf` precompile call receiving only `5049` gas and running out of gas.
- Transaction
  `0xbe95829aa7a7173751b2bc691a13e2c5d098c1e89aa20f6410d703f4e10803c9`
  from `0x23dea2bab4138bb4ba74a8018583e852e79df248` used gas limit `393719`
  (the current CLI's `ceil(328099 * 1.20)`) and succeeded with `325916` gas
  used, `maxFeePerGas` `320000000` wei and `maxPriorityFeePerGas` `0`.
- A separate finalization sender (`0xf454...`) used fixed gas limit `300000`
  for all 15 earlier successful finalizations observed in the surrounding range
  and for a consecutive sequence of reverted finalizations at nonces
  `2579`–`2590`; the current CLI contains no fixed `300000` gas constant and
  cannot produce that limit at the observed estimate. Read-only checks also
  observed live Sentry `eth_estimateGas` replies of JSON-RPC `-32000`
  `header not found` alongside deterministic `execution reverted` code `3`
  `WindowNotExpired` (`0xd5bd6e95`) replies, matching the intermittent RPC
  behavior addressed by this candidate.

No transaction was signed, broadcast, or included during this verification, and
no real INJ was spent.
