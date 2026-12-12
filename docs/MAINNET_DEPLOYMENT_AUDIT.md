# Injective EVM Mainnet deployment audit (chain 1776)

Read-only qualification of the Astatine Mainnet deployment performed on 2026-12-11.
This is an independent deployment and source-identity audit, not a third-party
security audit.
No transaction was signed, submitted, or simulated against Injective Mainnet. No
Genesis activation was attempted. Every value below was read from the public
endpoints with contract calls and receipts, then compared with a reproducible
build of the reviewed Solidity sources.

## 1. Method and evidence

| Item | Value |
| --- | --- |
| Primary RPC | `https://sentry.evm-rpc.injective.network/` |
| Archival RPC | `https://evm.archival.chain.virtual.json-rpc.injective.network/` |
| Explorer | `https://blockscout.injective.network/` |
| `eth_chainId` (primary) | `1776` |
| `eth_chainId` (archival) | `1776` |
| Reference block | `195474422` |
| Reference block hash (both endpoints) | `0xabb9a6d4e012f92691361dcc8947d8e894c50bd427d8d8d51698102bd2b4d66f` |

Evidence was collected with `cast call`, `cast code`, `cast storage`,
`cast receipt`, and Injective LCD bank queries. The full raw result set is kept
with the qualification run; the hashes and values needed to reproduce the
conclusions are recorded here.

The reviewed sources are the same revisions already pinned for Testnet:

- Miner: `2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8` (tree
  `aa840fcd93c580fb81b90cb09fac7d8d4faf80bf`).
- Genesis Coordinator: `c710b4d7add5f10de326487d0ff851eb926499c6` (tree
  `f2a2220e3f5ff9d751b82ff655e2e5e436a50891`).
- Dependencies: `forge-std` `77041d2ce690e692d6e03cc812b57d1ddaa4d505`,
  `openzeppelin-contracts` `dbb6104ce834628e473d2173bbc9d47f81a9eec3`.
- Compiler: solc `0.8.28+commit.7893614a`, SHA-256
  `81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea`,
  EVM version `shanghai`, optimizer 200 runs, `bytecode_hash = none`.

All eleven addresses were checked for code existence, runtime length, runtime
Keccak-256, EIP-1967 implementation/admin/beacon slots (all zero), and code at the
deployment block. None is a proxy.

## 2. AST token

| Item | Verified value |
| --- | --- |
| Address | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| Runtime code hash | `0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d` |
| Runtime length | 3,837 bytes |
| `name()` | `Astatine` |
| `symbol()` | `AST` |
| `decimals()` | `9` |
| `totalSupply()` | `3000000000000000` (3,000,000 AST) |
| `owner()` | `0x2B8b9f9559a9963315A83A4400Da868274Be26C0` |
| Bank denom | `factory/inj19w9el92e4xtrx9dg8fzqpk5xsf6tufkqwum47n/AST` |
| TokenFactory admin | `inj19w9el92e4xtrx9dg8fzqpk5xsf6tufkqwum47n` |
| Bank supply | `3000000000000000` |

The TokenFactory admin decodes (bech32, 20-byte payload) to
`0x2b8b9f9559a9963315a83a4400da868274be26c0`, exactly the ERC-20 `owner()`.
The ERC-20 metadata and supply match the bank denom metadata and supply. The
runtime hash equals the reviewed Testnet token runtime, which is the standard
Injective TokenFactory ERC-20 representation; the deployed contract is not a
proxy.

## 3. Nine miner contracts

Every miner has the same runtime:

- Runtime code hash
  `0x51a63097f5b1079159ab4c20327cd2019c8af7a07f803f9abdb8d9f33d45e956`
- Runtime length 23,022 bytes
- No proxy slots; code is empty one block before each deployment and matches the
  current code at the deployment block.

| Node | Address | Deployment tx | Block |
| --- | --- | --- | --- |
| 1 | `0xf92D6980087347032ED6a86AD557EC83bF76891d` | `0xf9d3023f5a312684e6da28c4c7cd845a40c3f00f402571b9447591182fa13908` | `195421043` |
| 2 | `0xBAFeb47635ff1A9B92Fc3121CC993ae0ecb399f7` | `0x80cd017f7324f7c54cd7ac1fe7d7156c000e423390e957923d9e5b243f7c09d7` | `195421074` |
| 3 | `0x9ef27bc7048D9b59B00057fdF8cDbD792Fa43e44` | `0x431c7e1ab8e7e90d51a828a58e3dca8899be30380ec350f0e1dbb624a9f20ad0` | `195421105` |
| 4 | `0x7C827530eDE8fa5d0C38501ce1bAbE2B48Cfbd69` | `0x0b05049d4c4d6e8d666afe24bcca3e813f6612578a4a48759ddf55d2b48ef36d` | `195421136` |
| 5 | `0x596B7d46ea015fb70Dd1bc0125F2eb0A03cE9CF4` | `0xbc953fb85a98e4d8798d85632a17a2fd82fdab855434bc3198c1bfec174b2b33` | `195421170` |
| 6 | `0x3ef5b4a5588c9A955e8d8B32CbaD52668dcfD3DA` | `0x9d65a0b1b126f09f78ae09e029673093fe0b61a1502ddc3500edee5c068a64e1` | `195421200` |
| 7 | `0x0876fE93935efF7F37bF425DC326da8c06e065dA` | `0xa4c41957ef802411245ad4df9e1839edb2e7bc57ecde951a4f5260ff4b5e52aa` | `195421231` |
| 8 | `0x64A8b8a513635a7F09AF797B76c25AA099c8F5ee` | `0xab7e6a0feeae1b32a861c0ac603aad5b79b83aba78cc8bfd57ef5c2d8ac67b67` | `195421266` |
| 9 | `0xb48bc5f57B352f008baE6044B1A9116C10647536` | `0xc766bef4596494ba29260957b843aad585bfc61fd7ae98e70dcceceebb47531f` | `195421299` |

Each deployment receipt has status `0x1` and `contractAddress` equal to the
listed address. All nine constructor/immutable reads are identical:

| Miner value | Verified value |
| --- | --- |
| `owner()` / `pendingOwner()` | `0x7292b8Ef9D9CdeC82c5047d957eE799701026F24` / zero |
| `astToken()` | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| `astDecimals()` | `9` |
| `genesisActivator()` | `0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b` |
| `setupLocked()` | `true` |
| `saferA()` / `saferB()` | `0xDbdBb186e2D2941381d8F053346E1b80A0f2e20D` / `0x3DFBC94B0b8D5A73553250604300B1bAFDC2A4DD` |
| `revenueRecipient()` | `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C` |
| `allocationBaseUnits()` | `327000000000000` (327,000 AST) |
| `initialReward()` | `1000000000` (1 AST) |
| `initialTarget()` | `287572764449606824476448160928209393852129540507099439798438509324970` |
| `minTarget()` | `75557863725914323419135` |
| `maxTarget()` | `117789804318558955305553166716194567721832259791707930541440413419507985` |
| `windowSecs()` / `targetSpacingSecs()` | `180` / `180` |
| `emaAlphaBps()` | `200` |
| `retargetInterval()` | `120` |
| `retargetClampNum()` / `retargetClampDen()` | `3` / `2` |
| `maxHeaderLength()` | `64` |
| `maxEmptySampleSecs()` / `emptyWindowSampleSecs()` | `360` / `360` |
| `SUBMISSION_FEE()` | `3000000000000000` (0.003 INJ) |
| `rewardReserve()` | `327000000000000` |
| `nextPayout()` | `1000000000` |
| `totalDistributed()` | `0` |
| `nextHalvingThreshold()` | `163500000000000` |
| `feesAccrued()` / `totalFeesCollected()` / `totalFeesWithdrawn()` | `0` / `0` / `0` |
| `started()` / `ended()` | `false` / `false` |
| `windowId()` | `0` |
| `hasBest()` | `false` |
| Recipient/member proposal state | inactive, candidate zero, nonce 0 |

AST custody is exact: every miner holds `327000000000000` base units, equal to
its `rewardReserve()`; the nine reserves sum to `2943000000000000` (2,943,000
AST). The treasury `0x5d277dA6B3A87867C405A5aC32AD9Cfd6313f4d6` holds the
remaining `57000000000000` (57,000 AST). Total observed supply is 3,000,000 AST.
No other tested role holds AST.

There is no pause flag in the reviewed miner source; pause state is therefore
"not applicable" rather than a missing value.

## 4. Genesis Coordinator

| Item | Verified value |
| --- | --- |
| Address | `0x38Eb92F63e0De9495C8C9B17F8F8E46525647e7b` |
| Runtime code hash | `0x34e8ff57a6ca855cb84f7769368aef3ec202bb1d68b3d6d0f511769df451e32d` |
| Runtime length | 4,522 bytes |
| Deployment tx / block | `0x68cc9b44c7eec8db463408cf9a6c62d5bfb523ae75d5e70950c265818f0b68c6` / `195423743` |
| Configuration tx / block | `0x27330bce26f270f8a0bbea5b023cba8f17d6fd45f0680abd264140968bc85599` / `195428233` |
| `owner()` | `0x7292b8Ef9D9CdeC82c5047d957eE799701026F24` |
| `expectedAstToken()` | `0x3Edb0925Ea916CB5B97001b68a5e800efef2006e` |
| `NODE_COUNT()` | `9` |
| `nodesConfigured()` | `true` |
| `genesisActivated()` | `false` |

`configuredNodes()` returns the nine addresses in the exact Node 1 through Node 9
order listed above. The configuration receipt contains one `NodesConfigured`
event from the Coordinator, emitted by the owner
`0x7292b8ef9d9cdec82c5047d957ee799701026f24`, whose data decodes to the same
nine addresses in the same order.

Genesis is not active. No miner has started, no window is open, and no reward
has been distributed.

## 5. Testnet versus Mainnet parameter comparison

Live Testnet values were also read from the verified Testnet deployment to
confirm that the pinned record still reflects the chain.

| Parameter | Testnet (1439) | Mainnet (1776) | Difference |
| --- | --- | --- | --- |
| Chain ID | 1439 | 1776 | Network identity |
| AST decimals | 9 | 9 | None |
| AST total supply | 3,000,000 AST | 3,000,000 AST | None |
| Mining allocation | 2,943,000 AST | 2,943,000 AST | None |
| Other allocation | 57,000 AST | 57,000 AST | None |
| Per-node allocation | 327,000 AST | 327,000 AST | None |
| Initial reward | 1,380 AST (`1380000000000`) | 1 AST (`1000000000`) | **The one claimed change** |
| Submission fee | 0.003 INJ | 0.003 INJ | None |
| Initial target | `0x0aaa…` (`287572764449606824476448160928209393852129540507099439798438509324970`) | same | None |
| Minimum target | `75557863725914323419135` | same | None |
| Maximum target | `117789804318558955305553166716194567721832259791707930541440413419507985` | same | None |
| Window | 180 s | 180 s | None |
| Target spacing | 180 s | 180 s | None |
| EMA alpha | 200 bps | 200 bps | None |
| Retarget interval | 120 | 120 | None |
| Retarget clamp | 3 / 2 | 3 / 2 | None |
| Max header length | 64 | 64 | None |
| Max empty sample | 360 s | 360 s | None |
| Halving threshold | allocation / 2 | allocation / 2 | None |
| Proof algorithm | SHA-256d, best-hash selection, single-winner finalization | same | None |
| Automatic AST forwarding | disabled | disabled | None |
| Genesis state | active | **inactive** | Deployment state |
| Token name | `Astatine Testnet` | `Astatine` | Network identity |
| Token owner/admin | Testnet TokenFactory admin | Mainnet TokenFactory admin | Network identity |
| Coordinator / activator | Testnet Coordinator | Mainnet Coordinator | Network identity |
| Fee revenue recipient | `0xf7724Db8016a169eD9536934EDcEf7FB029a9467` | `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C` | **See discrepancy note** |

### Recorded role difference

The owner statement "only one mining parameter changed versus Testnet" is
confirmed for every consensus parameter listed above. One *deployment role*
value is nevertheless different: the miner's `revenueRecipient` is the Mainnet
`AstatineRevenueController` (`0xdbB1…6d8C`) rather than the Testnet fee wallet
(`0xf772…9467`). This is consistent with the recorded Mainnet deployment
campaign, but it is not covered by the "only initial reward" statement. It is
recorded here and acknowledged by the owner. Section 11 verifies the controller's code, roles, and fee path
and confirms that its planned 30/40/30 split is implemented but not active. The
role difference does not affect proof verification, target adjustment,
finalization eligibility, or spending authorization, and the manifest pins the
observed on-chain value; no check was relaxed.

**Owner acknowledgement (recorded 2026-12-11).** The Mainnet `revenueRecipient`
is the deployed `AstatineRevenueController`
`0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C`, not the Testnet fee recipient.
Buyback disposal transfers AST to a dead address and does not reduce ERC-20
`totalSupply`; it is not a burn. These acknowledgements are recorded in
`docs/MAINNET_SECURITY_DECISIONS.md` and do not authorize fees, buybacks,
Phase 2, or any transfer.

The token name, token owner/admin, all node addresses, and the Coordinator
address necessarily differ between independent deployments and are recorded as
network identity values, not mining-parameter changes.

## 6. Runtime versus source identity

The miner and Coordinator were rebuilt from the pinned source revisions with the
pinned compiler and settings. The compiler binary SHA-256 matches the pin.

| Contract | Compiled runtime | On-chain runtime | Template comparison |
| --- | --- | --- | --- |
| Miner (all nine) | 23,022 bytes | 23,022 bytes | Zeroing the 62 compiler-reported immutable ranges yields `0x811b0529314bcdc6cad859c58cc2758d4869325a11138df0bd99ddee946ac2b0` on both sides |
| Coordinator | 4,522 bytes | 4,522 bytes | Zeroing the 9 immutable ranges yields `0x7cbecb772583a726ba9283f290b6841406de965458d29cbd20e05516383dd8c2` on both sides |

Raw deployed bytes differ from freshly compiled bytes only inside immutable
ranges, as expected for constructor-dependent values. Every immutable word
decodes to the constructor values listed in sections 3 and 4. The compiled
creation-code Keccak matches the deployment record:
`0x41a351098250091636b0ef653b89ee53b9b4b6e9ca4945b1dc3b15d72c73fa4b`
(miner) and
`0xd2f83980804219f3d0195e08784a5597482a462cdac92e2e785fb3cd24e184de`
(Coordinator).

Limitation: the recompiled artifact JSON SHA-256 is not identical to the
artifact hash stored in the local deployment campaign record. Artifact JSON
includes build-environment details; the security-relevant identities (compiler
hash, creation Keccak, runtime template, and every immutable value) match. No
bytecode-equality claim is made beyond the template and immutable comparison
described here. Section 10.2 reproduces the field-level cause of the JSON-hash
difference on the pinned miner source and confirms that the executable
bytecode objects were identical in that reproduction.

## 7. Safety conclusions and limits

- All eleven contracts are non-proxy deployments whose runtime hashes match the
  reviewed source templates and whose immutables match constructor arguments.
- The nine miner addresses and their order match the owner-provided list and the
  Coordinator's configured order.
- AST decimals, supply, allocations, reserves, custody, fee, window, target, and
  retarget parameters match the expected Mainnet values; the only consensus
  change from Testnet is the initial reward.
- Genesis is inactive. The CLI must not submit proofs or finalize windows in this
  state, and it must observe activation from chain state rather than triggering
  it.
- The `revenueRecipient` role difference is acknowledged and recorded above.
- The audit trusts the selected RPC for reads. It does not authenticate RPC
  responses cryptographically. Automatic AST forwarding remains disabled.
- No paid Mainnet transaction was signed or broadcast during this audit.
- Mainnet transaction signing in the CLI remains gated on verified deployment
  state, matching chain ID, authenticated journal scope, genesis eligibility, and
  explicit real-INJ spending authorization.

## 8. Qualification evidence

- **Live read-only verification:** the built CLI was run with a temporary
  configuration selecting Mainnet. `astatine nodes` independently verified the
  compiled pin for all nine nodes and reported `code verified` for each, with
  `window 0`, the audited initial target, and `WAIT GENESIS`/not started state.
  No wallet was unlocked and no transaction was signed.
- **Mainnet-chain local lifecycle:** an ignored, deterministic Anvil test
  (`mainnet_chain_id_nine_node_proof_and_single_ast_reward`) runs the reviewed
  miner bytecode on chain ID `1776` with nine funded nodes, a 1 AST reward, and
  the exact `0.003 INJ` fee. It verifies that the signed proof carries chain ID
  `1776` and value `3000000000000000`, that the journal is written only under
  `chain-1776/transactions/journal.json`, that the legacy Testnet path stays
  unused, that automatic finalization settles the window, and that
  `totalDistributed()` becomes exactly `1000000000` base units (1 AST).
- **Liveness and recovery:** the existing two-miner Anvil qualifications
  (simultaneous competing proofs and finalizations, dropped/delayed
  finalization, external finalization during recovery) pass on the same code.
  The new five-window, nine-node, two-wallet chain-1776 campaign passed twice
  consecutively on the reviewed head (43.43 s and 41.09 s) and again on the
  modified candidate (41.07 s standalone); see section 12.3.
- **Dependency and source identity:** `serde_json 1.0.157` resolves the three
  advisories without suppression; the full artifact-JSON versus executable
  identity evidence is in section 10.2. The live controller and all eleven
  deployment pins are recorded in section 11.
- **Regression suite:** `cargo test --locked --bin astatine` passes with 429
  tests and 35 ignored platform-gated tests; `cargo clippy --locked
  --all-targets -- -D warnings` and `cargo fmt -- --check` are clean on macOS
  ARM64.

No paid Mainnet transaction was used for any of this evidence.

## 9. Proposed Mainnet release and launch sequence

This PR does not merge, tag, publish, or activate Genesis. The owner retains
those decisions. Journal migration, backup, downgrade, and operator-recovery
details are in `docs/MAINNET_JOURNAL_AND_RECOVERY.md`; the separate
`v0.1.0-mainnet.4` release-preparation requirements are in
`docs/MAINNET_RELEASE_READINESS.md`.

### Recorded owner decisions (2026-12-11)

- The deployed immutable 350 INJ Phase 1 target is intentional and explicitly
  approved. The 750 INJ script example is not the deployed value.
- Mainnet-only time-bounded acceptance of `RUSTSEC-2026-0387` is recorded with
  expiry 2027-01-10 or on a lockfile/graph change, without an advisory-clean
  claim.
- The legacy schema-v1 availability residual is accepted only for genuine
  legacy schema-v1 transactions that cannot occur in a fresh Mainnet
  installation. This acceptance does not extend to newly created Mainnet
  transactions with nonzero priority fees; those retain the priority-fee quote
  and reconstruct exactly.
- The quote-based replay-durability design is accepted: retain the EIP-1559
  signing inputs including a nonzero priority fee, deterministically re-sign
  them, replay only when the result hashes to the journaled transaction hash,
  and do not persist the raw signed bytes. The acceptance was informed that
  plaintext raw-byte persistence was rejected because the authenticated-but-
  unencrypted journal would make the bytes a broadcast bearer token, and a
  persisted `finalizeWindow()` payload could finalize a different window
  outside the stale-window guard. This acceptance is limited to the quote-based
  design; it is not approval of publication, merge, tag, Genesis activation,
  controller phase change, protection change, real-INJ spending, or any
  excluded raw-byte, encrypted-raw, or sidecar design.

These decisions do not authorize merge, tag, publication, Genesis activation,
a controller phase change, or real-INJ spending.

1. **Remaining acknowledgements:** the `revenueRecipient` role difference and
   the dead-address buyback meaning are acknowledged and recorded in
   `docs/MAINNET_SECURITY_DECISIONS.md`. The target and advisory decisions are
   recorded above. The Mainnet separation-of-duties decision is recorded there
   as a separate, explicit, time-bounded decision with its term and scope.
2. **Review and merge:** independent security and liveness reviews complete,
   hosted Rust CI passes on all five targets for the exact PR head, and the
   owner merges intentionally.
3. **Release qualification:** produce the triple-platform candidate from the
   merged commit; run Linux native/Anvil qualification in the container,
   macOS ARM64 acceptance, and Windows x86_64 smoke. Publish only with the
   authenticated release record, provenance attestations, and checksums.
4. **Operator dry run:** install the candidate, select Mainnet, run
   `astatine nodes` and confirm all nine nodes report `code verified` and
   `WAIT GENESIS`. Run compute-only mining if desired. Do not authorize real
   INJ yet.
5. **Genesis activation:** the owner activates Genesis through the separate
   Coordinator tooling. The miner never calls `activateGenesis` and never
   simulates activation on Mainnet.
6. **First paid run:** after the CLI independently observes activation, run
   `astatine init`, select Mainnet, choose a small real-INJ cap and reserve,
   type `AUTHORIZE REAL INJ`, then start `astatine mine`. Monitor the first
   finalized window and reward before increasing the cap.
7. **Rollback:** stop the miner before replacing the executable. Never delete
   wallets, configuration, journals, or archives. Mainnet state stays isolated
   under `chain-1776/`. The first run of this binary on Testnet upgrades a
   schema-v9 journal in place to schema v10, so back up the Testnet journal
   before that first run; a prior Testnet-capable binary may reject the
   upgraded journal. Downgrade compatibility is not guaranteed.


### Independent-review remediation

- Both `astatine network use` and an `astatine init` network change advance the
  authorization epoch and revoke the previous network's saved per-run
  approval, so a Mainnet approval cannot survive a switch away and back or be
  revived by a restored old configuration. `network use` asks before
  revoking; `init` revokes as part of the switch and then resolves an
  interrupted target-network session transition before requesting a new
  approval. If a later `init` step is cancelled, the old approval stays
  revoked and must be approved again; it is never extended.
- Network changes now inspect the current chain's journal for unresolved
  liabilities in every session mode, including legacy schema-v1 sessions.
- An authenticated pre-upgrade Testnet journal that contains a per-run
  approval for another chain has that approval removed as a fail-closed
  migration; the operator must approve a new policy. A schema-v9 Testnet
  journal is upgraded in place to schema v10 on first open (see the rollback
  note above), and a prior binary may reject the upgraded file. Unanchored
  legacy journals (schema v8 and earlier) are never adopted in a Mainnet
  scope, because no legitimate pre-v9 Mainnet journal exists and such a file
  could carry a forged per-run approval that bypasses the real-INJ phrase.
- An `init` network change revokes the previous network's saved per-run
  approval as well as advancing the authorization epoch, so a restored old
  configuration or checkpoint cannot revive that approval without a fresh
  explicit authorization.
- Paid signing requires every manifest-pinned node to have a verified runtime
  and ABI status. A single failed or missing node pin blocks transaction mode.
- The audited Mainnet token, Coordinator, nine node addresses, runtime hashes,
  governance roles, revenue recipient, and reference snapshot are pinned in code
  in addition to the manifest, so a coherently substituted manifest is rejected.
- A reduced-limit Mainnet session requires the same `AUTHORIZE REAL INJ` phrase
  as other Mainnet session authorizations.

Known residual limits, recorded rather than hidden:

- The all-node signing gate is evaluated at startup. Fresh snapshots still gate
  each node's work scheduling, but a node that degrades after startup does not
  retroactively clear an already-open signing session.
- While Genesis is inactive, node verification cannot run the contract's
  `computeWorkHash` probe because the probe requires a started window. Bytecode,
  constructor, token, fee, and domain pins are still verified; the work-hash
  probe runs after activation.
- A signed authorization that was charged but never became a journal entry
  (`pending_authorization`) can require opening the journal once, for example by
  running `astatine mine`, before a policy change or network switch clears it.
- The authenticated journal retains the EIP-1559 priority-fee quote for new
  nonzero-tip entries; zero quotes are omitted because zero is the legacy
  reconstruction assumption. Reconstruction covers chain ID, nonce, tip, max
  fee, gas limit, destination, value, action data, and the always-empty access
  list, then compares the re-signed hash with the journaled hash before
  broadcast. This fixes the new-Mainnet restart case without storing a
  ready-to-broadcast artifact. Persisting the exact signed payload was
  evaluated and rejected: the journal is authenticated but not encrypted, so a
  journal or backup reader could broadcast the bytes without the wallet key,
  and a `finalizeWindow()` payload has no window argument and could act on a
  later finalizable window outside the miner's stale-window guard.
- Legacy entries written before the quote was retained do not contain the
  field. Reconstruction assumes zero for those entries; a legacy transaction
  that actually used a nonzero tip fails the journaled-hash comparison and
  remains an unresolved `Prepared`, `Broadcast`, or `Unknown` liability rather
  than replaying with a zeroed tip; the failed reconstruction does not rewrite
  its status. The liability and maximum exposure stay reserved. A canonical on-chain
  receipt settles the original entry. If no receipt ever exists, an
  operator-assisted wallet action at the reserved nonce can unblock the wallet
  but does not clear the original journal entry or its reserved exposure, and
  the CLI has no supported clearing path for that entry. `astatine recover` is
  read-only. No conflicting resend or extra spend occurs. A release-created
  Mainnet journal is new, so it has no legacy nonzero-tip entries; a journal
  created by an unreleased preview, preserved older history, or restored backup
  must be treated as legacy. An unreleased preview that briefly stored a raw
  payload cannot be opened by this code; restore a pre-preview backup or use
  the preview binary. No released journal used that field.
  Residual classification: Medium for default per-run deployments; High for a
  legacy schema-v1 wallet whose paid mining remains blocked until explicit
  per-run migration. This is an availability residual, not a loss-of-funds or
  unauthorized-spending finding. The recorded owner acceptance is limited to
  genuine legacy schema-v1 transactions that cannot occur in a fresh Mainnet
  installation; it does not extend to newly created Mainnet transactions with
  nonzero priority fees.
- A journal persistence failure immediately after signing can leave the
  never-broadcast intent in memory. A later successful journal persist in the
  same process can make that entry durable, after which a restart loads it as a
  `Prepared` liability. It is not broadcast, the authorization remains charged,
  and the failure is reported to the operator; no conflicting resend or extra
  spend occurs.

### Required-case coverage

| Case | Evidence |
| --- | --- |
| Chain ID accept/reject | `mainnet_rpc_override_requires_chain_1776`; live chain reads `1776` from both endpoints |
| Cross-manifest rejection both ways | `a_testnet_manifest_cannot_validate_as_mainnet_or_the_reverse`; journal chain tests |
| Wrong token | `mainnet_registry_rejects_parameter_drift_and_incomplete_pins` (name, denom, decimals) |
| Wrong node / order | Same test: removed node and swapped node order |
| Wrong runtime | Malformed pin rejected by validation; a valid-but-wrong hash is rejected by startup `verify_node_pin` against the RPC runtime (live `astatine nodes` verifies all nine) |
| Wrong decimals | Manifest decimals mutation rejected; token read verifies 9 on chain |
| Wrong fee | Manifest fee mutation and on-chain `SUBMISSION_FEE()` both checked |
| Wrong reward | Manifest reward mutation rejected; Mainnet launch-parameter pin requires `1000000000` |
| Genesis inactive blocks paid tx | Live `WAIT GENESIS`; `mainnet_runtime_observes_external_genesis_activation_without_restart` proves all nine nodes schedule no hashes and sign no entries before activation; the CLI never calls `activateGenesis` |
| Genesis activation gated start | The same running runtime observes external activation, schedules all nine slots, and submits a paid proof without restart; existing Coordinator polling/atomic-genesis tests cover the broader activation paths |
| Nine nodes mine | The chain-1776 five-window campaign exercises all nine funded nodes with two isolated wallets; the single-window Mainnet lifecycle test also passes |
| Exactly 1 AST/window | Single-window test asserts `1000000000`; the campaign asserts exactly 1 AST for each non-empty window and zero for the empty window on every node |
| Nine-decimal accounting | Token audit (9 decimals, 3,000,000 supply) plus Mainnet Anvil token fixture |
| Exact on-chain fee | Mainnet Anvil proof entry `value_wei == 3000000000000000` |
| Competing miners | Two-miner simultaneous-proof qualification passes |
| Automatic finalization | Mainnet Anvil test; two-miner qualification |
| External finalization detection | Two-miner qualification and the chain-1776 campaign (third Anvil account finalizes a node while both miners observe and then advance) |
| Dropped transaction recovery | Two-miner dropped/delayed finalization qualification; Linux native Anvil crash suite remains the CI gate |
| Nonce uniqueness | Two-miner nonce-sequence assertions; existing journal nonce tests |
| Restart/journal reconstruction | Existing journal/recovery tests; two-miner autonomous resume |
| Reorg handling | Existing transaction reorg tests and the Linux native Anvil crash suite |
| Per-run cap | Existing per-run tests plus network/epoch binding tests |
| Reserve enforcement | Existing reserve/cap tests |
| Testnet journal preservation | `mainnet_and_testnet_journals_are_independent_and_preserve_testnet_bytes`; a v9 Testnet journal is upgraded in place on first open, as documented in the rollback note |
| Independent Mainnet journal | Same test plus `chain-1776` path assertion |
| Explicit switch, no inherited authorization | `per_run_approval_is_bound_to_network_and_network_change_epoch`; `init_network_switch_revokes_the_previous_network_approval`; `network_use_revokes_an_approval_even_from_a_schema_one_config` |
| Legacy Mainnet journal forgery | `an_unanchored_legacy_mainnet_journal_is_rejected_without_migration` (bytes and checkpoint unchanged); Testnet v8 migration remains covered |
| CPU/GPU compatibility | CPU path exercised; GPU code unchanged. GPU hardware qualification is not part of this run |
| No automatic AST forwarding | Existing disabled-constant/refusal tests; no forwarding code path added |
| Shutdown with unresolved tx | Existing graceful-shutdown and prepared-liability tests |
| Replay durability | `nonzero_tip_journal_quote_reconstructs_and_replays_exact_bytes`; `zero_tip_journal_entry_omits_optional_quote_and_still_reconstructs`; `legacy_nonzero_tip_journal_without_fee_quote_fails_closed`; `journal_sigkill_preserves_nonzero_tip_quote_and_restart_replay`; exact proof and finalization reconstruction tests |
| Nine-node multi-window simulation | `mainnet_five_consecutive_windows_nine_nodes_two_wallets_campaign` passed twice on the reviewed head (43.43 s, 41.09 s) and again on the modified candidate (41.07 s standalone, also in a 40.93 s four-test group): six windows, two wallets, competing/better-hash proofs, external and automatic finalization, no unresolved entries |
| Production 120-window retarget boundary | `mainnet_retarget_boundary_120_is_exact_under_virtual_time`: target unchanged through window 119, retarget at 120 inside clamp, stable afterward |
| Protocol revenue routing | Live controller audit (section 11): `revenueRecipient` is the controller on all nine miners; AST rewards never enter it; split implemented but not active |
| Two-miner liveness | All three two-miner Anvil qualifications pass |

Gaps that remain explicit release gates: exact-head hosted CI on the release
commit (including Linux native/Anvil and Windows x86_64 native smoke),
distributed macOS/Windows binary acceptance, the protected environment switch
to the exact Mainnet tag, and separate publication authorization. The
revenue-recipient acknowledgement, the Mainnet-scoped advisory decision, and
the Mainnet release records are recorded. Physical GPU and Windows GPU hardware were not
available and are not claimed.

## 10. Dependency advisories and artifact identity (release qualification)

### 10.1 serde_json advisories resolved

The reviewed head failed the dependency check because the lockfile selected
`serde_json 1.0.150`. The RustSec database lists three advisories for that
release:

| Advisory | Affected range | Patched | Subject |
| --- | --- | --- | --- |
| `RUSTSEC-2026-0649` | `>=1.0.131, <1.0.157` | `>=1.0.157` | `RawValue` deserialized from a `Map` could skip JSON validation |
| `RUSTSEC-2026-0650` | `>=1.0.29, <1.0.157` | `>=1.0.157` | Parsing an untrusted `Value` could overflow the stack |
| `RUSTSEC-2026-0659` | `>=1.0.105, <1.0.156` | `>=1.0.156` | A `bool` map key could produce a non-UTF-8 error message |

The fix is a narrow patch update to `serde_json 1.0.157`. `Cargo.toml` pins
`=1.0.157`; `Cargo.lock` was regenerated by Cargo and contains the registry
checksum `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`.
The lockfile diff is limited to the version and checksum; no transitive
dependency changed. `cargo audit --json` reports no `serde_json` entry after
the update, no ignore or suppression was added for these three advisories, and
`cargo deny check` passes. Regenerating `THIRD_PARTY_LICENSES.md` with the
pinned `cargo-about 0.9.2` changed only the version label because the license
expression and text are unchanged.

The prior `RUSTSEC-2026-0387` finding was reassessed separately and is not
inherited from any Testnet release acceptance. The optional
`crypto-bigint 0.5.5` lock entry remains, but
`cargo tree --locked --all-features --target all -i crypto-bigint@0.5.5`
reports no active dependency, and the active graph selects `crypto-bigint
0.7.9` (patched line `>=0.7.6`) on `aarch64-apple-darwin`,
`x86_64-unknown-linux-gnu`, and `x86_64-pc-windows-msvc`. The guarded CI
exception remains and an unignored `cargo audit` still exits nonzero solely for
this advisory. This is a recorded residual, not a waiver: no advisory-clean
status is claimed and no Mainnet release acceptance is derived from it.
An unignored `cargo audit` also reports ten informational warnings (unmaintained
`chrono`, `derivative`, `zbus_names`, `zvariant`, and `zvariant_derive`; yanked
`ecdsa`, `pin-project-lite`, `serde`, `serde_core`, and `serde_derive`). None is
suppressed, and none is treated as clean. The yanked `serde 1.0.229` entries are
pre-existing lock selections that this patch update did not change.

### 10.1.1 Mainnet disposition evidence for RUSTSEC-2026-0387 (2026-12-11)

A fresh dependency recheck on the reviewed candidate found no supported
narrow removal. The commands and results were:

| Check | Result |
| --- | --- |
| `cargo tree --locked --all-features --target all -i crypto-bigint@0.5.5` | `warning: nothing to print.` |
| Same inverse tree for `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `x86_64-pc-windows-msvc` | `warning: nothing to print.` on each target |
| Active `crypto-bigint` in each target graph | `0.7.9` only |
| `cargo tree --locked --target all -e features -i alloy-primitives` | only the `std` feature; no active `k256` 0.13.4 edge |
| `python3 support/check_dependency_policy.py --require-inactive` | passed, including the inactive-graph check |
| `cargo audit` (unignored) | exit 1: one vulnerability, `RUSTSEC-2026-0387`, plus ten warnings |
| `cargo audit --ignore RUSTSEC-2026-0387` | exit 0: the same ten warnings |
| `cargo update -p crypto-bigint@0.5.5 --precise 0.5.6 --dry-run` | no matching package named `crypto-bigint` |
| `cargo update -p crypto-bigint@0.5.5 --precise 0.6.1 --dry-run` | fails `crypto-bigint = "^0.5"` required by `elliptic-curve 0.13.8` |
| `cargo update -p crypto-bigint@0.5.5 --precise 0.7.9 --dry-run` | fails the same `^0.5` requirement |

Upstream release evidence at the same date:

- `crypto-bigint 0.5.5` is the final `0.5.x` release; there is no `0.5.6`.
- `crypto-bigint 0.6.0` and `0.6.1` exist but are below the patched `>=0.7.6`
  line and are excluded by `elliptic-curve 0.13.8`'s `^0.5` requirement.
- `k256 0.13.4` and `elliptic-curve 0.13.8` are the final `0.13.x` releases;
  neither can move to `crypto-bigint 0.7.x` without a 0.14 dependency line.
- `alloy-primitives 1.7.3` is the newest published release and retains the
  optional `k256 ^0.13` edge. The root pins `=1.7.3`.

A manual lockfile deletion is not a supported fix under the `--locked` build
policy. The earlier feature-resolution experiment removed other lock entries and
changed Windows dependency edges; it was not built or qualified across the
three release targets and is not adopted. A fork, vendored dependency, or
`[patch.crates-io]` override would be a separate source-provenance change.

This is a Mainnet residual decision, not a clean audit. The following
Mainnet-only time-bounded acceptance is recorded:

> **RUSTSEC-2026-0387 residual-risk acceptance — Mainnet only**
>
> Scope: the Mainnet candidate commit and the dependency set recorded in its
> `Cargo.lock` only.
>
> Decision: accept the documented residual risk of the optional
> `crypto-bigint 0.5.5` lock entry under the existing guarded exception. The
> entry is outside the three release-target graphs, which select
> `crypto-bigint 0.7.9`; no patched release below `0.7.0` exists; no newer
> `k256`/`elliptic-curve` 0.13.x line exists; and no supported lockfile-only
> removal exists.
>
> Expiry: 2027-01-10, or on a lockfile/graph change, whichever is earlier.
>
> On expiry or change, the Mainnet release is blocked until the three target
> graphs and an unignored `cargo audit` are rerun and either the entry is
> removed by a supported upgrade or a new Mainnet-scoped decision is recorded.
>
> This decision is not advisory clearance and does not make `cargo audit`
> clean. An unignored audit still reports `RUSTSEC-2026-0387`. Binary-level
> absence of `crypto-bigint 0.5.5`, exploitability, and non-release feature sets
> remain unverified. The decision does not by itself authorize publication or
> waive provenance, exact-commit CI, tag, environment, attestation, or
> human-approval controls.

`.4` reassessment (2026-12-12): the only `Cargo.lock` change from `.3` is
the root package version line; no dependency requirement, resolved version,
checksum, source, or edge changes. `cargo tree -i crypto-bigint@0.5.5`
prints nothing for the host and each release target. `cargo audit --ignore
RUSTSEC-2026-0387` exits 0 with ten warnings; unignored `cargo audit` exits
1 with exactly one vulnerability (`RUSTSEC-2026-0387`) and the same ten
warnings; `cargo deny check` passes. Because a lockfile change triggers the
expiry condition above, the `.4`-scoped acceptance is prepared in
`docs/MAINNET_SECURITY_DECISIONS.md` and is outstanding owner confirmation;
it is not granted by this record and no advisory-clean status is claimed.

### 10.2 Why the artifact JSON hash differs from the deployment record

The deployment campaign records the SHA-256 of the full Foundry artifact JSON
that produced each deployment. A fresh rebuild of the same source can produce a
different JSON SHA-256 without changing executable identity. This was
reproduced on the pinned miner source revision
`2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8`:

| Artifact | Bytes | JSON SHA-256 | Creation keccak | Runtime-template keccak |
| --- | ---: | --- | --- | --- |
| Recorded build | 1,137,100 | `66042ba87f67530dfed83816b138fb78d217ff39b711b5531232fd297c985782` | `0x41a351098250091636b0ef653b89ee53b9b4b6e9ca4945b1dc3b15d72c73fa4b` | `0x811b0529314bcdc6cad859c58cc2758d4869325a11138df0bd99ddee946ac2b0` |
| Fresh rebuild | 296,323 | `033a1a4a8488fc8d5c846e1e7b0364b18750c879d188c8beb47d0dcc6f596ba8` | `0x41a351098250091636b0ef653b89ee53b9b4b6e9ca4945b1dc3b15d72c73fa4b` | `0x811b0529314bcdc6cad859c58cc2758d4869325a11138df0bd99ddee946ac2b0` |

ABI, method identifiers, `metadata`, `rawMetadata`, and the creation and
deployed bytecode objects are identical between the two builds. The difference
is confined to build-record fields: the recorded artifact includes the optional
`ast` object, and the two builds assign different source indices (30 versus 37)
and AST ids, which appear in `id`, `sourceMap`, and `immutableReferences`. A
separate controller build showed the same principle with a different metadata
setting (`cancun` versus `shanghai`): the JSON hashes and sizes differ while
the creation keccak, runtime-template keccak, ABI, and method identifiers are
identical.

Artifact JSON equality is therefore not claimed, and the deployment record's
JSON hash is not used as executable identity. The security-relevant identities
are the reviewed creation keccak, runtime-template comparison after zeroing
compiler-reported immutable ranges, every decoded immutable constructor value,
and the live runtime hash. Those are the values pinned in
`deployments/mainnet.toml` and compared in section 6. This explanation does not
retroactively prove that the original campaign artifact was produced from an
identical environment; it identifies the JSON fields that can differ and shows
that the executable bytes did not.

## 11. RevenueController and fee-routing verification (chain 1776)

This section records a read-only verification of the deployed Mainnet
`AstatineRevenueController` at `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C`,
the contract configured as `revenueRecipient` on all nine miners. Reads used
`sentry.evm-rpc.injective.network` and
`evm.archival.chain.virtual.json-rpc.injective.network` at block `195552023`
(hash `0x6d3321c1e7818509569b10560f317c53dbfa92c7b76d50bfdb0531cd72a6c3e7`,
identical on both endpoints). Historical reference block `195474422` still
resolves to `0xabb9a6d4…4d66f`, matching `deployments/mainnet.toml`. No
transaction was signed or sent.

### 11.1 Code identity and roles

- Runtime code is 21,777 bytes with Keccak-256
  `0xcd5a9523346bf320ef54daf79e365ae33a5a15ce5a0d35ac0d1ab30aaa1e82f6` at
  the reference block and at deployment block `195420653`; code is unchanged
  since deployment.
- The local campaign artifact
  (`astatine-manager/out-real/AstatineRevenueController.sol/AstatineRevenueController.json`)
  has SHA-256 `3bf7d4669d213032fb65d60eb27c1ec2048a5548ed01322e0a823beceb8a2dfa`,
  creation keccak `0x4073dde1d0072dfc3ada1e400fc45022d202fef4c472663b0fe91dce9298345e`,
  and runtime-template keccak
  `0xa6fb551c9d1389936159634f3649cbec2ceb4e64c887b73dd0accb3729b9457f`
  for source commit `8673a3a79812ebe9805bfc0c12a3ed5df8c34edc`. The live hash
  differs from the template only by the filled constructor immutables.
- EIP-1967 implementation, admin, and beacon slots are zero. The source has no
  proxy, initializer, upgrade, delegatecall, sweep, or self-destruct path.
- Live roles: `admin` `0x6106a55cD11082D175041c8Cc42FD7A19c03e476`, `runner`
  `0xf55e3b1B8f7047d8da6C9C5539Ab9a7bb0696cd5`, `treasury`
  `0x5d277dA6B3A87867C405A5aC32AD9Cfd6313f4d6`. The temporary deployer is
  zero and `setupFinalized()` is true; the setup approval matches the recorded
  deployment stage.
- The `admin` can rotate or revoke the runner and treasury, pause buyback, and
  tighten buyback ceilings downward. It cannot collect, distribute, start
  Phase 2, register the pool, bind the executor, or alter miners, staking, the
  Choice binding, or the executor commitment. The `runner` is the sole
  operator for collection and Phase 2 lifecycle calls. Neither role can change
  miner ownership, targets, rewards, or AST custody.

### 11.2 Fee path and routing

- Each miner accrues the exact `0.003 INJ` (`3000000000000000` wei)
  submission fee in `feesAccrued`. `withdrawFees(uint256,address)` reverts
  unless `msg.sender == revenueRecipient` and can transfer only accounted
  native fees; AST is never withdrawable through it.
- All nine miners report `revenueRecipient()` equal to the controller and
  `SUBMISSION_FEE()` equal to `3000000000000000`. No fees have accrued because
  Genesis is inactive and no proof has been submitted.
- The controller's `collect(index)` and `collectAll()` are runner-only. They
  verify each miner's `revenueRecipient` and `feesAccrued`, call
  `withdrawFees(amount, address(this))`, and require an exact receive hook and
  native balance delta. The recipient is hardcoded to the controller; the
  runner cannot pass an arbitrary destination through the controller. A direct
  `withdrawFees` call from the runner EOA reverts because the caller is not the
  configured recipient.
- AST mining rewards never enter the controller through protocol code. They
  leave a miner only through permissionless `finalizeWindow` to the verified
  window winner, with the exact `nextPayout`. The controller held no AST at the
  reference block, has no AST transfer function, is not a miner voter, and
  cannot alter miner ownership, targets, rewards, or finalization. The miner
  `revenueRecipient` can only be replaced by a 2-of-3 vote of the owner,
  `saferA`, and `saferB`; the controller is not a voter.
- Residual privileges are limited and recorded: the runner chooses collection
  timing and buyback `minAstOut`/timing within committed ceilings; the admin
  can rotate operational roles, pause buyback, and tighten ceilings. Neither
  can redirect mining rewards or compromise a miner. The controller is not the
  miner owner; the miner owner retains the reviewed owner-only mining
  administration and the 2-of-3 recipient/member governance, unchanged by this
  deployment. Native INJ forcibly added by `selfdestruct` or another balance
  mutation cannot be rejected by the controller; it is not credited to revenue
  accounting and may contribute to the aggregate solvency balance if an
  external loss creates a shortfall.

### 11.3 Is the 30/40/30 split implemented or active?

The split is implemented in the deployed controller but is **not active**.
`TREASURY_BPS`, `STAKING_BPS`, and `BUYBACK_BPS` are `3000`, `4000`, and
`3000`; `RevenueAccounting` allocates exactly 30% treasury, 40% staking, and
30% buyback over each cumulative 10-unit cycle with no residue.

Live state is Phase 1 (`phase() == 0`), with every collection, allocation,
payout, and buyback counter zero. The controller must first recognize at least
the immutable 350 INJ Phase 1 liquidity target, then the runner must call
`endPhase1()` (which pays exactly 350 INJ to treasury and reclassifies the
excess), register the Choice pool, deploy and bind the committed buyback
executor, satisfy the staking readiness and solvency gates, and call
`startPhase2()`. None of those steps is active: the pool is unregistered, the
executor is unbound, staking total supply is zero, and no fee has been
collected.

The planned "buyback-burn" is a buyback followed by disposal to the fixed dead
address `0x000000000000000000000000000000000000dEaD`, not a supply burn. The
disposal library snapshots `totalSupply()` before the swap, requires the
holder balance to end exactly where it started, requires the dead recipient to
receive exactly the acquired amount, and reverts if `totalSupply()` changes.
The live AST token `totalSupply()` remains `3000000000000000` (3,000,000 AST),
the dead address holds `0` AST, and the controller holds `0` AST. Disposal
therefore moves acquired AST to the dead address without reducing the ERC-20
`totalSupply`; it must not be described as a burn, a supply reduction, or
deflation. Because the executor is not bound, no live buyback or disposal has
occurred. The split and buyback should be described as a separate,
not-yet-activated stage, not as a live Mainnet behavior.

### 11.4 Phase 1 target reconfirmation: 350 INJ, not 750 INJ

A read-only recheck on 2026-12-11 at block `195565830`
(hash `0xedfeb0c8da4e743badf4f11fd45eea5c726212e9dfc935f25e57ec7687c7f210`)
called the deployed controller at `0xdbB1dE4ad73f68dBbE9990F3B670017Cf2776d8C`.
The immutable getter returned:

| Read | Value |
| --- | --- |
| `PHASE1_LIQUIDITY_TARGET()` | `350000000000000000000` wei (350 INJ) |
| `phase()` | `0` (Phase 1) |
| `phase1Holding()` | `0` |
| `phase1LiquidityPaid()` | `0` |
| `totalCollected()` | `0` |
| `phase2Collected()` | `0` |
| `buybackExecutor()` | zero address (unbound) |
| `choicePoolRegistered()` | `false` |
| `setupFinalized()` | `true` |
| Runtime code | 21,777 bytes, `0xcd5a9523346bf320ef54daf79e365ae33a5a15ce5a0d35ac0d1ab30aaa1e82f6` |

The same 350 INJ value is recorded in the Mainnet deployment campaign record
under `phase1_liquidity_target`, and the runtime hash and length match that
record. The constructor source has no setter for this value. Changing it
requires deploying a different controller and rewiring `revenueRecipient`; it
cannot be changed by an ordinary controller call.

**Precise meaning.** `PHASE1_LIQUIDITY_TARGET` is the minimum amount of
*recognized* native-INJ fee revenue that the controller must collect and hold
in `phase1Holding` before the runner may call `endPhase1()`. Recognition
happens only through `collect()`/`collectAll()`, which verify each miner's
`revenueRecipient` and the exact native balance delta. At `endPhase1()`, the
controller pays exactly the 350 INJ target to the configured treasury
(`0x5d277dA6B3A87867C405A5aC32AD9Cfd6313f4d6`), moves the recognized excess into
`phase2Collected`, and leaves Phase 1. The excess is then allocated 30/40/30
across treasury, staking, and buyback.

**What it is not.** The target is not a liquidity-pool funding amount. The
controller does not create, seed, register, or manage a Choice pool, does not
provide an LP position, does not swap, and does not set a token price. Pool
registration and the operational minimum pool liquidity are separate
Transition/Phase 2 gates enforced by `startPhase2()` on an externally created
pool. The target is also not a token sale, fundraising target, buyback ceiling,
staking-reward budget, or the miner's 327,000 AST reward reserve. At the
`0.003 INJ` submission fee and no other credited revenue, 350 INJ corresponds
to 116,666.67 proof fees before `endPhase1()` becomes callable; that arithmetic
is illustrative, not a spending requirement or a reward promise.

**Why 750 INJ appears elsewhere.** The controller deployment-script README
describes `750000000000000000000` (750 INJ) as the "intended mainnet
configuration" and uses 750 INJ in simulation examples. That is a script input
example, not the deployed immutable value. The deployed value is 350 INJ. The
difference is material and must not be reconciled by documentation alone,
because the immutable value cannot be changed in place.

**Recorded owner decision.** The deployed 350 INJ Phase 1 target is
intentional and explicitly approved. No replacement controller deployment,
routing change, or Phase 2 activation is authorized by this decision or by this
branch.

### 11.5 Pin reconfirmation

All nine miners (23,022 bytes,
`0x51a63097f5b1079159ab4c20327cd2019c8af7a07f803f9abdb8d9f33d45e956`), the
AST token (3,837 bytes,
`0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d`), and
the Genesis Coordinator (4,522 bytes,
`0x34e8ff57a6ca855cb84f7769368aef3ec202bb1d68b3d6d0f511769df451e32d`)
were recomputed at the reference block and at their deployment blocks. Every
hash and length equals the value pinned in `deployments/mainnet.toml` and
recorded in sections 2–4. No pin was relaxed and no mismatch was found. The
staking contract (`0xADb10e74187f5CB709a1E5a0aabeeD5d1A74E919`) was also
checked as supporting deployment evidence: 11,275 bytes,
`0xed1ad6f688d823f83a7fe15ef1128ebf8f68fc48714dc5a5fb337436912c0c29`,
matching the campaign record.

The CLI verifies the miners' `revenueRecipient` address and the eleven pinned
runtime identities, but it does not independently verify the controller's
runtime hash as part of paid-signing authorization. The controller evidence
here is deployment verification, not a new CLI trust gate. The
revenue-recipient role difference is acknowledged and recorded in section 5.

## 12. Multi-window, retarget, and genesis qualification (chain 1776)

All runs below use the checked-in pinned bytecode fixtures on a local Anvil
chain ID `1776`. No real Mainnet transaction is signed or broadcast, and no
production economic or difficulty parameter is changed for a test.

### 12.1 Retarget boundary at the real 120-window rule

`mainnet_retarget_boundary_120_is_exact_under_virtual_time` deploys one fixture
miner with the audited Mainnet initial target, `retargetInterval = 120`, clamp
`3/2`, EMA `200` bps, target spacing `180` s, and `maxEmptySampleSecs = 360`.
Virtual time advances only through Anvil controls. The target remains exactly
the initial value through completed windows 0–118. The 120th finalization
completes window 119, enters work window 120, records `retargetCount = 120`,
and changes the target to
`431359146674410236714672241392314090778194310760649159697657763987455`
(the `3/2` clamp upper bound for this sample history). The target then remains
stable for the next three windows. The test passed locally in 1.74 s; it does
not run a real-time campaign and does not assert more than the contract's
documented boundary and clamp behavior.

### 12.2 Genesis transition without restart

`mainnet_runtime_observes_external_genesis_activation_without_restart` starts a
CLI runtime against nine deployed but unactivated fixture nodes. While inactive,
all nine pins verify and report `WAIT GENESIS`, no hashing slot is scheduled,
no hash completes, no proof or finalization is journaled, and the legacy
Testnet journal path stays unused. The fixture owner account, not the miner
wallet, then activates all nine nodes. The same running CLI observes the
activation, schedules all nine slots, starts hashing, and submits an accepted
`0.003 INJ` proof without a restart. The test also observed a canonical head
temporarily behind a settled receipt and recovered the pending exposure through
read-only reorg handling before settling. It passed locally in 4.82 s.

### 12.3 Five-window nine-node campaign

The campaign test `mainnet_five_consecutive_windows_nine_nodes_two_wallets_campaign`
runs six windows: one empty activation-time window followed by five consecutive
competitive windows on all nine nodes, with two isolated runtime wallets and an
independent third account for external finalization. The campaign fixture uses
the harness's permissive target and stays below its retarget interval so proof
production is bounded; the separate section 12.1 test uses the audited Mainnet
initial target and the production 120-window retarget rule. It injects a transient
finalization fee-quote failure and requires every non-empty window to finalize
on every node, each proof to carry `3000000000000000` wei, each non-empty window
to pay exactly `1000000000` base units (1 AST), empty windows to pay zero, and
all wallet nonces and exposure to settle without unresolved entries under the
20 INJ session cap.

On the reviewed head the test passed twice consecutively with runtimes of
43.43 s and 41.09 s. On the modified candidate it passed in the four-test
Mainnet Anvil group (40.93 s for the group) and again standalone at 41.07 s.
Each run advanced all nine nodes through six windows, finalized the empty
activation window with zero payout, finalized every non-empty window with one
AST, and produced 14 strict candidate replacements, all from the competing
wallet. The external third account finalized node 1 in window 3. Both wallets
settled contiguous nonces, no entry remained unresolved, and the session
authorization stayed within the 20 INJ cap. Proof coverage is deterministic in
the sense that every node must have an accepted proof from at least one
wallet, both wallets must contribute, and at least one node must carry both
wallets' proofs; the test does not require a wallet to beat an exceptionally
low on-chain incumbent, which is not time-bounded.


## 13. Platform verification (local and hosted)

Local macOS ARM64 (`aarch64-apple-darwin`, Rust 1.94.1, macOS 26.5.2):

- `cargo test --locked --bin astatine`: 429 passed, 0 failed, 35 ignored.
- `cargo clippy --locked --all-targets -- -D warnings`: clean.
- `cargo fmt -- --check`: clean.
- `cargo build --locked --release`: succeeded; `astatine --version` reports
  `astatine 0.1.0-testnet.9`, and `--help` and `mine --help` exit 0.
- The four chain-1776 Anvil tests pass locally on the modified candidate; the
  campaign passed in the four-test group (40.93 s) and again standalone
  (41.07 s). On the reviewed head the campaign had passed three consecutive
  runs (43.43 s, 41.09 s, 40.63 s).

Offline release-policy checks: `support/verify-fixture-provenance.py`,
`support/verify-distribution-inventory.py`, and
`support/check_workflow_pins.py` pass. The Linux x86_64 nonpublishing
`build-dry-run.py` was not run on macOS because it requires the Linux target and
a Linux ELF output. No Mainnet release-intent, archive, tag, or provenance
record is created by this branch.

Hosted exact-head CI (Rust CI and Linux native qualification) is reported in the
pull request; it is not inferred from local results. Exact commit and hosted
run identities are recorded in the pull request's CI section; the local timings
above were produced on the candidate code commit and are not a substitute for
those runs.

The replay-durability change is in the current candidate commit. Local
post-change qualification was 429 tests passed with 35 ignored, four Mainnet
chain-1776 Anvil tests passed (40.93 s group, 41.07 s standalone campaign), and
all three two-miner qualifications passed (8.15 s). The final exact head and its
hosted outcomes are recorded in the pull request's CI section; this paragraph
is not a substitute for them. Linux x86_64 native/Anvil and Windows x86_64
native smoke are not claimed until those exact-head runs complete. Physical GPU
and Windows GPU hardware were not available; no physical-hardware qualification
is claimed.
