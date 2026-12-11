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

### Discrepancy requiring owner acknowledgement

The owner statement "only one mining parameter changed versus Testnet" is
confirmed for every consensus parameter listed above. One *deployment role*
value is nevertheless different: the miner's `revenueRecipient` is the Mainnet
`AstatineRevenueController` (`0xdbB1…6d8C`) rather than the Testnet fee wallet
(`0xf772…9467`). This is consistent with the recorded Mainnet deployment
campaign, but it is not covered by the "only initial reward" statement. It is
recorded here as an unresolved deployment discrepancy for explicit owner
confirmation. It does not affect proof verification, target adjustment,
finalization eligibility, or spending authorization, and the manifest pins the
observed on-chain value; no check was relaxed.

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
described here.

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
- One role-address difference (`revenueRecipient`) is flagged above for owner
  acknowledgement.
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
- **Regression suite:** `cargo test --locked` passes with 418 tests (plus
  platform-gated ignored tests), and `cargo clippy --locked --all-targets --
  -D warnings` and `cargo fmt -- --check` are clean on macOS ARM64.

No paid Mainnet transaction was used for any of this evidence.

## 9. Proposed Mainnet release and launch sequence

This PR does not merge, tag, publish, or activate Genesis. The owner retains
those decisions.

1. **Owner acknowledgement:** confirm the `revenueRecipient` role difference
   recorded in section 5, and confirm the audited launch parameters.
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
   wallets, configuration, journals, or archives. Chain-scoped journals remain
   readable by the prior Testnet-capable binary for Testnet state; Mainnet
   state stays isolated. Downgrade compatibility is not guaranteed.


### Independent-review remediation

- Both `astatine network use` and an `astatine init` network change advance the
  authorization epoch. A Mainnet approval therefore cannot survive a switch
  away and back, and a cancelled or failed switch leaves the previous network's
  approval untouched. `init` also resolves an interrupted target-network
  session transition before requesting a new approval.
- Network changes now inspect the current chain's journal for unresolved
  liabilities in every session mode, including legacy schema-v1 sessions.
- A pre-upgrade journal that contains a per-run approval for another chain is
  authenticated and then has that approval removed as a fail-closed migration;
  the operator must approve a new policy. Ordinary Testnet journals are
  untouched.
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
| Genesis inactive blocks paid tx | Live `WAIT GENESIS`; existing `waiting for genesis must not create transaction journal entries`; Mainnet Anvil test runs only on a locally activated fixture |
| Genesis activation gated start | Existing Coordinator polling/atomic-genesis tests; the CLI never calls `activateGenesis` |
| Nine nodes mine | Mainnet-chain Anvil lifecycle test exercises all nine funded nodes |
| Exactly 1 AST/window | Mainnet Anvil test asserts `totalDistributed() == 1000000000` after finalization |
| Nine-decimal accounting | Token audit (9 decimals, 3,000,000 supply) plus Mainnet Anvil token fixture |
| Exact on-chain fee | Mainnet Anvil proof entry `value_wei == 3000000000000000` |
| Competing miners | Two-miner simultaneous-proof qualification passes |
| Automatic finalization | Mainnet Anvil test; two-miner qualification |
| External finalization detection | Two-miner external-finalization qualification passes |
| Dropped transaction recovery | Two-miner dropped/delayed finalization qualification; Linux native Anvil crash suite remains the CI gate |
| Nonce uniqueness | Two-miner nonce-sequence assertions; existing journal nonce tests |
| Restart/journal reconstruction | Existing journal/recovery tests; two-miner autonomous resume |
| Reorg handling | Existing transaction reorg tests and the Linux native Anvil crash suite |
| Per-run cap | Existing per-run tests plus network/epoch binding tests |
| Reserve enforcement | Existing reserve/cap tests |
| Testnet journal preservation | `mainnet_and_testnet_journals_are_independent_and_preserve_testnet_bytes` |
| Independent Mainnet journal | Same test plus `chain-1776` path assertion |
| Explicit switch, no inherited authorization | `per_run_approval_is_bound_to_network_and_network_change_epoch`; network-switch epoch increment |
| CPU/GPU compatibility | CPU path exercised; GPU code unchanged. GPU hardware qualification is not part of this run |
| No automatic AST forwarding | Existing disabled-constant/refusal tests; no forwarding code path added |
| Shutdown with unresolved tx | Existing graceful-shutdown and prepared-liability tests |
| Nine-node multi-window simulation | Testnet nine-node suites pass; Mainnet-chain simulation covers one full proof/finalization window. A long Mainnet multi-window campaign remains a pre-launch gate |
| Two-miner liveness | All three two-miner Anvil qualifications pass |

Gaps that remain explicit pre-launch gates: a long multi-window Mainnet-chain
campaign, Linux native/Anvil CI on the exact PR head, Windows/macOS distributed
binary acceptance, and the owner's acknowledgement of the revenue-recipient
role difference.
