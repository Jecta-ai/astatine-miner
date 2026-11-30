# Astatine Miner v0.1.0-testnet.8 source provenance

This record documents the source, compiler, and build-input identity behind the Testnet.8 deployment pins in `deployments/testnet.toml`. Independent offline rebuilds reproduce the creation code of all nine mining nodes and the Genesis Coordinator. Applying the constructor-derived immutable values to the fresh runtime templates yields runtime bytes identical to the deployed contracts.

The historical deployment checkout is unknown. The candidate commits are the revisions from which the deployed bytecode can be rebuilt; they are not claimed to be the checkout used at deployment. The deployed bytecode embeds the Solidity compiler version but no source-commit fingerprint, so byte equivalence cannot establish a unique historical checkout.

## Deployment reference

| Item | Value |
| --- | --- |
| Chain ID | 1439 |
| Common reference block | 151039510 |
| Reference block hash | `0x35b2c23c89b6b4e9f56b0a7d179339619dcd9ba5075fbbb2b6d2c1192063ccbf` |
| Miner runtime | 23,022 bytes, Keccak-256 `0x37774edbd1c7e47813a17c3748b039da893e666df8ea633fabc6f0d189eab8c4` |
| Coordinator runtime | 4,522 bytes, Keccak-256 `0x07b5fe5d76805e9b981a41d461351f8d9bbb12476a73d2d81230a7f93d25777f` |
| AST token | `0x32F22e020C9d76B6d3019034283Ac6392Af5c4d9` |
| AST token owner | `0x39Fa16717A874367CB33AE8312b7ec9170137e71` |
| AST bank denom | `factory/inj188apvut6sapk0jen46p39dlvj9cpxln320uteu/AST` |
| AST token factory admin | `inj188apvut6sapk0jen46p39dlvj9cpxln320uteu` |
| AST token runtime | `0x374e8e354b84990e6fb359b78f1b32e4c56c857facd619ceb223d5ed270b4d1d` |
| Genesis Coordinator | `0x8a9AD6eCFA1B9E98D74AfA22819C4f3107c3c74b` |
| Coordinator creation transaction | `0x0ee91e369933cbc43af852f251b11f729c9090d13e33dee1842e9afc86e61785` (block 151020320) |
| Coordinator configuration transaction | `0xa9da11ee56b0acb79c41eb066d889dd7846119f8834ee2b9e9000fb1bb414426` (block 151021119) |
| Revenue recipient | `0xf7724Db8016a169eD9536934EDcEf7FB029a9467` |
| Retarget interval | 120 windows |

At the reference block, the primary and archival RPC endpoints returned chain ID 1439 and the same block hash. Miner and Coordinator runtime code was byte-identical to the code observed at block 151032383 (`0x2b7927cc5bd04413b439762d64d23e604498b8b989810340cef5253be5eb2bc0`). Read-only calls matched 24 miner getters and the AST balance for all nine nodes. The Coordinator reported nine configured nodes in order, an activated genesis, and the pinned AST token. All mining windows were expired at the reference block. No transaction was signed or sent.

The manifest pins the nine node addresses, creation transactions, and blocks, plus the Coordinator creation and configuration transactions and blocks. Chain observations are RPC results from two endpoints, not independently authenticated consensus proofs.

## Miner source recipe

| Item | Value |
| --- | --- |
| Candidate commit | `2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8` |
| `evm` tree | `aa840fcd93c580fb81b90cb09fac7d8d4faf80bf` |
| Standard JSON input | 13 sources, SHA-256 `a5d3b7d912a91bbb42c83352aa849f0c1143d4de7228de42e34395b178796227` |
| WorkCodec source | SHA-256 `355f4e6c109ea3ee6afdb52091bbec593762a7b202f1c431a8198d2978b9ef77` |

Committed dependency pins:

| Path | Commit |
| --- | --- |
| `evm/lib/forge-std` | `77041d2ce690e692d6e03cc812b57d1ddaa4d505` |
| `evm/lib/openzeppelin-contracts` | `dbb6104ce834628e473d2173bbc9d47f81a9eec3` |

The 13-source input inlines every source. `evm/lib/forge-std` is a committed submodule pin but is not imported by the reviewed targets; it is recorded because the source tree commits it. `evm/lib/openzeppelin-contracts` provides the OpenZeppelin sources used by the miner.

Reproduction results:

- Fresh creation code: 26,239 bytes, Keccak-256 `0x41a351098250091636b0ef653b89ee53b9b4b6e9ca4945b1dc3b15d72c73fa4b`.
- ABI constructor tail: 608 bytes, SHA-256 `5527bff6351c58d2639c2306bd06e0161fc809f1b422b52d2eeb13c62eeb2fad`.
- Creation input: 26,847 bytes, SHA-256 `01f74bfef59b304de8aed542013692c2e2e5e3f4651a4ff88f9f61bb3d8c12ee`, equal to all nine observed creation inputs.
- Runtime template: 23,022 bytes, Keccak-256 `0x811b0529314bcdc6cad859c58cc2758d4869325a11138df0bd99ddee946ac2b0`.
- Immutable references: 16 AST IDs and 62 slots.
- Patched runtime: 23,022 bytes, SHA-256 `bba95d00046ff925b27b2a0e83a507a17fb199a93b66ad2264e2bd1c5c662d37`, Keccak-256 `0x37774edbd1c7e47813a17c3748b039da893e666df8ea633fabc6f0d189eab8c4`; byte-identical to all nine deployed runtimes, including metadata.

The metadata trailer of the fresh and on-chain runtime ends `a164736f6c634300081c000a` (solc 0.8.28, CBOR metadata). A second isolated replay produced byte-identical compiler output.

## Coordinator source recipe

| Item | Value |
| --- | --- |
| Candidate commit | `c710b4d7add5f10de326487d0ff851eb926499c6` |
| Repository tree | `f2a2220e3f5ff9d751b82ff655e2e5e436a50891` |
| Standard JSON input | 2 sources, SHA-256 `568a625fae501d09886ffb19ebe487c22b74bf245ab226e2ecb35810449a5fb9` |
| Standard JSON output | SHA-256 `120417ed369653ecd8b4698ca3980f2a63060e9d862aa93f144b8fe3e10ebc96` |

The pinned input is a two-source, path-neutral standard JSON document. It contains only `src/AstatineGenesisCoordinator.sol` and `src/interfaces/IAstatineGenesisMiner.sol`, with relative source names and remappings and no absolute host paths. Compilation completed with zero errors, and its creation bytecode and runtime template are byte-identical to the isolated build that was compared against chain data.

The original whole-project Foundry standard JSON input is not retained, so the exact historical build input remains unknown.

Reproduction results:

- Fresh creation code: 4,959 bytes, Keccak-256 `0xd2f83980804219f3d0195e08784a5597482a462cdac92e2e785fb3cd24e184de`.
- Creation input: 5,023 bytes, SHA-256 `bd8eff3c1000ce7196bd013066373149ca614125deac843242d6064b37d4c565`, equal to the observed creation input.
- Runtime template: 4,522 bytes, Keccak-256 `0x7cbecb772583a726ba9283f290b6841406de965458d29cbd20e05516383dd8c2`.
- Immutable references: 2 AST IDs and 9 slots.
- Patched runtime: Keccak-256 `0x07b5fe5d76805e9b981a41d461351f8d9bbb12476a73d2d81230a7f93d25777f`; byte-identical to the deployed runtime, including metadata.

The Coordinator source repository contains a `lib/astatineEVM` gitlink at `eb9ea498ed4da10536cd6b4d5d8b55cf38e8aa30` that is outside the Coordinator compilation closure. The Coordinator imports only its local interface.

## Compiler and settings

| Item | Value |
| --- | --- |
| Compiler | solc 0.8.28+commit.7893614a |
| Compiler SHA-256 | `81515b0e53deaa266d549545ccaac0a5a96e6d4e8201c77f673b2c710976d9ea` (verification binary, Darwin universal) |
| EVM version | Shanghai |
| Optimizer | enabled, 200 runs |
| Metadata | `bytecodeHash = "none"`, `appendCBOR = true` |
| viaIR | false |

Both recipes use the same compiler identity and settings. Both standard JSON inputs use relative source names, contain no absolute host paths, and inline their source contents. Remappings resolve source names only.

## Verification limitations

- Historical deployment checkout is unknown. Byte equivalence to the candidate commits does not prove that the deployed contracts were built from them, by a particular builder, or at a particular time.
- The candidate commits were read from retained local source repositories. The verification did not fetch or authenticate an upstream remote for either repository.
- Chain data comes from two public RPC endpoints. No consensus proof was obtained.
- The AST token is an Injective MTS token with no EVM creation transaction; its runtime was not rebuilt.
- The original whole-project Coordinator standard JSON input is not retained. The pinned input is a path-neutral, two-source reconstruction that reproduces the deployed code.
- Local build artifacts and deployment records are not authenticated and were used only as consistency cross-checks.
- No repository test suite or release workflow was run for this verification; the checks used direct solc standard JSON compilation and read-only RPC calls.
- All mining windows were expired at the reference block, so live work submission and finalization were not exercised. No transaction was sent.
