# Testnet deployment source provenance

The deployment manifest identifies `21bc1c4a05f0d528312236c48a2aa94485c1f75f` as the observed deployment checkout and `2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8` as the canonical main source identity. The checkout is associated with the `feature/remove-mining-admin-controls` branch. The manifest's WorkCodec equivalence field is a pinned assertion, not a runtime source-code verification.

## Recorded comparisons

The release evidence records the following comparisons:

- `evm/src` and `evm/script` at the two commits were identical. The recorded difference was `evm/reports/FEATURE_TO_MAIN_MERGE_REPORT.md`.
- `evm/src/WorkCodec.sol` at the observed checkout and the earlier `80e8f7cbeb21b18bc5f7475d8b751c9d9e8fb9d1` revision had SHA-256 `355f4e6c109ea3ee6afdb52091bbec593762a7b202f1c431a8198d2978b9ef77`.
- A Foundry build at the observed checkout used solc 0.8.28, Shanghai, optimizer 200, and `bytecode_hash = "none"`. Its node creation-code prefix was recorded as matching all nine node creation inputs; its coordinator creation-code prefix was recorded as matching the coordinator creation input. Runtime bytes were recorded as matching outside the artifact's declared immutable-reference ranges.

The saved evidence contains the deployment transaction IDs, runtime hashes and sizes, and comparison summaries. It does **not** include the raw transaction inputs, deployed runtime bytes, or comparison transcript needed to independently reproduce the creation and runtime comparisons offline. The saved chain evidence also contains an error for the empty WorkCodec RPC probe; the separately recorded successful probe is not backed by raw call output in that file. The status log reports code verification, but is not a substitute for those raw comparison inputs. These limitations do not change the manifest pins.

## Independent follow-up

A subsequent read-only comparison verified that the observed and canonical commits have identical `evm/src` and `evm/script` trees, and that WorkCodec at those commits and `80e8f7cbeb21b18bc5f7475d8b751c9d9e8fb9d1` has the SHA-256 recorded above. Existing Foundry artifacts' source metadata was checked against local files and the pinned revisions; no fresh Foundry build was performed.

At archival block `150635046` (hash `0x6b0ac7948a3ad58b91d0ebe2273a085324fa6a044e15dfad12628ce6208ff685`), the existing artifacts' creation bytecode and the manifest's encoded constructor arguments matched the transaction inputs for all nine nodes and the coordinator. Runtime comparisons against artifact bytes found zero mismatches outside the declared immutable-reference ranges. A correctly encoded fresh WorkCodec call to node 1 returned `0x260005547660421345df77e759d952bf85ada877d006d3c124be69b1707a39e0`, and independently calculated work hashes matched all nine nodes at that block. These RPC comparisons depend on the queried providers; they are not independent authentication of chain data.

The follow-up compared RPC responses in memory and did not save raw transaction or runtime payloads. A later rerun saved the artifact-comparison script and a sanitized result transcript as `verify_deployment_artifacts.py` and `source_artifact_recheck.log` in the local `../evidence-v0.1.0-testnet.7/` directory relative to the repository root, outside this repository; that directory is not included in the release. The saved log corroborates the source, artifact, and runtime comparisons, but does not contain the WorkCodec call or work-hash calculations, which remain observations from the earlier in-memory session. An offline replay and an independently regenerated build remain unverified.

## Source comparison procedure

In a local source repository containing the three commits, the following read-only commands check the recorded tree and codec comparisons without changing the checkout. They require Bash and `shasum`.

```bash
set -e -o pipefail
git diff --exit-code 21bc1c4a05f0d528312236c48a2aa94485c1f75f 2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8 -- evm/src evm/script
git diff --exit-code 80e8f7cbeb21b18bc5f7475d8b751c9d9e8fb9d1 21bc1c4a05f0d528312236c48a2aa94485c1f75f -- evm/src/WorkCodec.sol
git show 80e8f7cbeb21b18bc5f7475d8b751c9d9e8fb9d1:evm/src/WorkCodec.sol | shasum -a 256
git show 21bc1c4a05f0d528312236c48a2aa94485c1f75f:evm/src/WorkCodec.sol | shasum -a 256
git show 2daaf73695e27d8eaa7ba6d8a5ebd0547097afe8:evm/src/WorkCodec.sol | shasum -a 256
```

Independent bytecode reproduction additionally requires an isolated build at the observed checkout, the exact on-chain creation transaction inputs and runtime bytes, and a byte comparison that masks only the compiled artifacts' declared immutable-reference ranges. The token is an Injective MTS system contract; no Solidity token source artifact is claimed.
